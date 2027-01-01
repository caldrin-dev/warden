use hyper::{
    Response,
    header::{HeaderMap, HeaderName, HeaderValue},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use tokio::{io::AsyncWriteExt as _, sync::mpsc};

use super::{Destination, Headers, capture, unsigned, whole};
use crate::launch::provider::AWS;

const SIGNATURE: &str = "AWS4-HMAC-SHA256 \
                         Credential=warden-placeholder/20261230/eu-west-1/ec2/aws4_request, \
                         SignedHeaders=host;x-amz-date, Signature=848a25f160dd";

fn headers(list: &[(&str, &str)]) -> HeaderMap {
    list.iter()
        .map(|(name, value)| {
            let name: HeaderName = name.parse().unwrap();
            (name, HeaderValue::from_str(value).unwrap())
        })
        .collect()
}

fn owned(list: &[(&str, &str)]) -> Headers {
    list.iter()
        .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn the_signature_is_read_then_removed() {
    let sent = headers(&[
        ("host", "ec2.eu-west-1.amazonaws.com"),
        ("accept-encoding", "gzip, deflate"),
        ("authorization", SIGNATURE),
        ("content-length", "5"),
        ("expect", "100-continue"),
        ("x-amz-date", "20261230T000000Z"),
        ("x-amz-security-token", "token"),
        ("x-amz-content-sha256", "UNSIGNED-PAYLOAD"),
        ("x-amz-target", "Service.Operation"),
    ]);
    let mut kept = unsigned(&sent, Some("Action=x"), &AWS).unwrap();
    assert_eq!(whole(b"hello".to_vec(), &mut kept).unwrap(), b"hello");
    let expected = owned(&[
        ("x-amz-target", "Service.Operation"),
        ("x-warden-aws-region", "eu-west-1"),
        ("x-warden-aws-service", "ec2"),
    ]);
    assert_eq!(kept, expected);
}

#[test]
fn a_request_without_a_signature_is_refused_locally() {
    for sent in [
        &[][..],
        &[("authorization", "Bearer token")],
        &[("authorization", SIGNATURE), ("authorization", SIGNATURE)],
        // Only the launcher says these.
        &[
            ("authorization", SIGNATURE),
            ("x-warden-aws-region", "us-east-1"),
        ],
        &[("authorization", SIGNATURE), ("warden-more", "x")],
    ] {
        assert!(unsigned(&headers(sent), None, &AWS).is_err(), "{sent:?}");
    }
}

/// Nobody is asked about one that the broker would not take.
#[tokio::test]
async fn an_upload_over_1_mib_is_refused_locally() {
    const HOST: &str = "s3.eu-west-1.amazonaws.com";
    const MIB: usize = 1024 * 1024;
    // The last is also more than is read of one with its frames.
    for (size, is_taken) in [(MIB, true), (MIB + 1, false), (2 * MIB, false)] {
        let (mut tool, launcher) = tokio::io::duplex(4 * MIB);
        let head = format!(
            "PUT /bucket/key?tagging HTTP/1.1\r\nHost: {HOST}\r\nAuthorization: {SIGNATURE}\r\n\
             Content-Length: {size}\r\n\r\n"
        );
        tool.write_all(head.as_bytes()).await.unwrap();
        tool.write_all(&vec![b'a'; size]).await.unwrap();
        let (tell, mut told) = mpsc::unbounded_channel();
        let service = service_fn(async |req| {
            let to = Destination {
                expected: HOST,
                host: Some(HOST),
            };
            tell.send(capture(req, to, &AWS).await).unwrap();
            Err::<Response<String>, _>(std::io::Error::other("done"))
        });
        let served = http1::Builder::new().serve_connection(TokioIo::new(launcher), service);
        assert!(served.await.is_err());
        match told.recv().await.unwrap() {
            Ok(request) => assert!(is_taken && request.method == "PUT", "{size}"),
            Err(why) => assert!(!is_taken && why.to_string().contains("1 MiB"), "{why}"),
        }
    }
}

#[test]
fn a_presigned_query_is_refused_locally() {
    let sent = headers(&[("authorization", SIGNATURE)]);
    for query in [
        "X-Amz-Signature=0",
        "a=b&x-amz-expires=60",
        "%58-Amz-Date=1",
    ] {
        assert!(unsigned(&sent, Some(query), &AWS).is_err(), "{query}");
    }
    assert!(unsigned(&sent, Some("x-id=GetObject&list-type=2"), &AWS).is_ok());
}

#[test]
fn a_chunked_upload_is_undone_or_refused() {
    const BODY: &[u8] = b"5\r\nhello\r\n0\r\nx-amz-checksum-crc32:NhCmhg==\r\n\r\n";
    let framed = [
        ("content-encoding", "gzip, aws-chunked"),
        ("x-amz-content-sha256", "STREAMING-UNSIGNED-PAYLOAD-TRAILER"),
        ("x-amz-decoded-content-length", "5"),
        ("x-amz-sdk-checksum-algorithm", "CRC32"),
        ("x-amz-trailer", "x-amz-checksum-crc32"),
    ];
    let mut kept = owned(&framed);
    assert_eq!(whole(BODY.to_vec(), &mut kept).unwrap(), b"hello");
    let expected = owned(&[
        ("content-encoding", "gzip"),
        ("x-amz-sdk-checksum-algorithm", "CRC32"),
        ("x-amz-checksum-crc32", "NhCmhg=="),
    ]);
    assert_eq!(kept, expected);

    // Each with one header that is another, or is not there.
    for (name, value) in [
        (
            "x-amz-content-sha256",
            Some("STREAMING-AWS4-HMAC-SHA256-PAYLOAD"),
        ),
        ("x-amz-content-sha256", Some("UNSIGNED-PAYLOAD")),
        ("x-amz-content-sha256", None),
        ("x-amz-decoded-content-length", Some("6")),
        ("x-amz-decoded-content-length", None),
        ("x-amz-trailer", Some("x-amz-checksum-sha256")),
        ("x-amz-trailer", None),
        ("content-encoding", None),
    ] {
        let mut changed = owned(&framed);
        changed.retain(|(one, _)| one != name);
        changed.extend(value.map(|value| (name.to_owned(), value.to_owned())));
        let refused = whole(BODY.to_vec(), &mut changed);
        assert!(refused.is_err(), "{name}: {value:?}");
    }
    // What follows it can be no other header.
    let other = b"5\r\nhello\r\n0\r\nauthorization:x\r\n\r\n".to_vec();
    let mut changed = owned(&framed);
    changed.last_mut().unwrap().1 = "authorization".to_owned();
    assert!(whole(other, &mut changed).is_err());
}
