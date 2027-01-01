use hyper::header::{HeaderMap, HeaderName, HeaderValue};

use super::{Headers, unsigned, whole};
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
