use reqwest::{Client, Url};

use super::{Credentials, signed};

/// 2015-08-30 12:36:00 UTC, of AWS's example.
const TIME: i64 = 1_440_938_160;
const FORM: &str = "application/x-www-form-urlencoded; charset=utf-8";

struct Case {
    call: (&'static str, &'static str),
    token: Option<&'static str>,
    scope: (&'static str, &'static str),
    headers: &'static [(&'static str, &'static str)],
    body: &'static str,
    /// The names that are signed, and the signature.
    signed: (&'static str, &'static str),
}

/// The first signature is the one that AWS publishes for its example, "Signature Version 4 signing
/// process" in the IAM user guide. botocore 1.45.11 makes the same one, and made the others from the
/// same key: `SigV4Auth`, and `S3SigV4Auth` for S3.
#[test]
fn calls_are_signed_as_aws_and_botocore_sign_them() {
    let of_token = Some("a-session-token");
    let cases = [
        Case {
            call: (
                "GET",
                "https://iam.amazonaws.com/?Action=ListUsers&Version=2010-05-08",
            ),
            token: None,
            scope: ("us-east-1", "iam"),
            headers: &[("content-type", FORM)],
            body: "",
            signed: (
                "content-type;host;x-amz-date",
                "5d672d79c15b13162d9279b0855cfba6789a8edb4c82c400e06b5924a6f2b5d7",
            ),
        },
        Case {
            call: ("POST", "https://ec2.eu-west-1.amazonaws.com/"),
            token: of_token,
            scope: ("eu-west-1", "ec2"),
            headers: &[("accept", "*/*"), ("content-type", FORM)],
            body: "Action=DescribeInstances&Version=2016-11-15",
            signed: (
                "accept;content-type;host;x-amz-date;x-amz-security-token",
                "0d533aaa1337cbafbba49f655b3e348066405758be7d7eb18ce49dd7b75e9a49",
            ),
        },
        // Escapes in the path are escaped again, and the query is sorted.
        Case {
            call: (
                "GET",
                "https://lambda.eu-west-1.amazonaws.com/2015-03-31/functions/\
                 arn%3Aaws%3Alambda%3Aeu-west-1%3A123456789012%3Afunction%3Anightly\
                 ?Qualifier=a%20b&A=1",
            ),
            token: of_token,
            scope: ("eu-west-1", "lambda"),
            headers: &[("accept", "*/*")],
            body: "",
            signed: (
                "accept;host;x-amz-date;x-amz-security-token",
                "afb3d3613b64e11c2bea13eb015090e8abf455e393275fe59b390b52c3d463d2",
            ),
        },
        // S3 takes the path as it is, and wants the digest of the body in a header.
        Case {
            call: (
                "PUT",
                "https://reports.s3.eu-west-1.amazonaws.com/a%20b//c%2Bd/e?versionId=1&acl",
            ),
            token: of_token,
            scope: ("eu-west-1", "s3"),
            headers: &[("accept", "*/*"), ("x-amz-acl", "private")],
            body: "hello",
            signed: (
                "accept;host;x-amz-acl;x-amz-content-sha256;x-amz-date;x-amz-security-token",
                "d9342723d2f63353a23678cc1d02d96322e3cce7bce5ef9f6dda592fe7888f91",
            ),
        },
    ];
    for case in cases {
        let (method, url) = case.call;
        let parsed = Url::parse(url).unwrap();
        assert_eq!(parsed.as_str(), url);
        let mut request = Client::new().request(method.parse().unwrap(), parsed);
        for (name, value) in case.headers {
            request = request.header(*name, *value);
        }
        let request = request.body(case.body).build().unwrap();
        let credentials = Credentials::new(
            "AKIDEXAMPLE",
            "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
            case.token.map(str::to_owned),
            None,
            "test",
        );
        let (region, service) = case.scope;
        let request = signed(request, region, service, credentials, TIME)
            .ok()
            .unwrap();
        assert_eq!(request.headers()["x-amz-date"], "20150830T123600Z");
        let (names, signature) = case.signed;
        let wanted = format!(
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/{region}/{service}/aws4_request, \
             SignedHeaders={names}, Signature={signature}"
        );
        assert_eq!(
            request.headers()["authorization"].to_str().unwrap(),
            wanted,
            "{url}"
        );
    }
}
