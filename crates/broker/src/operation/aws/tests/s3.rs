//! Which operation of S3 a request is, where one method and path mean several.

use http::{HeaderName, HeaderValue};
use serde_json::json;
use warden_broker_proto::aws::catalog::{self, Key, Operation};

use super::super::danger::Group;
use super::super::has_call;
use super::super::s3::MAX_BODY;
use super::ahead::{ahead, held};
use super::{Action, Call, actions, call, operation, target};

const COPY: &str = "x-amz-copy-source";
const FROM: &str = "build-artifacts/a/one.txt";
/// What is said of a key with such a part, in a path and in a source.
const DOTS: &str = "leave out the path segments . and ..";

fn s3(method: &str, uri: &str) -> Call {
    let host = "s3.eu-west-1.amazonaws.com";
    call(method, host, uri, ("s3", "eu-west-1"))
}

#[track_caller]
fn is(call: &Call, name: &str) {
    assert_eq!(operation(&call.found()), format!("s3:{name}"));
}

#[test]
fn get_object_and_get_object_acl_differ_by_query() {
    is(&s3("GET", "/build-artifacts/key"), "GetObject");
    is(&s3("GET", "/build-artifacts/key?"), "GetObject");
    is(&s3("GET", "/build-artifacts/key?acl"), "GetObjectAcl");
    is(&s3("GET", "/build-artifacts/key?acl="), "GetObjectAcl");
    is(
        &s3("GET", "/build-artifacts/key?versionId=v1&acl"),
        "GetObjectAcl",
    );
}

#[test]
fn list_objects_v2_needs_list_bucket() {
    let found = s3("GET", "/build-artifacts?list-type=2").found();
    assert_eq!(operation(&found), "s3:ListObjectsV2");
    let actions = actions(&found.narrowing).unwrap();
    assert!(actions.contains(&"s3:ListBucket"), "{actions:?}");
    is(&s3("GET", "/build-artifacts"), "ListObjects");
}

#[test]
fn copy_object_is_told_by_its_header() {
    let put = s3("PUT", "/build-artifacts/key");
    is(&put, "PutObject");
    let copy = put.clone().with(COPY, FROM);
    is(&copy, "CopyObject");
    is(
        &copy.clone().with("x-amz-copy-source-if-match", "\"e\""),
        "CopyObject",
    );
    let part = s3("PUT", "/build-artifacts/key?uploadId=u1&partNumber=2");
    is(&part, "UploadPart");
    is(&part.clone().with(COPY, FROM), "UploadPartCopy");
    let range = ("x-amz-copy-source-range", "bytes=0-4");
    is(
        &part.clone().with(COPY, FROM).with(range.0, range.1),
        "UploadPartCopy",
    );
    for call in [
        // Only a part is copied from a range.
        copy.clone().with(range.0, range.1),
        put.clone().with(range.0, range.1),
        part.with(range.0, range.1),
        put.clone().with(COPY, ""),
        put.clone().with(COPY, " "),
        copy.with(COPY, "build-artifacts/b"),
        // No other call has a source.
        s3("GET", "/build-artifacts/key").with(COPY, FROM),
        s3("DELETE", "/build-artifacts/key").with(COPY, FROM),
        s3("PUT", "/build-artifacts/key?acl").with(COPY, FROM),
        s3("PUT", "/build-artifacts").with(COPY, FROM),
        put.clone().with("x-amz-copy-source-new", "x"),
        put.with("x-amz-rename-source", FROM),
    ] {
        let why = call.refused();
        assert!(why.contains("-source"), "{why}");
    }
}

/// The two calls that copy, with `source`.
fn copies(source: &str) -> [Call; 2] {
    [
        "/build-artifacts/key",
        "/build-artifacts/key?uploadId=u1&partNumber=2",
    ]
    .map(|uri| s3("PUT", uri).with(COPY, source))
}

/// A rule for every copy must not reach what warden does not call.
#[test]
fn a_copy_is_only_from_an_object_of_a_general_purpose_bucket() {
    let rules = ["CopyObject", "UploadPartCopy"].map(ahead);
    let plain = [
        "build-artifacts/a/one.txt",
        "/build-artifacts/a/one.txt",
        "build-artifacts//a",
        "build-artifacts/a%20b%3FversionId%3Dv1%2F..%2F%C3%A9",
        "build-artifacts/a:b",
        "build-artifacts/one.txt?versionId=3HL4kqtJvjVBH40N.rjf_kd-",
        "build-artifacts/one.txt?versionId=null",
    ];
    for (index, source) in plain.into_iter().enumerate() {
        for (call, rule) in copies(source).iter().zip(&rules) {
            assert!(held(call.found()) == *rule, "row {index}");
        }
    }
    let refused = [
        ("build--euw1-az1--x-s3/key", "no directory bucket"),
        ("build-abcdefgh--op-s3/key", "no access point"),
        ("build-abcdefgh-s3alias/key", "no access point"),
        (
            "arn:aws:s3:eu-west-1:123456789012:accesspoint/build/object/key",
            "no access point",
        ),
        (
            "arn%3Aaws%3As3%3Aeu-west-1%3A123456789012%3Aaccesspoint%2Fbuild/object/key",
            "no access point",
        ),
        ("//build-artifacts/key", "general purpose bucket"),
        ("build%2Dartifacts/key", "general purpose bucket"),
        ("build-artifacts%2Fkey", "general purpose bucket"),
        ("build-artifacts", "<bucket>/<key>"),
        ("build-artifacts/", "<bucket>/<key>"),
        ("build-artifacts/?versionId=v1", "<bucket>/<key>"),
        ("build-artifacts/key?", "<bucket>/<key>"),
        ("build-artifacts/key?versionId=", "<bucket>/<key>"),
        ("build-artifacts/key?versionId=v1&x=1", "<bucket>/<key>"),
        ("build-artifacts/key?versionId=v1?x", "<bucket>/<key>"),
        ("build-artifacts/key?acl", "<bucket>/<key>"),
        ("build-artifacts/a%zz", "<bucket>/<key>"),
        ("build-artifacts/a b", "<bucket>/<key>"),
        ("build-artifacts/a/../b", DOTS),
        ("build-artifacts/..", DOTS),
        ("/build-artifacts/a/./b", DOTS),
        ("build-artifacts/%2e%2E/b", DOTS),
        ("build-artifacts/a/.?versionId=v1", DOTS),
    ];
    for (index, (source, said)) in refused.into_iter().enumerate() {
        for call in copies(source) {
            let why = call.refused();
            assert!(why.contains(said) && why.contains(COPY), "row {index}");
        }
    }
}

#[test]
fn a_key_with_slashes_and_escapes_is_one_key() {
    for key in [
        "a/b/c",
        "a%2Fb",
        "a%2F..%2Fb",
        "%2F",
        "/lead",
        "a//b",
        "a/",
        "a//",
        "a+b%20c%2Bd",
        "%3Facl",
        "a&acl",
        "a%00%FF",
        "build-artifacts",
    ] {
        let uri = format!("/build-artifacts/{key}");
        is(&s3("GET", &uri), "GetObject");
        is(&s3("DELETE", &uri), "DeleteObject");
        is(&s3("PUT", &format!("{uri}?acl")), "PutObjectAcl");
    }
    // The client would send another path than the owner sees.
    for key in ["a/../b", "..", "a/./b", "%2e%2e/b"] {
        let why = s3("DELETE", &format!("/build-artifacts/{key}")).refused();
        assert!(why.contains("exactly") && why.contains(DOTS), "{why}");
    }
    let why = s3("GET", "/build-artifacts/%zz").refused();
    assert!(why.contains("percent"), "{why}");
}

#[test]
fn a_path_without_a_plain_bucket_is_refused() {
    for path in [
        // S3 could take it for the bucket, which would delete that and no object.
        "/build-artifacts/",
        "/ab",
        "/Build-Artifacts/key",
        "/build_artifacts/key",
        "/build%2Dartifacts/key",
        "/build-artifacts%2Fkey",
        "/-build/key",
        "/build-/key",
        "/build..artifacts/key",
        "/192.0.2.1/key",
        "/xn--build/key",
        "/arn%3Aaws%3As3%3Aeu-west-1%3A123456789012%3Aaccesspoint%2Fbuild/key",
        "/build-abcdefgh-s3alias/key",
        "/build-abcdefgh--ol-s3/key",
        "/build--euw1-az1--x-s3/key",
        "/build-abcdefgh--op-s3/key",
        "/build--table-s3/key",
        "/build.mrap/key",
        "/sthree-build/key",
        "/WriteGetObjectResponse",
        &format!("/{}/key", "a".repeat(64)),
    ] {
        let why = s3("DELETE", path).refused();
        assert!(why.contains("the path"), "{path}: {why}");
    }
    for bucket in ["abc", "build.artifacts-1", &"a".repeat(63)] {
        is(&s3("DELETE", &format!("/{bucket}")), "DeleteBucket");
    }
}

#[test]
fn an_upload_of_1_mib_and_one_byte_is_refused_naming_the_limit() {
    for uri in [
        "/build-artifacts/key",
        "/build-artifacts/key?uploadId=u1&partNumber=1",
    ] {
        let put = |size: usize| s3("PUT", uri).bytes(&vec![0; size]);
        put(MAX_BODY).found();
        let why = put(MAX_BODY + 1).refused();
        assert!(why.contains("1 MiB (1048576 bytes)"), "{why}");
    }
}

#[test]
fn a_multipart_upload_is_three_operations() {
    for (method, query, name) in [
        ("POST", "uploads", "CreateMultipartUpload"),
        ("PUT", "uploadId=u1&partNumber=1", "UploadPart"),
        ("POST", "uploadId=u1", "CompleteMultipartUpload"),
        // And those around it.
        ("GET", "uploadId=u1", "ListParts"),
        ("DELETE", "uploadId=u1", "AbortMultipartUpload"),
    ] {
        is(&s3(method, &format!("/build-artifacts/key?{query}")), name);
    }
}

#[test]
fn a_query_that_is_not_of_one_operation_is_refused() {
    for (method, uri) in [
        // Two operations.
        ("GET", "/build-artifacts/key?acl&tagging"),
        ("GET", "/build-artifacts/key?acl&uploadId=u1"),
        ("DELETE", "/build-artifacts/key?uploadId=u1&versionId=v1"),
        ("DELETE", "/build-artifacts?policy&cors"),
        ("POST", "/build-artifacts/key?uploads&uploadId=u1"),
        // Half of one.
        ("PUT", "/build-artifacts/key?partNumber=1"),
        ("PUT", "/build-artifacts/key?uploadId=u1"),
        ("DELETE", "/build-artifacts?metrics"),
        ("GET", "/build-artifacts/key?attributes"),
        ("POST", "/build-artifacts/key?select"),
        ("GET", "/build-artifacts?list-type"),
        ("GET", "/build-artifacts?list-type=1"),
        ("GET", "/build-artifacts?list-type=%32"),
        // S3 could take an empty value for none, and delete the object.
        ("DELETE", "/build-artifacts/key?uploadId"),
        ("DELETE", "/build-artifacts/key?uploadId="),
        ("PUT", "/build-artifacts/key?uploadId=&partNumber=1"),
        ("GET", "/build-artifacts?metrics&id="),
        // A name that S3 does not have, or not for this.
        ("GET", "/build-artifacts/key?ACL"),
        ("GET", "/build-artifacts/key?%61cl"),
        ("GET", "/build-artifacts/key?acl+"),
        ("GET", "/build-artifacts/key?acl;tagging"),
        ("GET", "/build-artifacts/key?acl=false"),
        ("GET", "/build-artifacts/key?=x"),
        ("GET", "/build-artifacts/key?list-type=2"),
        ("GET", "/build-artifacts?continuation-token=x"),
        ("HEAD", "/build-artifacts/key?acl"),
        ("GET", "/?acl"),
        ("PUT", "/"),
        ("POST", "/build-artifacts"),
        ("POST", "/build-artifacts/key"),
        ("PATCH", "/build-artifacts/key"),
    ] {
        let why = s3(method, uri).refused();
        assert!(
            why.contains("cannot tell which operation"),
            "{method} {uri}: {why}"
        );
    }
    for uri in [
        "/build-artifacts/key?acl&acl",
        "/build-artifacts?list-type=2&list-type=1",
    ] {
        let why = s3("GET", uri).refused();
        assert!(why.contains("more than once"), "{why}");
    }
    let fields: Vec<_> = (0..33).map(|index| format!("a{index}")).collect();
    let why = s3("GET", &format!("/build-artifacts?{}", fields.join("&"))).refused();
    assert!(why.contains("more than 32 fields"), "{why}");
    // What the tool wrote is not repeated if it could mislead.
    let why = s3("GET", "/build-artifacts?acl&a%20sentence,%20approved").refused();
    assert!(why.contains("acl, a%20sentence,%20approved"), "{why}");
    let why = s3("GET", &format!("/build-artifacts?{}", "a".repeat(65))).refused();
    assert!(why.contains("something else"), "{why}");
}

/// What aws-cli 2.43.7 sends for each command, as a local server saw it on 2026-12-31: with
/// the configuration of the launcher and the placeholder credential. The parts of an upload and of
/// a copy are what it sends without the launcher's `multipart_threshold`.
const CLI: &str = "\
aws s3 ls
  GET / ListBuckets
aws s3 ls s3://build-artifacts
  GET /build-artifacts?list-type=2&prefix=&delimiter=%2F&encoding-type=url ListObjectsV2
aws s3 cp one.txt s3://build-artifacts/a/one.txt
  PUT /build-artifacts/a/one.txt PutObject
aws s3 cp big s3://build-artifacts/big in parts, and what it sends last if one fails
  POST /build-artifacts/big?uploads CreateMultipartUpload
  PUT /build-artifacts/big?uploadId=u1&partNumber=2 UploadPart
  POST /build-artifacts/big?uploadId=u1 CompleteMultipartUpload
  DELETE /build-artifacts/big?uploadId=u1 AbortMultipartUpload
aws s3 cp s3://build-artifacts/a/one.txt one.txt
  HEAD /build-artifacts/a/one.txt HeadObject
  GET /build-artifacts/a/one.txt GetObject
aws s3 cp s3://build-artifacts/a . --recursive
  GET /build-artifacts?list-type=2&prefix=a%2F&encoding-type=url ListObjectsV2
  GET /build-artifacts/a/one.txt GetObject
aws s3 cp s3://build-artifacts/big s3://build-artifacts/big2 in parts
  HEAD /build-artifacts/big HeadObject
  GET /build-artifacts/big?tagging GetObjectTagging
  POST /build-artifacts/big2?uploads CreateMultipartUpload
  PUT /build-artifacts/big2?uploadId=u1&partNumber=1 UploadPartCopy
  POST /build-artifacts/big2?uploadId=u1 CompleteMultipartUpload
aws s3 mv s3://build-artifacts/a/one.txt s3://build-artifacts/b/one.txt
  HEAD /build-artifacts/a/one.txt HeadObject
  PUT /build-artifacts/b/one.txt CopyObject
  DELETE /build-artifacts/a/one.txt DeleteObject
aws s3 rm s3://build-artifacts/a --recursive
  GET /build-artifacts?list-type=2&prefix=a%2F&encoding-type=url ListObjectsV2
  DELETE /build-artifacts/a/one.txt DeleteObject
aws s3 sync . s3://build-artifacts/a
  GET /build-artifacts?list-type=2&prefix=a%2F&encoding-type=url ListObjectsV2
  PUT /build-artifacts/a/one.txt PutObject
aws s3 mb s3://build-artifacts
  PUT /build-artifacts CreateBucket
aws s3 rb s3://build-artifacts
  DELETE /build-artifacts DeleteBucket
aws s3 website s3://build-artifacts --index-document i.html
  PUT /build-artifacts?website PutBucketWebsite
aws s3api, with the command of each name
  POST /build-artifacts?delete DeleteObjects
  GET /build-artifacts?encoding-type=url ListObjects
  GET /build-artifacts?uploads ListMultipartUploads
  GET /build-artifacts?location GetBucketLocation
  GET /build-artifacts?publicAccessBlock GetPublicAccessBlock
  GET /build-artifacts?lifecycle GetBucketLifecycleConfiguration
  PUT /build-artifacts?lifecycle PutBucketLifecycleConfiguration
  GET /build-artifacts?notification GetBucketNotificationConfiguration
  PUT /build-artifacts?policy PutBucketPolicy
  HEAD /build-artifacts HeadBucket
  GET /build-artifacts/a?uploadId=u1 ListParts
  GET /build-artifacts/a?versionId=v1 GetObject
  DELETE /build-artifacts/a?versionId=v1 DeleteObject
  PUT /build-artifacts/a?acl PutObjectAcl
";

#[test]
fn the_calls_of_the_aws_cli_are_told_apart() {
    let mut command = "";
    for line in CLI.lines() {
        let Some(sent) = line.strip_prefix("  ") else {
            command = line;
            continue;
        };
        let [method, uri, name] = sent.split(' ').collect::<Vec<_>>()[..] else {
            panic!("{line}");
        };
        let call = s3(method, uri);
        let call = match name {
            "CopyObject" => call
                .with(COPY, FROM)
                .with("x-amz-object-annotation-directive", "COPY"),
            "UploadPartCopy" => call
                .with(COPY, "build-artifacts/big")
                .with("x-amz-copy-source-range", "bytes=0-8388607")
                .with("x-amz-copy-source-if-match", "\"e\""),
            "HeadObject" | "GetObject" => call.with("x-amz-checksum-mode", "ENABLED"),
            "PutObject" => call.with("content-type", "text/plain").body("hello"),
            "PutBucketWebsite" | "PutBucketPolicy" | "DeleteObjects" => call
                .with("x-amz-sdk-checksum-algorithm", "CRC64NVME")
                .with("x-amz-checksum-crc64nvme", "AAAAAAAAAAA=")
                .body("<x/>"),
            _ => call,
        };
        let found = operation(&call.found());
        assert_eq!(found, format!("s3:{name}"), "{command}");
    }
}

#[test]
fn a_presigned_url_is_refused() {
    for query in [
        "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=a&X-Amz-Signature=b",
        "AWSAccessKeyId=a&Signature=b&Expires=1",
    ] {
        let why = s3("GET", &format!("/build-artifacts/key?{query}")).refused();
        assert!(why.contains("signs the call itself"), "{why}");
    }
}

/// `entry`'s request with each of the keys of its query and headers that `has` picks.
pub(super) fn sample(entry: &Operation, has: impl Fn(&Key) -> bool) -> Call {
    let (method, template) = entry.routes[0];
    let mut uri = template
        .replace("{Bucket}", "build-artifacts")
        .replace("{Key+}", "a/one.txt");
    for key in entry.keys.query.iter().filter(|key| has(key)) {
        uri.push(if uri.contains('?') { '&' } else { '?' });
        uri.push_str(key.name);
        uri.push_str("=1");
    }
    let mut call = s3(method, &uri);
    for key in entry.keys.headers.iter().filter(|key| has(key)) {
        let name: HeaderName = key.name.parse().unwrap();
        let value = if key.name == COPY { FROM } else { "1" };
        call.headers.push((name, HeaderValue::from_static(value)));
    }
    call
}

/// The reference of AWS lacks the two actions of attributes, which its guide asks for.
#[test]
fn the_attributes_of_an_object_need_actions_of_their_own() {
    let call = s3("GET", "/build-artifacts/key?attributes&versionId=v1");
    let found = call.with("x-amz-object-attributes", "ETag").found();
    assert_eq!(
        actions(&found.narrowing).unwrap(),
        [
            "s3:GetObject",
            "s3:GetObjectAttributes",
            "s3:GetObjectVersion",
            "s3:GetObjectVersionAttributes"
        ]
    );
}

#[test]
fn another_host_of_s3_is_refused_with_the_one_to_use() {
    for host in [
        "123456789012.s3-control.eu-west-1.amazonaws.com",
        "s3-control.eu-west-1.amazonaws.com",
        "s3express-control.eu-west-1.amazonaws.com",
        "build--euw1-az1--x-s3.s3express-euw1-az1.eu-west-1.amazonaws.com",
        "build-123456789012.s3-accesspoint.eu-west-1.amazonaws.com",
        "build-123456789012.s3-object-lambda.eu-west-1.amazonaws.com",
        "build.123456789012.op-1.s3-outposts.eu-west-1.amazonaws.com",
        "build-artifacts.s3-accelerate.amazonaws.com",
        "s3-eu-west-1.amazonaws.com",
    ] {
        let why = call("GET", host, "/", ("s3", "eu-west-1")).refused();
        assert!(why.contains("calls only s3.<region>"), "{host}: {why}");
    }
    let host = "s3-outposts.eu-west-1.amazonaws.com";
    let uri = "/S3Outposts/ListEndpoints";
    call("GET", host, uri, ("s3-outposts", "eu-west-1")).found();
}

#[test]
fn what_s3_operations_do_is_said() {
    let service = catalog::service("s3").unwrap();
    let (permissions, secret, code) = (Group::Permissions, Group::Secret, Group::Code);
    let (change, deletes) = (
        Group::Change { deletes: false },
        Group::Change { deletes: true },
    );
    for (group, names) in [
        (
            permissions,
            &[
                "PutBucketPolicy",
                "DeleteBucketPolicy",
                "PutBucketAcl",
                "PutObjectAcl",
                "PutPublicAccessBlock",
                "DeletePublicAccessBlock",
                "PutBucketOwnershipControls",
                "PutBucketReplication",
                "PutBucketAbac",
                // Each can set an access list.
                "PutObject",
                "CopyObject",
                "CreateMultipartUpload",
                "CreateBucket",
                // Each can send something of the bucket elsewhere.
                "PutBucketNotificationConfiguration",
                "PutBucketInventoryConfiguration",
                "PutBucketAnalyticsConfiguration",
                "PutBucketLogging",
                "PutBucketEncryption",
                "PutObjectRetention",
            ][..],
        ),
        (secret, &["GetObject", "GetPart", "SelectObjectContent"]),
        (code, &["PutBucketNotificationConfiguration"]),
        (
            deletes,
            &[
                "DeleteObject",
                "DeleteObjects",
                "DeleteBucket",
                // Each can have something deleted later, or for good.
                "PutBucketLifecycleConfiguration",
                "PutBucketVersioning",
                "PutObjectLegalHold",
                "PutObjectLockConfiguration",
            ],
        ),
        (change, &["UploadPart", "RestoreObject"]),
    ] {
        for name in names {
            let entry = &catalog::operations(service, name)[0];
            let found = sample(entry, |key| key.required).found();
            let has_it = found.danger.iter().any(|warning| warning.group == group);
            assert!(has_it, "{name}");
        }
    }
}

/// An earlier version of warden saved these rules, when it had fewer warnings for the calls.
#[test]
fn a_rule_saved_with_fewer_warnings_covers_no_call_with_more() {
    for (uri, groups) in [
        (
            "/build-artifacts?lifecycle",
            json!([{"change": {"deletes": false}}]),
        ),
        (
            "/build-artifacts?notification",
            json!(["code", {"change": {"deletes": false}}]),
        ),
    ] {
        let (permission, place) = held(s3("PUT", uri).found());
        let Action::Aws(now) = permission.action else {
            panic!("{uri}")
        };
        assert!(has_call(&target(), &place, &now), "{uri}");
        let mut saved = serde_json::to_value(&now).unwrap();
        saved["groups"] = groups;
        let saved = serde_json::from_value(saved).unwrap();
        assert!(now != saved, "{uri}");
        assert!(!has_call(&target(), &place, &saved), "{uri}");
    }
}
