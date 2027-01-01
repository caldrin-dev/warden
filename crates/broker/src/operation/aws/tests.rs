use std::sync::Arc;

use http::uri::PathAndQuery;
use http::{HeaderName, HeaderValue, Method};
use warden_broker_proto::aws::catalog::{self, Operation};
use warden_broker_proto::operation::{Provider, Request, Transport};
use zeroize::Zeroizing;

use super::danger::Group;
use super::{
    Classification, Narrowing, SCOPE_REGION, SCOPE_SERVICE, Whole, classify, policy, routes, wire,
};
use crate::api::launch::Shown;
use crate::issuer::Issuer;
use crate::operation::permission::{Action, Permission};
use crate::policy::AwsTarget;
use crate::testkit::github_app::RSA2048_PKCS8;

mod ahead;
mod approval;
mod curated;
mod misread;
mod narrowing;
mod sent;
mod whole_catalog;
mod words;

const EC2: &str = "ec2.eu-west-1.amazonaws.com";
const FORM: &str = "application/x-www-form-urlencoded; charset=utf-8";
const JSON: &str = "application/x-amz-json-1.1";

/// The target `build` in `eu-west-1`, with `whole_role` if it is not empty.
pub(crate) fn target_with(whole_role: &str) -> AwsTarget {
    target_in("eu-west-1", whole_role)
}

/// The target `build` in `regions`, with `whole_role` if it is not empty.
pub(crate) fn target_in(regions: &str, whole_role: &str) -> AwsTarget {
    let issuer = Issuer::parse("issuer", |label| {
        Ok(Zeroizing::new(match label {
            "issuer" => "https://issuer.example.org".to_owned(),
            _ => String::from_utf8(RSA2048_PKCS8.to_vec()).unwrap(),
        }))
    });
    let make = AwsTarget::parse(&"build".parse().unwrap(), "item", |label| {
        let value = match label {
            "role_arn" => "arn:aws:iam::123456789012:role/warden-build",
            "regions" => regions,
            "max_window" => "1h",
            "whole_role" if !whole_role.is_empty() => whole_role,
            _ => return Ok(None),
        };
        Ok(Some(Zeroizing::new(value.to_owned())))
    });
    make.unwrap()(Arc::new(issuer.unwrap()), reqwest::Client::new())
}

fn target() -> AwsTarget {
    target_with("")
}

/// A request of a tool, as the launcher passes it on.
#[derive(Clone)]
pub(crate) struct Call {
    method: Method,
    host: String,
    uri: PathAndQuery,
    headers: Vec<(HeaderName, HeaderValue)>,
    body: Vec<u8>,
}

/// `method` to `uri` at `host`, signed for the service and the region of `scope`.
pub(crate) fn call(method: &str, host: &str, uri: &str, scope: (&str, &str)) -> Call {
    let bare = Call {
        method: method.parse().unwrap(),
        host: host.to_owned(),
        uri: uri.parse().unwrap(),
        headers: Vec::new(),
        body: Vec::new(),
    };
    bare.with("x-warden-aws-service", scope.0)
        .with("x-warden-aws-region", scope.1)
}

/// A form with `body` to EC2 in `eu-west-1`.
pub(crate) fn ec2(body: &str) -> Call {
    call("POST", EC2, "/", ("ec2", "eu-west-1"))
        .with("content-type", FORM)
        .body(body)
}

/// A JSON call to the service `prefix`, which signs as itself.
pub(crate) fn json(prefix: &str, x_amz_target: &str) -> Call {
    let host = format!("{prefix}.eu-west-1.amazonaws.com");
    call("POST", &host, "/", (prefix, "eu-west-1"))
        .with("content-type", JSON)
        .with("x-amz-target", x_amz_target)
        .body("{}")
}

pub(crate) fn lambda(method: &str, uri: &str) -> Call {
    let host = "lambda.eu-west-1.amazonaws.com";
    call(method, host, uri, ("lambda", "eu-west-1"))
}

fn cbor(uri: &str) -> Call {
    let host = "monitoring.eu-west-1.amazonaws.com";
    call("POST", host, uri, ("monitoring", "eu-west-1"))
        .with("smithy-protocol", "rpc-v2-cbor")
        .with("content-type", "application/cbor")
        .body("\u{1}")
}

impl Call {
    pub(crate) fn with(mut self, name: &'static str, value: &str) -> Self {
        let value = HeaderValue::from_str(value).unwrap();
        self.headers.push((HeaderName::from_static(name), value));
        self
    }

    fn without(mut self, name: &str) -> Self {
        self.headers.retain(|(n, _)| n.as_str() != name);
        self
    }

    /// What the owner is shown of it as a call of `action`. The two headers of the launcher are not
    /// sent, so they are no part of it.
    pub(crate) fn shown(&self, action: &Action) -> Shown {
        let sent = self.clone().without(SCOPE_REGION).without(SCOPE_SERVICE);
        sent.read(|request| Shown::of(request, action))
    }

    pub(crate) fn body(self, body: &str) -> Self {
        self.bytes(body.as_bytes())
    }

    pub(crate) fn bytes(mut self, body: &[u8]) -> Self {
        body.clone_into(&mut self.body);
        self
    }

    fn at(mut self, uri: &str) -> Self {
        self.uri = uri.parse().unwrap();
        self
    }

    /// What `read` makes of the request.
    pub(crate) fn read<T>(&self, read: impl FnOnce(Request<'_>) -> T) -> T {
        let headers: Vec<_> = self.headers.iter().map(|(n, v)| (n, v)).collect();
        read(Request {
            transport: Transport::Http,
            method: &self.method,
            host: Some(&self.host),
            path_and_query: &self.uri,
            headers: &headers,
            body: &self.body,
        })
    }

    pub(crate) fn at_target(&self, target: &AwsTarget) -> Result<Classification, String> {
        self.read(|request| classify(request, target))
    }

    #[track_caller]
    fn found(&self) -> Classification {
        match self.at_target(&target()) {
            Ok(found) => found,
            Err(why) => panic!("{} {} is refused: {why}", self.host, self.uri),
        }
    }

    #[track_caller]
    fn refused(&self) -> String {
        match self.at_target(&target()) {
            Ok(found) => panic!("{} {} is {}", self.host, self.uri, operation(&found)),
            Err(why) => why,
        }
    }
}

/// `service:Operation` of what was found.
fn operation(found: &Classification) -> String {
    match &found.permission.action {
        Action::Aws(call) => format!("{}:{}", call.service, call.operation),
        other => panic!("{other:?}"),
    }
}

/// The actions that a call is narrowed to, or why it is not.
fn actions(narrowing: &Narrowing) -> Result<Vec<&'static str>, Whole> {
    match narrowing {
        Narrowing::Actions(narrowed) => Ok(narrowed.actions().to_vec()),
        Narrowing::WholeRole(why) => Err(*why),
    }
}

#[test]
fn a_regional_host_names_service_and_region() {
    let found = ec2("Action=DescribeInstances&Version=2016-11-15").found();
    assert_eq!(
        (found.service.prefix, found.region.as_str()),
        ("ec2", "eu-west-1")
    );
    assert_eq!(operation(&found), "ec2:DescribeInstances");
    let provider = Provider::Aws {
        account: "123456789012".to_owned(),
        role: "warden-build".to_owned(),
        region: "eu-west-1".to_owned(),
    };
    assert_eq!(found.provider, provider);

    let host = "api.ecr.eu-west-1.amazonaws.com";
    let found = call("POST", host, "/", ("ecr", "eu-west-1"))
        .with("content-type", JSON)
        .with(
            "x-amz-target",
            "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken",
        )
        .found();
    assert_eq!(operation(&found), "api.ecr:GetAuthorizationToken");
}

#[test]
fn a_global_host_is_signed_for_us_east_1() {
    for (host, service) in [
        ("iam.amazonaws.com", "iam"),
        ("organizations.us-east-1.amazonaws.com", "organizations"),
    ] {
        let listed = match service {
            "iam" => call("POST", host, "/", (service, "us-east-1"))
                .with("content-type", FORM)
                .body("Action=ListRoles"),
            _ => call("POST", host, "/", (service, "us-east-1"))
                .with("content-type", JSON)
                .with("x-amz-target", "AWSOrganizationsV20161128.ListRoots"),
        };
        // The target does not have this region.
        assert_eq!(listed.found().region, "us-east-1", "{host}");
    }
}

#[test]
fn a_region_outside_the_target_is_refused() {
    let host = "ec2.eu-north-1.amazonaws.com";
    let other = call("POST", host, "/", ("ec2", "eu-north-1"))
        .with("content-type", FORM)
        .body("Action=DescribeInstances");
    assert_eq!(
        other.refused(),
        "the target build may not call eu-north-1: its regions are eu-west-1"
    );
}

#[test]
fn an_unknown_prefix_is_refused() {
    for host in [
        "foo.eu-west-1.amazonaws.com",
        "ec2.amazonaws.com",
        "amazonaws.com",
        "ec2.eu-west-1.amazonaws.com.example.org",
        "ec2.eu-west-1.notamazonaws.com",
        "ec2.eu-west-1.api.aws",
    ] {
        assert_eq!(
            call("GET", host, "/", ("ec2", "eu-west-1")).refused(),
            format!("warden does not know the AWS service at {host}")
        );
    }
}

#[test]
fn a_bucket_in_the_host_is_refused() {
    for host in [
        "bucket.s3.eu-west-1.amazonaws.com",
        "my.bucket.s3.eu-west-1.amazonaws.com",
        "bucket.s3.amazonaws.com",
    ] {
        let why = call("GET", host, "/key", ("s3", "eu-west-1")).refused();
        assert!(why.contains("use the path form"), "{why}");
    }
}

#[test]
fn a_dualstack_or_fips_host_is_refused() {
    for host in [
        "s3.dualstack.eu-west-1.amazonaws.com",
        "ec2-fips.eu-west-1.amazonaws.com",
        "fips.ec2.eu-west-1.amazonaws.com",
    ] {
        let why = call("GET", host, "/", ("ec2", "eu-west-1")).refused();
        assert!(why.contains("dual-stack or FIPS"), "{why}");
    }
}

#[test]
fn a_request_without_a_host_is_refused() {
    let why = ec2("Action=DescribeInstances").read(|mut request| {
        request.host = None;
        classify(request, &target()).map(|found| operation(&found))
    });
    assert_eq!(
        why.unwrap_err(),
        "a call to AWS must name the host that it goes to"
    );
}

#[test]
fn query_reads_action_from_the_form() {
    for body in [
        "Action=RunInstances&Version=2016-11-15&ImageId=ami-1",
        "Version=2016-11-15&Action=RunInstances",
        "%41ction=Run%49nstances",
    ] {
        assert_eq!(operation(&ec2(body).found()), "ec2:RunInstances", "{body}");
    }
    assert_eq!(
        ec2("Version=1").refused(),
        "the request has no Action field"
    );
}

#[test]
fn two_action_fields_are_refused() {
    let two = [
        ec2("Action=DescribeInstances&Action=TerminateInstances"),
        ec2("Action=DescribeInstances&Action=DescribeInstances"),
        ec2("Action=DescribeInstances&action=TerminateInstances"),
        ec2("Action=DescribeInstances&+Action=TerminateInstances"),
        ec2("Action=DescribeInstances").at("/?Action=TerminateInstances"),
        ec2("action=DescribeInstances"),
    ];
    for call in two {
        let why = call.refused();
        assert!(why.contains("more than one Action field"), "{why}");
    }
}

#[test]
fn an_action_in_the_query_string_is_read_for_get() {
    let get = call(
        "GET",
        EC2,
        "/?Action=DescribeInstances",
        ("ec2", "eu-west-1"),
    );
    assert_eq!(operation(&get.found()), "ec2:DescribeInstances");
    // A body could name another one.
    get.body("Action=TerminateInstances").refused();
}

#[test]
fn a_form_that_can_be_read_in_two_ways_is_refused() {
    let body = "Action=DescribeInstances";
    for call in [
        ec2(body).without("content-type"),
        ec2(body)
            .without("content-type")
            .with("content-type", "application/json"),
        // In this character set, the bytes are other letters.
        ec2(body).without("content-type").with(
            "content-type",
            "application/x-www-form-urlencoded; charset=ibm037",
        ),
        ec2(body).with("content-type", FORM),
        ec2(body).with("content-encoding", "gzip"),
        ec2(body).at("/other"),
        ec2("Action=Describe%00Instances"),
        ec2("Action=DescribeInstances%FF"),
        ec2("Action="),
        ec2(&format!("Action={}", "a".repeat(129))),
    ] {
        call.refused();
    }
}

#[test]
fn a_form_over_a_limit_is_refused_and_not_cut_short() {
    let fields = |count: usize| format!("Action=DescribeInstances{}", "&a=b".repeat(count - 1));
    ec2(&fields(wire::MAX_FIELDS)).found();
    let why = ec2(&fields(wire::MAX_FIELDS + 1)).refused();
    assert!(why.contains("more than 8192 fields"), "{why}");

    let start = "Action=DescribeInstances&a=";
    let long = |len: usize| format!("{start}{}", "b".repeat(len - start.len()));
    ec2(&long(wire::MAX_FORM)).found();
    let why = ec2(&long(wire::MAX_FORM + 1)).refused();
    assert!(why.contains("longer than 1048576 bytes"), "{why}");
}

#[test]
fn json_reads_the_target_header() {
    let found = json("dynamodb", "DynamoDB_20120810.GetItem").found();
    assert_eq!(operation(&found), "dynamodb:GetItem");
}

#[test]
fn a_target_for_another_prefix_is_refused() {
    for target in [
        "AmazonSSM.SendCommand",
        "DynamoDB_20111205.GetItem",
        "dynamodb_20120810.GetItem",
        "GetItem",
        ".GetItem",
        "DynamoDB_20120810.",
        "DynamoDB_20120810.Get Item",
        "DynamoDB_20120810.GetItem.PutItem",
    ] {
        json("dynamodb", target).refused();
    }
    let twice = json("dynamodb", "DynamoDB_20120810.GetItem")
        .with("x-amz-target", "DynamoDB_20120810.DeleteTable");
    assert!(twice.refused().contains("more than one x-amz-target"));
    let long = format!("DynamoDB_20120810.{}", "a".repeat(256));
    assert!(json("dynamodb", &long).refused().contains("too long"));
}

#[test]
fn a_json_request_without_a_target_is_refused() {
    let without = json("dynamodb", "x.y").without("x-amz-target");
    let why = without.refused();
    assert!(why.contains("X-Amz-Target"), "{why}");
}

#[test]
fn a_json_request_that_says_more_than_its_target_is_refused() {
    let good = json("dynamodb", "DynamoDB_20120810.GetItem");
    for call in [
        good.clone().at("/?Action=DeleteTable"),
        good.clone().at("/other"),
        good.clone()
            .without("content-type")
            .with("content-type", FORM),
        good.clone().without("content-type"),
        good.with("smithy-protocol", "rpc-v2-cbor"),
    ] {
        call.refused();
    }
}

#[test]
fn cbor_reads_the_path() {
    let path = "/service/GraniteServiceVersion20100801/operation/PutMetricData";
    let good = cbor(path);
    assert_eq!(operation(&good.found()), "monitoring:PutMetricData");
    for call in [
        cbor("/service/Other/operation/PutMetricData"),
        cbor("/service/GraniteServiceVersion20100801/operation/"),
        cbor("/service/GraniteServiceVersion20100801/operation/PutMetricData/x"),
        cbor("/prefix/service/GraniteServiceVersion20100801/operation/PutMetricData"),
        good.clone().at(&format!("{path}?Action=DeleteAlarms")),
        good.clone().without("content-type"),
        good.clone().without("smithy-protocol"),
        good.without("smithy-protocol")
            .with("smithy-protocol", "rpc-v2-json"),
    ] {
        call.refused();
    }
}

#[test]
fn a_service_is_not_read_by_a_protocol_that_it_does_not_speak() {
    let target = "AmazonSSM.SendCommand";
    for call in [
        ec2("Action=DescribeInstances").with("x-amz-target", target),
        ec2("Action=DescribeInstances").with("smithy-protocol", "rpc-v2-cbor"),
        lambda("GET", "/2015-03-31/functions").with("x-amz-target", target),
        lambda("GET", "/2015-03-31/functions?Action=Invoke"),
    ] {
        call.refused();
    }
}

#[test]
fn a_prefix_with_forms_and_routes_is_read_by_one_of_them() {
    let email = |method: &str, uri: &str| {
        let host = "email.eu-west-1.amazonaws.com";
        call(method, host, uri, ("ses", "eu-west-1"))
    };
    let form = email("POST", "/")
        .with("content-type", FORM)
        .body("Action=ListIdentities");
    assert_eq!(operation(&form.found()), "email:ListIdentities");
    let route = email("POST", "/v2/email/list-identities");
    assert_eq!(operation(&route.found()), "email:ListEmailIdentities");
    let both = route.with("content-type", FORM);
    assert!(
        both.body("Action=ListIdentities")
            .refused()
            .contains("more than one way")
    );
}

#[test]
fn rest_matches_method_and_template() {
    for (method, uri, name) in [
        ("GET", "/2015-03-31/functions/build", "GetFunction"),
        ("DELETE", "/2015-03-31/functions/build", "DeleteFunction"),
        ("POST", "/2015-03-31/functions/build/invocations", "Invoke"),
        (
            "GET",
            "/2015-03-31/functions/arn%3Aaws%3Alambda%3Aeu-west-1%3A123456789012%3Afunction%3Aa%2Fb",
            "GetFunction",
        ),
        // AWS decodes the parts that are not labels too.
        (
            "GET",
            "/2015-03-31/functi%6Fns/build?Qualifier=1",
            "GetFunction",
        ),
    ] {
        let found = lambda(method, uri).found();
        assert_eq!(
            operation(&found),
            format!("lambda:{name}"),
            "{method} {uri}"
        );
    }
    assert!(
        lambda("GET", "/2015-03-31/functions/%zz")
            .refused()
            .contains("percent")
    );
    lambda("OPTIONS", "/2015-03-31/functions").refused();
}

/// An operation `name` whose one route is `template`.
fn route(name: &'static str, template: &'static str) -> (&'static Operation, &'static str) {
    let operation = Operation {
        name,
        routes: &[],
        actions: &[],
        target_prefixes: &[],
        form: false,
        sensitive_output: false,
        unsigned: false,
    };
    (Box::leak(Box::new(operation)), template)
}

/// The operation of `uri` among `templates`, each named by itself.
fn chosen(templates: &[&'static str], uri: &str) -> Result<Option<&'static str>, String> {
    let given = templates.iter().map(|template| route(template, template));
    let found = routes::choose(given, &uri.parse().unwrap(), routes::Parts::Filled)?;
    Ok(found.map(|operation| operation.name))
}

#[test]
fn rest_prefers_the_longest_literal_match() {
    for (templates, uri, expected) in [
        (["/a/{x}", "/a/b"], "/a/b", "/a/b"),
        (["/a/{x}", "/a/b"], "/a/c", "/a/{x}"),
        (["/a/{x+}", "/a/{x}"], "/a/b", "/a/{x}"),
        (["/a/{x+}", "/a/{x}"], "/a/b/c", "/a/{x+}"),
        (["/a/{x+}", "/a/{x+}/end"], "/a/b/c/end", "/a/{x+}/end"),
        (["/a", "/a?k"], "/a?k", "/a?k"),
        (["/a", "/a?k"], "/a?other", "/a"),
        (["/a", "/a?k=v"], "/a?k=v&z=1", "/a?k=v"),
        (["/a", "/a?k=v"], "/a?k=w", "/a"),
    ] {
        for templates in [templates, [templates[1], templates[0]]] {
            assert_eq!(
                chosen(&templates, uri),
                Ok(Some(expected)),
                "{templates:?} {uri}"
            );
        }
    }
    for uri in ["/a", "/a/", "/a//", "/b/c", "/a/b/c"] {
        assert_eq!(chosen(&["/a/{x}"], uri), Ok(None), "{uri}");
    }
    for uri in ["/a", "/a/", "/a//"] {
        assert_eq!(chosen(&["/a/{x+}"], uri), Ok(None), "{uri}");
    }
}

/// `docs/aws.md` and `warden prime` say which commands work.
#[test]
fn the_calls_of_s3_that_the_docs_name_are_told_apart_or_refused() {
    for (method, uri, name) in [
        ("GET", "/", None),
        ("GET", "/bucket/key", None),
        ("PUT", "/bucket/key", None),
        ("DELETE", "/bucket/key", None),
        ("GET", "/bucket?list-type=2&prefix=a", Some("ListObjectsV2")),
        ("HEAD", "/bucket/key", Some("HeadObject")),
        ("GET", "/bucket?acl", Some("GetBucketAcl")),
        ("GET", "/bucket?tagging", Some("GetBucketTagging")),
        ("GET", "/bucket/key?tagging", Some("GetObjectTagging")),
        ("GET", "/bucket/key?acl", Some("GetObjectAcl")),
        ("GET", "/bucket?policy", Some("GetBucketPolicy")),
        ("GET", "/bucket?versioning", Some("GetBucketVersioning")),
        ("GET", "/bucket?lifecycle", None),
        ("PUT", "/bucket?lifecycle", None),
        ("GET", "/bucket?notification", None),
        ("PUT", "/bucket?notification", None),
        ("GET", "/bucket?analytics&id=a", None),
        ("GET", "/bucket?intelligent-tiering&id=a", None),
        ("GET", "/bucket?inventory&id=a", None),
        ("GET", "/bucket?metrics&id=a", None),
        ("GET", "/bucket/key?annotation", None),
        ("PUT", "/bucket/key?partNumber=1&uploadId=a", None),
        ("GET", "/bucket/key?uploadId=a", None),
        ("DELETE", "/bucket/key?uploadId=a", None),
    ] {
        let found = of_s3(method, uri);
        let name = name.map(|name| format!("s3:{name}"));
        assert_eq!(found, name, "{method} {uri}");
    }

    // The docs name every kind that is refused, so another one has to be added there.
    for entry in catalog::routes(catalog::service("s3").unwrap()) {
        let is_told_apart = entry.routes.iter().all(|(method, template)| {
            let uri = template.replace("{Bucket}", "b").replace("{Key+}", "k");
            of_s3(method, &uri).is_some()
        });
        let is_named = match entry.name {
            "GetObject"
            | "PutObject"
            | "CopyObject"
            | "DeleteObject"
            | "ListBuckets"
            | "ListDirectoryBuckets"
            | "AbortMultipartUpload"
            | "ListParts"
            | "UploadPart"
            | "UploadPartCopy" => true,
            name => [
                "Lifecycle",
                "Notification",
                "Analytics",
                "IntelligentTiering",
                "Inventory",
                "Metrics",
                "Annotation",
            ]
            .iter()
            .any(|kind| name.contains(kind)),
        };
        assert!(is_told_apart || is_named, "{}", entry.name);
    }
}

/// The operation that a call to S3 is told to be, or `None` if it is refused.
fn of_s3(method: &str, uri: &str) -> Option<String> {
    let host = "s3.eu-west-1.amazonaws.com";
    let found = call(method, host, uri, ("s3", "eu-west-1")).at_target(&target());
    found.map(|found| operation(&found)).ok()
}

#[test]
fn a_call_that_two_routes_match_equally_is_refused_naming_both() {
    for (templates, uri) in [
        (["/{b}/{k+}", "/{c}/{l+}"], "/b/k"),
        (["/a/{x}/c", "/a/b/{y}"], "/a/b/c"),
        (["/a?j", "/a?k"], "/a?j&k"),
        (["/a/b", "/a/{x}?k"], "/a/b?k"),
    ] {
        let why = chosen(&templates, uri).unwrap_err();
        assert!(templates.iter().all(|name| why.contains(name)), "{why}");
    }
    // Which of the two values counts is for the server to say.
    let why = chosen(&["/a?k=v", "/a?k=w"], "/a?k=v&k=w").unwrap_err();
    assert!(why.contains("more than once"), "{why}");

    // An object is deleted and an upload is ended by the same method and path.
    let host = "s3.eu-west-1.amazonaws.com";
    let why = call("DELETE", host, "/bucket/key", ("s3", "eu-west-1")).refused();
    assert!(
        why.contains("AbortMultipartUpload") && why.contains("DeleteObject"),
        "{why}"
    );
}

#[test]
fn the_route_tells_apart_two_apis_that_need_different_actions() {
    let associate = |version: &str| {
        let host = "es.eu-west-1.amazonaws.com";
        let uri = format!("/{version}/packages/associate/F1/logs");
        let found = call("POST", host, &uri, ("es", "eu-west-1")).found();
        assert_eq!(operation(&found), "es:AssociatePackage");
        actions(&found.narrowing).unwrap()
    };
    assert_eq!(associate("2021-01-01"), ["es:AssociatePackage"]);
    assert_eq!(
        associate("2015-01-01"),
        ["es:AssociatePackage", "iam:PassRole"]
    );
}

#[test]
fn the_tools_own_scope_must_agree() {
    let signed = |service: &str, region: &str| {
        call("POST", EC2, "/", (service, region))
            .with("content-type", FORM)
            .body("Action=DescribeInstances")
    };
    signed("ec2", "eu-west-1").found();
    assert_eq!(
        signed("ec2", "us-east-1").refused(),
        "the tool signed this call for ec2 in us-east-1, but ec2.eu-west-1.amazonaws.com is ec2 \
         in eu-west-1"
    );
    let why = signed("sts", "eu-west-1").refused();
    assert!(why.contains("for sts in eu-west-1"), "{why}");
    let why = signed("ec2 in eu-west-1, approved", "eu-west-1").refused();
    assert!(why.contains("for something else in eu-west-1"), "{why}");

    let good = signed("ec2", "eu-west-1");
    for name in ["x-warden-aws-region", "x-warden-aws-service"] {
        let why = good.clone().without(name).refused();
        assert!(
            why.contains("does not say which region and service"),
            "{why}"
        );
        assert!(
            good.clone()
                .with(name, "ec2")
                .refused()
                .contains("more than one")
        );
    }
    // CloudWatch signs with another name than IAM has for it.
    let metrics = cbor("/service/GraniteServiceVersion20100801/operation/ListMetrics");
    metrics.found();
}

#[test]
fn a_request_with_a_signature_or_a_method_of_its_own_is_refused() {
    let good = ec2("Action=DescribeInstances");
    for name in [
        "x-amz-security-token",
        "x-amz-date",
        "x-amz-content-sha256",
        "x-http-method-override",
    ] {
        let why = good.clone().with(name, "x").refused();
        assert!(why.contains(name), "{why}");
    }
    good.clone().with("accept-encoding", "gzip").refused();
    good.clone().with("accept-encoding", "identity").found();
    for uri in [
        "/?X-Amz-Signature=a",
        "/?x-amz-security-token=a",
        "/?%58-Amz-Date=a",
    ] {
        good.clone().at(uri).refused();
    }
    // The client would send another path than the owner sees.
    assert!(
        lambda("GET", "/2015-03-31/functions/a/..")
            .refused()
            .contains("exactly")
    );
}

#[test]
fn an_unknown_operation_of_a_known_service_is_whole_role_unknown() {
    for (call, name) in [
        (ec2("Action=MakeCoffee"), "ec2:MakeCoffee"),
        // AWS has the name in another case.
        (ec2("Action=describeinstances"), "ec2:describeinstances"),
        (
            json("dynamodb", "DynamoDB_20120810.MakeCoffee"),
            "dynamodb:MakeCoffee",
        ),
        (
            cbor("/service/GraniteServiceVersion20100801/operation/MakeCoffee"),
            "monitoring:MakeCoffee",
        ),
        (
            lambda("GET", "/2015-03-31/unlisted?secret=1"),
            "lambda:GET /2015-03-31/unlisted?secret",
        ),
    ] {
        let found = call.found();
        assert_eq!(operation(&found), name);
        assert_eq!(actions(&found.narrowing), Err(Whole::Unknown), "{name}");
        assert!(policy(&found.narrowing).is_none());
        let groups: Vec<_> = found.danger.iter().map(|warning| warning.group).collect();
        assert_eq!(groups, [Group::WholeRole, Group::Change { deletes: false }]);
    }
}
