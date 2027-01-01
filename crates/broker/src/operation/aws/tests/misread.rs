//! Requests that AWS could read as another call than the owner is shown, or that would go to a
//! region or be signed in a way that the target does not have.

use super::super::{Whole, wire};
use super::{Call, EC2, FORM, JSON, actions, call, chosen, ec2, lambda, operation, target_in};

fn email(method: &str, uri: &str) -> Call {
    let host = "email.eu-west-1.amazonaws.com";
    call(method, host, uri, ("ses", "eu-west-1"))
}

#[test]
fn a_host_without_a_region_needs_us_east_1_if_the_service_has_regions() {
    let health = |host: &str| {
        call("POST", host, "/", ("health", "us-east-1"))
            .with("content-type", JSON)
            .with("x-amz-target", "AWSHealth_20160804.DescribeEvents")
    };
    let calls = [
        (
            call("DELETE", "s3.amazonaws.com", "/bucket", ("s3", "us-east-1")),
            "s3:DeleteBucket",
        ),
        (
            call(
                "POST",
                "sdb.amazonaws.com",
                "/v2/StartDomainExport",
                ("sdb", "us-east-1"),
            ),
            "sdb:StartDomainExport",
        ),
        (
            health("global.health.amazonaws.com"),
            "health:DescribeEvents",
        ),
        (
            health("health.us-east-1.amazonaws.com"),
            "health:DescribeEvents",
        ),
        (
            call("POST", "sts.amazonaws.com", "/", ("sts", "us-east-1"))
                .with("content-type", FORM)
                .body("Action=GetCallerIdentity"),
            "sts:GetCallerIdentity",
        ),
    ];
    for (call, name) in calls {
        assert_eq!(
            call.refused(),
            "the target build may not call us-east-1: its regions are eu-west-1",
            "{name}"
        );
        let found = call.at_target(&target_in("eu-west-1 us-east-1", ""));
        let found = found.unwrap_or_else(|why| panic!("{name}: {why}"));
        assert_eq!(operation(&found), name);
        assert_eq!(found.region, "us-east-1");
    }
}

#[test]
fn a_service_that_takes_a_token_is_refused() {
    let host = "codecatalyst.eu-west-1.amazonaws.com";
    assert_eq!(
        call("GET", host, "/session", ("codecatalyst", "eu-west-1")).refused(),
        "warden cannot sign calls to codecatalyst: the service takes a bearer token"
    );
}

#[test]
fn a_form_to_a_route_is_refused_however_it_is_said() {
    let send =
        email("POST", "/v2/email/outbound-emails").body("Action=SendRawEmail&RawMessage.Data=x");
    let good = send.clone().with("content-type", "application/json");
    assert_eq!(operation(&good.found()), "email:SendEmail");
    let utf8 = send
        .clone()
        .with("content-type", "Application/JSON; charset=utf-8");
    assert_eq!(operation(&utf8.found()), "email:SendEmail");
    // Each could be read as a form by a server that is not strict about the type.
    for media in [
        "application/x-www-form-urlencoded, application/json",
        "application/json, application/x-www-form-urlencoded",
        "application/json; charset=utf-8, application/x-www-form-urlencoded",
        "application/x-www-form-urlencoded charset=utf-8",
        "application/x-www-form-urlencoded,",
        "text/plain",
        "multipart/form-data",
        "application/json5",
    ] {
        let why = send.clone().with("content-type", media).refused();
        assert!(why.contains("application/json"), "{media}: {why}");
    }
    for call in [
        send.clone().with(
            "content-type",
            "application/x-www-form-urlencoded; charset=iso-8859-1",
        ),
        send.clone().with("content-type", FORM),
        send.clone()
            .with("content-type", "APPLICATION/X-WWW-FORM-URLENCODED ;a=b"),
        send.clone(),
        send.with("content-type", ""),
        good.clone()
            .at("/v2/email/outbound-emails?action=SendRawEmail"),
        good.clone()
            .at("/v2/email/outbound-emails?+Action=SendRawEmail"),
        good.at("/v2/email/outbound-emails?Action%00=SendRawEmail"),
    ] {
        call.refused();
    }
    // Without a body there is no form to read.
    email("GET", "/v2/email/account").found();
}

#[test]
fn an_unknown_path_is_named_with_the_keys_of_its_query() {
    // S3 has no such call: one that is none of its operations is refused.
    for (uri, name) in [
        ("/unlisted/", "lambda:PUT /unlisted/"),
        ("/unlisted/?", "lambda:PUT /unlisted/"),
        ("/unlisted/?policy", "lambda:PUT /unlisted/?policy"),
        ("/unlisted/?acl", "lambda:PUT /unlisted/?acl"),
        ("/unlisted/?b=secret&a&&b=1", "lambda:PUT /unlisted/?a&b"),
        // One name for each key, however it is escaped, and none that reads as two.
        ("/unlisted/?%61cl", "lambda:PUT /unlisted/?acl"),
        (
            "/unlisted/?a%26b&%0A+%20",
            "lambda:PUT /unlisted/?%0A++&a%26b",
        ),
    ] {
        let found = lambda("PUT", uri).found();
        assert_eq!(operation(&found), name, "{uri}");
        assert_eq!(actions(&found.narrowing), Err(Whole::Unknown));
    }
    assert_ne!(
        lambda("PUT", "/unlisted/?policy").found().authority,
        lambda("PUT", "/unlisted/?acl").found().authority
    );
    let broken = lambda("GET", "/unlisted?%zz").refused();
    assert!(broken.contains("percent"), "{broken}");
}

#[test]
fn an_unknown_path_with_a_long_name_is_refused() {
    let of_length = |len: usize| {
        let start = "GET /unlisted?";
        let key = "a".repeat(len - start.len());
        lambda("GET", &format!("/unlisted?{key}"))
    };
    of_length(wire::MAX_PATH_NAME).found();
    let why = of_length(wire::MAX_PATH_NAME + 1).refused();
    assert!(why.contains("longer than 1024 bytes"), "{why}");
}

#[test]
fn an_approval_is_for_one_version_of_a_query_api() {
    let delete = |rest: &str| {
        let host = "elasticloadbalancing.eu-west-1.amazonaws.com";
        call("POST", host, "/", ("elasticloadbalancing", "eu-west-1"))
            .with("content-type", FORM)
            .body(&format!("Action=DeleteLoadBalancer{rest}"))
    };
    let versions = ["", "&Version=2012-06-01", "&Version=2015-12-01"];
    let [none, classic, second] = versions.map(|version| delete(version).found());
    assert_eq!(classic.permission, second.permission);
    assert_ne!(classic.authority, second.authority);
    assert_ne!(classic.authority, none.authority);
    let same = delete("&LoadBalancerName=a&Version=2012-06-01").found();
    assert_eq!(classic.authority, same.authority);

    for bad in [
        "&Version=2012-06-01&Version=2015-12-01",
        "&Version=2012-06-01&version=2015-12-01",
        "&Version=",
        "&Version=2012%0A06",
        &format!("&Version={}", "1".repeat(33)),
    ] {
        let why = delete(bad).refused();
        assert!(why.contains("Version"), "{why}");
    }
}

#[test]
fn an_escaped_slash_that_could_mean_another_operation_is_refused() {
    let wickr = |uri: &str| {
        let host = "admin.wickr.eu-west-1.amazonaws.com";
        call("PATCH", host, uri, ("wickr", "eu-west-1"))
    };
    let gateway = |uri: &str| {
        let host = "apigateway.eu-west-1.amazonaws.com";
        call("DELETE", host, uri, ("apigateway", "eu-west-1"))
    };
    for (call, other) in [
        (wickr("/networks/n1%2Fsettings"), "UpdateNetworkSettings"),
        (gateway("/v2/apis/a1%2Fcors"), "DeleteCorsConfiguration"),
        (gateway("/v2/apis/a1%2fcors"), "DeleteCorsConfiguration"),
        // The catalog has no operation with this many parts.
        (gateway("/v2%2Fapis/a1"), "DeleteApi"),
        // A server can ignore the parts that are empty.
        (gateway("/v2/apis/a1%2Fcors%2F"), "DeleteCorsConfiguration"),
        (gateway("/v2/apis/a1%2F%2Fcors"), "DeleteCorsConfiguration"),
        (gateway("/v2/apis/%2Fa1%2Fcors"), "DeleteCorsConfiguration"),
        (gateway("/v2/apis/a1%2Fcors/"), "DeleteCorsConfiguration"),
        (wickr("/networks/n1%2Fsettings%2F"), "UpdateNetworkSettings"),
        (wickr("/networks/n1%2F%2Fsettings"), "UpdateNetworkSettings"),
    ] {
        let why = call.refused();
        assert!(
            why.contains("escaped slash") && why.contains(other),
            "{why}"
        );
    }
    for uri in [
        "/v2/apis/a1%2F..%2Fa2",
        "/v2/apis/a1%2F.",
        "/v2/apis/..%2Fa",
    ] {
        let why = gateway(uri).refused();
        assert!(why.contains("parts . or .."), "{why}");
    }
    // Which of the two it would be cannot be told.
    let templates = ["/a/{x}", "/a/{x}/{y+}", "/a/{z+}/c"];
    chosen(&templates, "/a/b%2Fc").unwrap_err();
    // Some templates end with a slash.
    chosen(&["/a/{x}", "/a/{x}/c/"], "/a/b%2Fc").unwrap_err();
    // One part and an empty one are the same call in both readings.
    let same = chosen(&["/a/{x}", "/a/{x}/c"], "/a/b%2F");
    assert_eq!(same, Ok(Some("/a/{x}")));

    // Read as a separator, the slash of an ARN makes a path that no operation has.
    let arn = "arn%3Aaws%3Akafka%3Aeu-west-1%3A123456789012%3Acluster%2Fbuild%2F1";
    let host = "kafka.eu-west-1.amazonaws.com";
    let uri = format!("/v1/clusters/{arn}");
    let found = call("GET", host, &uri, ("kafka", "eu-west-1")).found();
    assert_eq!(operation(&found), "kafka:DescribeCluster");
    // Both readings of an object's key are one operation, and it can have such parts.
    let host = "s3.eu-west-1.amazonaws.com";
    let found = call(
        "PUT",
        host,
        "/bucket/a%2F..%2Fb?tagging",
        ("s3", "eu-west-1"),
    )
    .found();
    assert_eq!(operation(&found), "s3:PutObjectTagging");
}

#[test]
fn the_slash_of_an_arn_is_no_separator_where_the_route_has_an_arn() {
    let namespaces = |value: &str| {
        let host = "s3tables.eu-west-1.amazonaws.com";
        let uri = format!("/namespaces/{value}");
        call("GET", host, &uri, ("s3tables", "eu-west-1"))
    };
    // Split at the slash, it has the parts of GetNamespace.
    let found = namespaces("arn%3Aaws%3As3tables%3Aeu-west-1%3A123456789012%3Abucket%2Fbuild");
    assert_eq!(operation(&found.found()), "s3tables:ListNamespaces");
    for value in [
        "build%2Fname",
        "arn%3Aaws%3As3tables%3Abucket%2Fbuild",
        "xarn%3Aaws%3As3tables%3Aeu-west-1%3A123456789012%3Abucket%2Fbuild",
    ] {
        let why = namespaces(value).refused();
        assert!(why.contains("GetNamespace"), "{why}");
    }

    let arn = "/a/arn:aws:x:eu-west-1:123456789012:type%2Fc";
    for name in ["{Arn}", "{tableARN}", "{resource-arn}", "{x_aRn}"] {
        let templates = [format!("/a/{name}"), format!("/a/{name}/c")];
        let [one, two] = templates.map(|template| &*template.leak());
        assert_eq!(chosen(&[one, two], arn), Ok(Some(one)));
    }
    // The slash of another part still counts.
    let templates = ["/a/{x}/{Arn}", "/a/{x}/b/{Arn}"];
    chosen(&templates, "/a/x%2Fb/arn:a:b:c:d:e%2Ff").unwrap_err();
    for name in ["{x}", "{ArnId}"] {
        let templates = [format!("/a/{name}"), format!("/a/{name}/c")];
        let [one, two] = templates.map(|template| &*template.leak());
        chosen(&[one, two], arn).unwrap_err();
    }
}

#[test]
fn only_the_query_fields_of_a_signature_are_refused() {
    let signin = |uri: &str| {
        let host = "signin.eu-west-1.amazonaws.com";
        call("POST", host, uri, ("signin", "eu-west-1"))
    };
    let found = signin("/v1/token?x-amz-client-auth-method=iam").found();
    assert_eq!(operation(&found), "signin:CreateOAuth2TokenWithIAM");
    for name in [
        "X-Amz-Algorithm",
        "X-Amz-Credential",
        "X-Amz-Date",
        "X-Amz-Expires",
        "X-Amz-SignedHeaders",
        "X-Amz-Signature",
        "X-Amz-Security-Token",
        "X-Amz-S3session-Token",
        "AWSAccessKeyId",
        "Signature",
        "SignatureVersion",
        "SignatureMethod",
    ] {
        for name in [name, &name.to_lowercase(), &format!("+{name}")] {
            let why = lambda("GET", &format!("/2015-03-31/functions?{name}=a")).refused();
            assert!(why.contains("signs the call itself"), "{why}");
            let why = ec2(&format!("Action=DescribeInstances&{name}=a")).refused();
            assert!(why.contains("signs the call itself"), "{why}");
        }
    }
}

#[test]
fn the_headers_of_warden_and_of_an_s3_session_are_refused() {
    for name in [
        "x-warden-agent",
        "x-warden-aws-regions",
        "warden-cloudflare-upload",
        "warden-agent",
        "x-amz-s3session-token",
    ] {
        let why = ec2("Action=DescribeInstances").with(name, "x").refused();
        assert!(why.contains(name), "{why}");
    }
}

#[test]
fn a_field_name_with_a_control_character_is_refused() {
    for name in ["Action%00", "%0AAction", "Other%7F", "Other%C2%85"] {
        let body = format!("Action=DescribeInstances&{name}=TerminateInstances");
        let why = ec2(&body).refused();
        assert!(why.contains("control character"), "{why}");
        let get = call("GET", EC2, &format!("/?{body}"), ("ec2", "eu-west-1"));
        assert!(get.refused().contains("control character"));
    }
}

#[test]
fn a_name_is_unknown_by_a_protocol_that_its_operation_does_not_speak() {
    let form = |name: &str| {
        let form = email("POST", "/").with("content-type", FORM);
        form.body(&format!("Action={name}")).found()
    };
    // Only the REST API has it.
    let found = form("CreateEmailIdentity");
    assert_eq!(operation(&found), "email:CreateEmailIdentity");
    assert_eq!(actions(&found.narrowing), Err(Whole::Unknown));
    // The query API has these, and the second is in the REST API too.
    for name in ["VerifyEmailIdentity", "SendEmail"] {
        assert!(actions(&form(name).narrowing).is_ok(), "{name}");
    }
}
