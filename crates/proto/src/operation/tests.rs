use super::{Operation, OperationAccess, Principal, Provider, Request, Scope, Transport};
use crate::launch::call::Shown;
use http::{HeaderName, HeaderValue, Method, header::CONTENT_TYPE, uri::PathAndQuery};
use proptest::prelude::*;

const NOW: i64 = 1_700_000_001;
const VECTOR: &str = include_str!("../../../../fuzz/seeds/proxy_operation/nomad");
static POST: Method = Method::POST;
static PATH: PathAndQuery = PathAndQuery::from_static("/v1/jobs?region=global&namespace=build");
static NAME: HeaderName = CONTENT_TYPE;
static VALUE: HeaderValue = HeaderValue::from_static("application/json");
static HEADERS: [(&HeaderName, &HeaderValue); 1] = [(&NAME, &VALUE)];

fn request() -> Request<'static> {
    Request {
        transport: Transport::Http,
        method: &POST,
        host: None,
        path_and_query: &PATH,
        headers: &HEADERS,
        body: b"{}",
    }
}

fn approved() -> Operation {
    Operation::parse(VECTOR.trim_end().as_bytes(), NOW).unwrap()
}

/// The digests are those of the version before requests had a host.
#[test]
fn a_request_without_a_host_hashes_as_before() {
    let exec = Request {
        transport: Transport::WebSocket,
        method: &Method::GET,
        path_and_query: &PathAndQuery::from_static("/v1/client/allocation/a/exec?task=web"),
        headers: &[],
        body: b"",
        ..request()
    };
    for (request, digest) in [
        (
            request(),
            "07eea9ee6b7b47bb27878cd918511e8dd771bbdcd9f0c8739811529406b1e598",
        ),
        (
            exec,
            "208c7bda32e41fa248a7cf48bb494cabd4994250753824bbf169499687464938",
        ),
    ] {
        assert_eq!(request.digest().unwrap().as_str(), digest);
    }
}

#[test]
fn the_host_is_bound() {
    let to = |host| {
        Request {
            host: Some(host),
            ..request()
        }
        .digest()
    };
    // Computed apart from this code, as docs/proxy-operation.md describes it.
    assert_eq!(
        to("ec2.eu-west-1.amazonaws.com").unwrap().as_str(),
        "734922507e9f92d6737c15c242af3ef4de3e9639bcba92e51b339ae4b29b7bb4"
    );
    // 253 bytes, of labels of at most 63.
    let label = "a".repeat(63);
    let longest = format!("{label}.{label}.{label}.{}", "a".repeat(61));
    let widest = format!("{label}.amazonaws.com");
    let hosts = [
        "ec2.eu-west-1.amazonaws.com",
        "iam.amazonaws.com",
        &longest,
        &widest,
    ];
    let mut digests = std::collections::HashSet::from([request().digest().unwrap().to_string()]);
    for host in hosts {
        assert!(digests.insert(to(host).unwrap().to_string()), "{host}");
    }
    for host in [
        "",
        "EC2.amazonaws.com",
        "ec2.amazonaws.com:443",
        "ec2.amazonaws.com.",
        ".amazonaws.com",
        "ec2..amazonaws.com",
        "-ec2.amazonaws.com",
        "ec2.amazonaws.com-",
        "ec2-.amazonaws.com",
        "ec2_a.amazonaws.com",
        "*.amazonaws.com",
        "ec2.amazonaws.com/",
        "user@ec2.amazonaws.com",
        "ec2.amazonaws.com\n",
        "\u{e9}c2.amazonaws.com",
        "[::1]",
        &format!("{longest}a"),
        &format!("a{widest}"),
    ] {
        assert!(to(host).is_err(), "{host:?}");
    }
}

#[test]
fn matches_independent_v1_commitment() {
    let operation = approved();
    operation.verify(operation.scope(), request(), NOW).unwrap();
    assert_eq!(
        operation.digest().as_str(),
        "a4bbe401f905182d44755348b6278376691cf8fb6585c201c67ced1927873b15"
    );
}

/// An app is named by its ID alone, so a name in its place is no envelope.
#[test]
fn an_app_is_named_by_its_id() {
    let of = |principal: &str| {
        let wire = VECTOR
            .trim_end()
            .replacen(r#"{"agent":"build-agent"}"#, principal, 1);
        Operation::parse(wire.as_bytes(), NOW)
    };
    let id = "9".repeat(32);
    let operation = of(&format!(r#"{{"launcher":"{id}"}}"#)).unwrap();
    assert_eq!(
        operation.scope().principal,
        Principal::Launcher(id.parse().unwrap())
    );
    assert_ne!(operation.digest(), approved().digest());
    assert!(of(r#"{"launcher":"desk-app"}"#).is_err());
}

#[test]
fn changing_any_scope_field_invalidates_approval() {
    let original = approved();
    for (before, after) in [
        ("aaaaaaaa", "bbbbbbbb"),
        ("agent\":", "delegate\":"),
        ("build-agent", "test-agent"),
        ("11111111", "1111111a"),
        ("22222222", "2222222a"),
        ("33333333", "3333333a"),
        ("example/service", "example/other"),
        ("cluster", "staging"),
        ("\"build\"", "\"test\""),
        ("global", "west"),
        ("dddddddd", "ddddddda"),
        ("eeeeeeee", "eeeeeeea"),
        ("ffffffff", "fffffffa"),
        ("44444444", "4444444a"),
        ("55555555", "5555555a"),
        ("1700000000", "1700000001"),
        ("1700000300", "1700000200"),
        ("1700000900", "1700000800"),
    ] {
        let wire = VECTOR.trim_end().replacen(before, after, 1);
        let changed = Operation::parse(wire.as_bytes(), NOW).unwrap();
        assert_ne!(original.digest(), changed.digest(), "{before}");
        assert!(
            original.verify(changed.scope(), request(), NOW).is_err(),
            "{before}"
        );
    }
}

#[test]
fn binds_exact_forwarded_bytes_and_transport() {
    let operation = approved();
    let scope = operation.scope();
    let first = (&NAME, &VALUE);
    let second = (&NAME, &HeaderValue::from_static("application/octet-stream"));
    for changed in [
        Request {
            method: &Method::PUT,
            ..request()
        },
        Request {
            path_and_query: &PathAndQuery::from_static("/v1/job?region=global&namespace=build"),
            ..request()
        },
        Request {
            path_and_query: &PathAndQuery::from_static("/v1/jobs?namespace=build&region=global"),
            ..request()
        },
        Request {
            headers: &[(&http::header::ACCEPT, &VALUE)],
            ..request()
        },
        Request {
            headers: &[second],
            ..request()
        },
        Request {
            body: b"{ }",
            ..request()
        },
    ] {
        assert_ne!(
            operation.digest(),
            Operation::bind(scope, changed, NOW).unwrap().digest()
        );
        assert!(operation.verify(scope, changed, NOW).is_err());
    }
    let get = Request {
        method: &Method::GET,
        headers: &[first, second],
        body: b"",
        ..request()
    };
    let http = Operation::bind(scope, get, NOW).unwrap();
    for changed in [
        Request {
            headers: &[first],
            ..get
        },
        Request {
            headers: &[second, first],
            ..get
        },
        Request {
            transport: Transport::WebSocket,
            ..get
        },
    ] {
        assert_ne!(
            http.digest(),
            Operation::bind(scope, changed, NOW).unwrap().digest()
        );
    }
}

#[test]
fn rejects_untrusted_or_ambiguous_envelopes() {
    for (before, after) in [
        ("\"version\":1", "\"version\":2"),
        ("\"version\":1", "\"version\":1,\"extra\":1"),
        ("\"version\":1", "\"version\":1,\"version\":1"),
        ("\"version\":1", "\"version\": 1"),
        (
            "22222222222222222222222222222222",
            "11111111111111111111111111111111",
        ),
        ("example/service", "Example/service"),
        ("nomad", "unrecognized"),
        ("global", ""),
        ("\"build\"", "\"bad/name\""),
        ("eeeeeeee", "EEEEEEEE"),
        ("ffffffff", ""),
        ("07eea9ee", "Z7eea9ee"),
        ("1700000900", "1700000100"),
        ("1700000000", "0"),
    ] {
        let wire = VECTOR.trim_end().replacen(before, after, 1);
        assert!(Operation::parse(wire.as_bytes(), NOW).is_err(), "{before}");
    }
}

#[test]
fn accepts_only_nomad_names_within_protocol_limits() {
    let longest = "A9._-xyz".repeat(16);
    let oversized = "a".repeat(129);
    for (field, name, accepted) in [
        ("build", "*", true),
        ("global", "*", false),
        ("build", longest.as_str(), true),
        ("global", longest.as_str(), true),
        ("build", oversized.as_str(), false),
        ("global", oversized.as_str(), false),
    ] {
        let wire = VECTOR
            .trim_end()
            .replacen(&format!("\"{field}\""), &format!("\"{name}\""), 1);
        assert_eq!(
            Operation::parse(wire.as_bytes(), NOW).is_ok(),
            accepted,
            "{field} {name}"
        );
    }
}

#[test]
fn dispatch_window_is_half_open_even_after_approval() {
    let approved = approved();
    let mut shared_deadline = approved.scope().clone();
    shared_deadline.end_before = shared_deadline.dispatch_before;
    let shared = Operation::bind(&shared_deadline, request(), NOW).unwrap();
    for (now, live) in [
        (1_699_999_999, false),
        (1_700_000_000, true),
        (1_700_000_299, true),
        (1_700_000_300, false),
        (i64::MAX, false),
    ] {
        assert_eq!(
            approved.verify(approved.scope(), request(), now).is_ok(),
            live
        );
        assert_eq!(Operation::parse(&approved.encode(), now).is_ok(), live);
        assert_eq!(
            shared.verify(&shared_deadline, request(), now).is_ok(),
            live
        );
    }
}

#[test]
fn refuses_reserved_input_without_echoing_values() {
    let operation = approved();
    let value = HeaderValue::from_static("sensitive-example");
    for name in [
        "Authorization",
        "Connection",
        "Content-Length",
        "Cookie",
        "Host",
        "Keep-Alive",
        "Proxy-Authorization",
        "Proxy-Connection",
        "TE",
        "Trailer",
        "Transfer-Encoding",
        "Upgrade",
        "X-Nomad-Token",
        "Sec-WebSocket-Key",
        "Sec-WebSocket-Version",
    ] {
        let bad = Request {
            headers: &[(&name.parse().unwrap(), &value)],
            ..request()
        };
        let error = Operation::bind(operation.scope(), bad, NOW).unwrap_err();
        assert!(!error.to_string().contains("sensitive-example"));
    }
    for bad in [
        Request {
            method: &Method::CONNECT,
            ..request()
        },
        Request {
            path_and_query: &PathAndQuery::from_static("//elsewhere"),
            ..request()
        },
        Request {
            path_and_query: &PathAndQuery::from_static("*"),
            ..request()
        },
        Request {
            path_and_query: &format!("/{}", "x".repeat(8192)).parse().unwrap(),
            ..request()
        },
        Request {
            transport: Transport::WebSocket,
            body: b"",
            ..request()
        },
        Request {
            transport: Transport::WebSocket,
            method: &Method::GET,
            ..request()
        },
    ] {
        assert!(Operation::bind(operation.scope(), bad, NOW).is_err());
    }
}

/// A broker that does not store the name of the job leaves it out.
#[test]
fn the_summary_names_the_job_of_the_body() {
    let scope = approved().scope().clone();
    let stored = serde_json::json!({"provider":scope.provider,"target":scope.target,
        "repository":scope.repository,"project":scope.project,"transport":"http","method":"PUT",
        "path":"/v1/jobs","digest":approved().digest(),"generation":scope.generation,
        "deployment":false,"logs":false});
    let mut access: OperationAccess = serde_json::from_value(stored).unwrap();
    assert_eq!(access.summary(), "Nomad call on cluster: PUT /v1/jobs");
    access.job = Some("web".to_owned());
    assert_eq!(
        access.summary(),
        "Nomad call on cluster for job web: PUT /v1/jobs"
    );
}

/// Stored approvals hold this digest, so a new provider must not change it.
#[test]
fn a_nomad_operation_keeps_its_digest() {
    let mut scope = approved().scope().clone();
    scope.provider = Some(Provider::Nomad {
        namespace: "*".to_owned(),
        region: "west".to_owned(),
    });
    let operation = Operation::bind(&scope, request(), NOW).unwrap();
    assert_eq!(
        operation.digest().as_str(),
        "cd260d78203bbb5f3c9d606b109e4847b7d905e93e41da713cd0ea54447d93c9"
    );
}

/// An operation for the tailnet that `provider` names, as it is stored.
fn on_tailnet(provider: &str) -> Result<Operation, crate::ParseError> {
    let nomad = r#"{"nomad":{"namespace":"build","region":"global"}}"#;
    let wire = VECTOR.trim_end().replacen(nomad, provider, 1);
    assert_ne!(wire, VECTOR.trim_end());
    Operation::parse(wire.as_bytes(), NOW)
}

#[test]
fn a_tailscale_provider_round_trips() {
    const STORED: &str = r#"{"tailscale":{"tailnet":"example.ts.net"}}"#;
    let provider: Provider = serde_json::from_str(STORED).unwrap();
    assert_eq!(serde_json::to_string(&provider).unwrap(), STORED);
    assert_eq!(provider.name(), "Tailscale");
    assert_eq!(on_tailnet(STORED).unwrap().scope().provider, Some(provider));
}

#[test]
fn an_aws_provider_has_an_account_a_role_name_and_a_region() {
    let stored = |account: &str, role: &str, region: &str| {
        format!(r#"{{"aws":{{"account":"{account}","role":"{role}","region":"{region}"}}}}"#)
    };
    let good = stored("123456789012", "warden-build", "eu-west-1");
    let provider: Provider = serde_json::from_str(&good).unwrap();
    assert_eq!(serde_json::to_string(&provider).unwrap(), good);
    assert_eq!(provider.name(), "AWS");
    // The stored form is what the helper puts in the place of the provider.
    assert_eq!(on_tailnet(&good).unwrap().scope().provider, Some(provider));
    for (account, role, region) in [
        ("12345678901", "warden-build", "eu-west-1"),
        ("12345678901x", "warden-build", "eu-west-1"),
        ("123456789012", "", "eu-west-1"),
        ("123456789012", "ops/warden-build", "eu-west-1"),
        ("123456789012", "warden build", "eu-west-1"),
        ("123456789012", "warden-build", ""),
        ("123456789012", "warden-build", "eu-west-1.example"),
        ("123456789012", "warden-build", "EU-WEST-1"),
    ] {
        let bad = stored(account, role, region);
        assert!(
            on_tailnet(&bad).is_err(),
            "role {role:?}, region {region:?}"
        );
    }
}

#[test]
fn a_tailnet_with_a_slash_is_refused() {
    let longest = "a".repeat(253);
    for (tailnet, accepted) in [
        ("example.ts.net", true),
        ("T1234CNTRL", true),
        ("-", true),
        (longest.as_str(), true),
        ("example/other", false),
        ("example%2Fother", false),
        ("user@example.com", false),
        ("*", false),
        ("", false),
        (&format!("{longest}a"), false),
    ] {
        let provider = format!(r#"{{"tailscale":{{"tailnet":"{tailnet}"}}}}"#);
        assert_eq!(on_tailnet(&provider).is_ok(), accepted, "{tailnet}");
    }
    assert!(on_tailnet(r#"{"tailscale":{"tailnet":"example","region":"a"}}"#).is_err());
}

/// The digests were computed without this code. Those of approvals that are stored depend on
/// every byte, so what a launcher's call adds must not show in them.
#[test]
fn envelopes_of_agents_and_delegates_keep_their_bytes() {
    let nomad = r#"{"nomad":{"namespace":"build","region":"global"}}"#;
    let tailnet = r#"{"tailscale":{"tailnet":"example.ts.net"}}"#;
    let on_tailnet = VECTOR.trim_end().replacen(nomad, tailnet, 1);
    let of_delegate = on_tailnet.replacen("agent\":", "delegate\":", 1);
    for (recorded, digest) in [
        (
            VECTOR.trim_end(),
            "a4bbe401f905182d44755348b6278376691cf8fb6585c201c67ced1927873b15",
        ),
        (
            on_tailnet.as_str(),
            "fa9600c05caee14a16290c0205be1668ca385a1f99e088052ef138aae88d4a58",
        ),
        (
            of_delegate.as_str(),
            "ca3c30515a456af3eb14e22bfc2a264b0ce038bdec5b76f3b2c59a433e417206",
        ),
    ] {
        let read = Operation::parse(recorded.as_bytes(), NOW).unwrap();
        assert_eq!(read.encode(), recorded.as_bytes());
        assert_eq!(read.digest().as_str(), digest);
        let made = Operation::bind(read.scope(), request(), NOW).unwrap();
        assert_eq!(made.encode(), recorded.as_bytes());
    }
}

const CALL: &str = include_str!("../../../../fuzz/seeds/proxy_operation/call");
/// The bytes that the call of [`CALL`] sends.
const SENT: &[u8] = br#"{"repository":"example/service","method":"POST","path":"/repos/example/service/issues","body_b64":"eyJ0aXRsZSI6Ik5pZ2h0bHkgYnVpbGQgZmFpbGVkIn0="}"#;

fn approved_call() -> Operation {
    Operation::parse(CALL.trim_end().as_bytes(), NOW).unwrap()
}

#[test]
fn a_call_matches_its_independent_commitment() {
    let operation = approved_call();
    let bytes = Shown::of(SENT).sha256;
    let made = Operation::bind_bytes(operation.scope(), &bytes, NOW).unwrap();
    assert_eq!(made.encode(), CALL.trim_end().as_bytes());
    assert_eq!(
        made.digest().as_str(),
        "3e0bda2c136f1b2e4a1dd6585ce6a5060209211770f2b20de87ab08fa9b6849b"
    );
}

#[test]
fn a_scope_is_of_a_target_or_of_a_call() {
    let (of_target, of_call) = (approved().scope().clone(), approved_call().scope().clone());
    let (target, provider) = of_target.on_target().unwrap();
    assert_eq!((target.as_str(), provider.name()), ("cluster", "Nomad"));
    assert!(of_call.on_target().is_none());

    let both = Scope {
        call: of_call.call.clone(),
        ..of_target.clone()
    };
    let neither = Scope {
        call: None,
        ..of_call.clone()
    };
    let only_target = Scope {
        provider: None,
        ..of_target.clone()
    };
    let only_provider = Scope {
        target: None,
        ..of_target.clone()
    };
    let with_a_target = Scope {
        target: of_target.target.clone(),
        ..of_call.clone()
    };
    let bytes = Shown::of(SENT).sha256;
    for (scope, recorded) in [
        (both, VECTOR),
        (neither, CALL),
        (only_target, VECTOR),
        (only_provider, VECTOR),
        (with_a_target, CALL),
    ] {
        assert!(scope.on_target().is_none());
        assert!(Operation::bind(&scope, request(), NOW).is_err());
        assert!(Operation::bind_bytes(&scope, &bytes, NOW).is_err());
        // In the order of a scope, so that nothing but its form is wrong.
        let recorded: serde_json::Value = serde_json::from_str(recorded).unwrap();
        let wire = format!(
            r#"{{"version":1,"scope":{},"request":{}}}"#,
            serde_json::to_string(&scope).unwrap(),
            recorded.get("request").unwrap()
        );
        let refused = Operation::decode(wire.as_bytes()).unwrap_err().to_string();
        assert!(refused.contains("a target or a call"), "{refused}");
    }
    // Another spelling of a field that is left out.
    let null = VECTOR
        .trim_end()
        .replacen("\"destination\"", "\"call\":null,\"destination\"", 1);
    assert!(Operation::decode(null.as_bytes()).is_err());
}

/// Only a trusted app asks for a call, and a call is no step of a deployment.
#[test]
fn a_call_is_of_a_launcher_alone() {
    let of_call = approved_call().scope().clone();
    let agent = Scope {
        principal: approved().scope().principal.clone(),
        ..of_call.clone()
    };
    let delegate = Scope {
        principal: Principal::Delegate("builder".parse().unwrap()),
        ..of_call.clone()
    };
    let step = Scope {
        deployment: Some(of_call.output.clone()),
        ..of_call
    };
    let bytes = Shown::of(SENT).sha256;
    for (scope, why) in [
        (agent, "a call is of a launcher"),
        (delegate, "a call is of a launcher"),
        (step, "a call has no deployment"),
    ] {
        let refused = Operation::bind_bytes(&scope, &bytes, NOW).unwrap_err();
        assert!(refused.to_string().contains(why), "{refused}");
        let wire = format!(
            r#"{{"version":1,"scope":{},"request":"{bytes}"}}"#,
            serde_json::to_string(&scope).unwrap(),
        );
        let refused = Operation::decode(wire.as_bytes()).unwrap_err();
        assert!(refused.to_string().contains(why), "{refused}");
    }
}

/// The bytes of a call are chosen by whoever asks. They could spell what a request to a target
/// hashes to.
#[test]
fn a_call_is_never_a_request_to_a_target() {
    let bytes = Shown::of(SENT).sha256;
    let (of_target, of_call) = (approved(), approved_call());
    assert!(Operation::bind(of_call.scope(), request(), NOW).is_err());
    assert!(Operation::bind_bytes(of_target.scope(), &bytes, NOW).is_err());
    // Not only as another digest: whatever the request or the bytes are.
    let refused = of_call.verify(of_call.scope(), request(), NOW).unwrap_err();
    assert!(refused.to_string().contains("needs the scope of a target"));
    let refused = of_target.verify_bytes(of_target.scope(), SENT, NOW);
    let refused = refused.unwrap_err().to_string();
    assert!(refused.contains("needs the scope of a call"), "{refused}");
}

#[test]
fn bytes_verify_only_as_they_were_bound() {
    let operation = approved_call();
    let scope = operation.scope();
    operation.verify_bytes(scope, SENT, NOW).unwrap();

    for at in 0..SENT.len() {
        let mut changed = SENT.to_vec();
        *changed.get_mut(at).unwrap() ^= 1;
        let refused = operation.verify_bytes(scope, &changed, NOW).unwrap_err();
        assert_eq!(
            refused.to_string(),
            "invalid proxy operation: operation changed"
        );
    }
    let shorter = SENT.strip_suffix(b"}").unwrap();
    for changed in [shorter, &[SENT, b"\n"].concat(), b""] {
        assert!(operation.verify_bytes(scope, changed, NOW).is_err());
    }

    for (before, after) in [
        ("aaaaaaaa", "bbbbbbbb"),
        ("99999999", "9999999a"),
        ("11111111", "1111111a"),
        ("22222222", "2222222a"),
        ("33333333", "3333333a"),
        ("example/service", "example/other"),
        ("6ee9c001", "6ee9c002"),
        ("dddddddd", "ddddddda"),
        ("eeeeeeee", "eeeeeeea"),
        ("ffffffff", "fffffffa"),
        ("44444444", "4444444a"),
        ("55555555", "5555555a"),
        ("1700000000", "1700000001"),
        ("1700000300", "1700000200"),
        ("1700000900", "1700000800"),
    ] {
        let wire = CALL.trim_end().replacen(before, after, 1);
        let other = Operation::parse(wire.as_bytes(), NOW).unwrap();
        assert_ne!(other.digest(), operation.digest(), "{before}");
        let refused = operation.verify_bytes(other.scope(), SENT, NOW);
        assert!(refused.is_err(), "{before}");
    }

    for (now, live) in [
        (1_699_999_999, false),
        (1_700_000_000, true),
        (1_700_000_299, true),
        (1_700_000_300, false),
        (i64::MAX, false),
    ] {
        assert_eq!(operation.verify_bytes(scope, SENT, now).is_ok(), live);
    }
}

proptest! {
    #[test]
    fn header_boundaries_do_not_disappear(prefix in "[a-z]{0,30}", suffix in "[a-z]{1,30}", body in prop::collection::vec(any::<u8>(), 0..256)) {
        let approved = approved();
        let commit = |name: &str, value: &str| {
            let req = Request { headers: &[(&name.parse().unwrap(), &value.parse().unwrap())], body: &body, ..request() };
            Operation::bind(approved.scope(), req, NOW).unwrap().digest()
        };
        prop_assert_ne!(commit("x", &format!("{prefix}a{suffix}")), commit(&format!("x{prefix}a"), &suffix));
    }
}
