use super::{Operation, OperationAccess, Principal, Provider, Request, Transport};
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
        path_and_query: &PATH,
        headers: &HEADERS,
        body: b"{}",
    }
}

fn approved() -> Operation {
    Operation::parse(VECTOR.trim_end().as_bytes(), NOW).unwrap()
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
    scope.provider = Provider::Nomad {
        namespace: "*".to_owned(),
        region: "west".to_owned(),
    };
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
    assert_eq!(on_tailnet(STORED).unwrap().scope().provider, provider);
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
