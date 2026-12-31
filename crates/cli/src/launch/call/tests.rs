use warden_broker_proto::launch::{Request, Transport};

use super::{Call, NAME};

fn call(transport: Transport, method: &str, target: &str) -> Call {
    Call::of(&Request {
        transport,
        method: method.to_owned(),
        host: None,
        path_and_query: target.to_owned(),
        headers: vec![],
        body_b64: String::new(),
    })
}

#[test]
fn a_name_has_no_query_and_is_bounded() {
    let read = call(Transport::Http, "GET", "/v1/jobs?token=secret");
    assert_eq!(read.name, "GET /v1/jobs");
    let long = call(
        Transport::Http,
        "PUT",
        &format!("/v1/var/{}", "a".repeat(5000)),
    );
    assert_eq!(long.name.chars().count(), NAME + 1);
    assert!(long.name.ends_with('…'), "{}", long.name);
}

#[test]
fn only_a_call_that_is_known_to_read_changes_nothing() {
    for (method, target, can_change) in [
        ("GET", "/v1/jobs", false),
        ("GET", "/v1/client/gc?node_id=1", true),
        ("GET", "/v1/client/allocation/1/gc", true),
        ("GET", "/v1/client/allocation/1/stats", false),
        ("PUT", "/v1/jobs", true),
        ("PUT", "/v1/job/demo/plan", false),
        ("DELETE", "/v1/job/demo?purge=true", true),
        ("POST", "/v1/job/demo/scale", true),
        ("BREW", "/v1/jobs", true),
    ] {
        let call = call(Transport::Http, method, target);
        assert_eq!(call.can_change, can_change, "{method} {target}");
    }
    for (method, path, can_change) in [
        ("GET", "devices?fields=all", false),
        ("POST", "acl/validate", false),
        ("POST", "acl/preview?type=user", false),
        ("POST", "acl", true),
        ("POST", "acl/other", true),
        ("PUT", "acl/validate", true),
        ("DELETE", "keys/k1CNTRL", true),
        ("POST", "keys", true),
    ] {
        let target = format!("/api/v2/tailnet/-/{path}");
        let call = call(Transport::Http, method, &target);
        assert_eq!(call.can_change, can_change, "{method} {target}");
    }
    let exec = "/v1/client/allocation/1/exec?command=rm";
    assert!(call(Transport::WebSocket, "GET", exec).can_change);
}
