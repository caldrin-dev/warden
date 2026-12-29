//! Every line of a call to a service, and what is said of one once it is over.

use super::super::{answered, revoked, revoking};
use super::*;

const ADDRESS: &str = "https://api.example.com";
const SENT: &str = "Warden sends the call once, only to this address, which its own configuration \
                    has for the service, with its credential for the service. The launcher never \
                    gets the credential.";

/// A call of `method` with a query and two headers.
fn service(method: &str, body: Shown) -> Call {
    let header = |name: &str, value: &str| (name.to_owned(), value.to_owned());
    Call::Api {
        service: "status-api".parse().unwrap(),
        method: method.to_owned(),
        path: "/v1/status".to_owned(),
        query: "limit=5&all=1".to_owned(),
        headers: vec![
            header("accept", "application/json"),
            header("x-note", "a note"),
        ],
        body,
    }
}

#[track_caller]
fn assert_lines(call: &Call, said: &[(&str, &str)], quoted: &[(&str, &str)]) {
    let mut out = Lines::default();
    let goal = "fix the build".parse().unwrap();
    told(call, Some(ADDRESS), None, &stored(call), &goal).write(&mut out);
    let owned = |lines: &[(&str, &str)]| -> Vec<(String, String)> {
        let owned = |(label, value): &(&str, &str)| ((*label).to_owned(), (*value).to_owned());
        lines.iter().map(owned).collect()
    };
    assert_eq!(out.parts(), [owned(said), owned(quoted)]);
}

/// The lines of the launcher, of which the first is the `call`, up to those of the body.
fn quoted(call: &str) -> Vec<(&str, &str)> {
    vec![
        ("call (from the launcher)", call),
        ("session (from the launcher)", "fix the build"),
        ("project (from the launcher)", "service"),
        ("header (from the launcher)", "accept: application/json"),
        ("header (from the launcher)", "x-note: a note"),
    ]
}

#[test]
fn a_read_of_a_service_is_one_by_its_method_only() {
    assert_lines(
        &service("GET", Shown::of(b"")),
        &[
            ("can", "Read-only"),
            ("credential", "status-api"),
            ("address", ADDRESS),
            ("detail", SENT),
            (
                "detail",
                "The method says that the call only reads. Warden does not know what the service \
                 does with it.",
            ),
            ("detail", "The call has no body."),
        ],
        &quoted("status-api: GET /v1/status?limit=5&all=1"),
    );
}

/// As the launcher wrote it: warden did not read it.
#[test]
fn a_call_that_modifies_a_service_is_shown_with_its_body() {
    let body = "state = \"on\"\nfor all";
    let mut lines = quoted("status-api: POST /v1/status?limit=5&all=1");
    lines.push(("body (from the launcher)", r#"state = "on"\u{a}for all"#));
    assert_lines(
        &service("POST", Shown::of(body.as_bytes())),
        &[
            ("can", "Can modify: POST"),
            ("credential", "status-api"),
            ("address", ADDRESS),
            ("detail", SENT),
        ],
        &lines,
    );
}

#[test]
fn a_body_for_a_service_that_was_not_given_is_a_claim() {
    let body = Shown::unshown(&[b'x'; 9_000]);
    let claimed = format!(
        "8.7 KiB (9000 bytes) that is not shown here, with the SHA-256 {}",
        body.sha256
    );
    let mut lines = quoted("status-api: PUT /v1/status?limit=5&all=1");
    lines.push(("body (from the launcher)", &claimed));
    assert_lines(
        &service("PUT", body),
        &[
            ("can", "Can modify: PUT"),
            (
                "warning",
                "The launcher did not give the body, only its size and its hash. What the body \
                 does is the launcher’s claim. Before the call is sent, Warden checks that the \
                 body has this size and hash, and nothing else of it.",
            ),
            ("credential", "status-api"),
            ("address", ADDRESS),
            ("detail", SENT),
        ],
        &lines,
    );
}

/// Neither the title nor the text of a notification has the query, a header or the body.
#[test]
fn what_leaves_warden_of_a_call_to_a_service_names_it_and_its_path() {
    let access = stored(&service("POST", Shown::of(b"on")));
    let line = summary(&access);
    assert_eq!(line, "status-api call for example/service: POST /v1/status");
    let text = "project (from the launcher): service\nsession (from the launcher): fix";
    assert_eq!(notice(&access, "fix"), text);
}

#[test]
fn what_is_said_of_a_service_call_that_is_over_promises_nothing() {
    let access = stored(&service("POST", Shown::of(b"on")));
    let kept = kept(&access).into_string();
    let rest = "Its query, its headers and its body are not kept.";
    assert!(kept.contains(rest) && !kept.contains("limit=5"), "{kept}");
    assert_eq!(answered(&access), "Completed");
    let what = "Revoke stops the call if it is not sent yet. One that was sent may still be \
                carried out by the service.";
    assert_eq!(revoking(&access), Some(what));
    let done = "Revoked. If the call was already sent, the service may have carried it out.";
    assert_eq!(revoked(&access), Some(done));
}
