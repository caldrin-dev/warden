//! The pages of a call to a service that Warden has a credential for.

use warden_broker_proto::launch::call::{Call, Shown};

use super::view;
use crate::approver::display::{NeedsPasskey, NoDisplay, display};

/// A call of `method` to `path` of the service, with a header.
fn service(method: &str, path: &str, query: &str, body: Shown) -> Call {
    Call::Api {
        service: "status-api".parse().unwrap(),
        method: method.to_owned(),
        path: path.to_owned(),
        query: query.to_owned(),
        headers: vec![("accept".to_owned(), "application/json".to_owned())],
        body,
    }
}

/// A device signs that it showed the call, so one that has only the size and the hash of a body does
/// not approve it.
#[test]
fn a_hidden_body_for_a_service_needs_the_passkey() {
    let body = br#"{"state":"on"}"#;
    let hidden = Shown::unshown(body);
    for (what, call, needs) in [
        ("hidden", service("POST", "/v1/status", "", hidden), true),
        (
            "shown",
            service("POST", "/v1/status", "", Shown::of(body)),
            false,
        ),
        (
            "no body",
            service("DELETE", "/v1/status/a", "", Shown::of(b"")),
            false,
        ),
        (
            "a read",
            service("GET", "/v1/status", "limit=5", Shown::of(b"")),
            false,
        ),
    ] {
        let refused = display(&view(call)).err();
        let not_shown = NoDisplay::NeedsPasskey(NeedsPasskey::NotShown);
        assert_eq!(refused, needs.then_some(not_shown), "{what}");
    }
}
