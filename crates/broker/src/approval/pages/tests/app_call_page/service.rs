//! A call to a service on the pages that list calls.

use super::*;

/// What `method` of the service does to `path`.
fn service(method: &str, path: &str) -> CallAccess {
    CallAccess {
        action: CallAction::Api {
            service: "status-api".parse().unwrap(),
            method: method.to_owned(),
            path: path.to_owned(),
        },
        ..short()
    }
}

fn modify() -> CallAccess {
    service("POST", "/v1/incidents")
}

/// One that the service carried out, and one that it refused.
fn answered() -> [HistoryEntry; 2] {
    [
        used_by(modify(), Sent::Answered(200)),
        used_by(service("GET", "/v1/status"), Sent::Answered(403)),
    ]
}

pub(in crate::approval::pages::tests) fn pages() -> Vec<(&'static str, Html)> {
    let hosts = LinkHosts::default();
    vec![
        (
            "pending-app-call-service",
            pending(&[waiting(modify(), goal(WHY))], &hosts, NOW),
        ),
        ("grants-app-call-service", access(modify(), goal(WHY))),
        ("history-app-call-service", history(&answered(), &hosts)),
    ]
}

/// The service, the method and the path are all that is kept, and the credential is the one of the
/// service.
#[test]
fn a_call_to_a_service_is_named_on_every_page_that_lists_it() {
    for (name, page) in pages() {
        let html = page.into_string();
        for said in [
            "<code><bdi>status-api: POST /v1/incidents</bdi></code>",
            "Can modify: POST",
            "<div>Credential <code><bdi>status-api</bdi></code></div>",
        ] {
            assert!(html.contains(said), "{name}: {said}: {html}");
        }
        assert!(!html.contains("GitHub"), "{name}: {html}");
        assert!(!html.contains("<div>Permissions"), "{name}: {html}");
    }
    let on_access = access(modify(), goal(WHY)).into_string();
    let revokes = "Revoke stops the call if it is not sent yet. One that was sent may still be \
                   carried out by the service.";
    assert!(on_access.contains(revokes), "{on_access}");
}

#[test]
fn history_says_what_a_service_answered() {
    let html = history(&answered(), &LinkHosts::default()).into_string();
    for said in [
        "<span>Completed</span>",
        "<span>status-api refused it (403)</span>",
        "Read-only",
        "Its query, its headers and its body are not kept.",
    ] {
        assert!(html.contains(said), "{said}: {html}");
    }
}
