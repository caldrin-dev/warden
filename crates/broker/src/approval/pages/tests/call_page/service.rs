//! The pages of a call to a service that Warden has a credential for.

use maud::Html;
use warden_broker_proto::launch::call::{Call, Shown};

use super::{BODY, escaped, lines_of, page_of, view, waiting, without_quoted};
use crate::approver::display::{NeedsPasskey, NoDisplay, display};

/// Where the service of these calls is.
pub(super) const ADDRESS: &str = "https://api.example.com";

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

fn read() -> Call {
    service("GET", "/v1/status", "limit=5&state=open", Shown::of(b""))
}

fn modify() -> Call {
    service("POST", "/v1/incidents", "", Shown::of(BODY.as_bytes()))
}

pub(super) fn unshown() -> Call {
    service("POST", "/v1/incidents", "", Shown::unshown(&[b'x'; 9_000]))
}

/// A path of 512 bytes, a query that is longer than a line, and many headers.
fn longest() -> Call {
    let mut path = "/v1/status/".to_owned();
    path.push_str(&"generated-directory/".repeat(30));
    path.truncate(512);
    let query = "state=open&".repeat(20) + "limit=5";
    let mut call = service("DELETE", &path, &query, Shown::of(b""));
    let Call::Api { headers, .. } = &mut call else {
        unreachable!()
    };
    headers.extend((1..=24).map(|n| {
        let value = "a value that goes on ".repeat(n % 5 + 1);
        (format!("x-part-{n}"), value.trim_end().to_owned())
    }));
    call
}

/// The calls that an approver device can show.
pub(super) fn calls() -> [Call; 3] {
    [read(), modify(), longest()]
}

pub(super) fn pages() -> Vec<(&'static str, Html)> {
    vec![
        ("approve-app-call-service-read", page_of(&view(read()))),
        ("approve-app-call-service", page_of(&view(modify()))),
        (
            "approve-app-call-service-unshown",
            page_of(&view(unshown())),
        ),
        ("approve-app-call-service-long", page_of(&view(longest()))),
        ("pending-app-call-service-held", waiting(view(modify()))),
        ("pending-app-call-service-unshown", waiting(view(unshown()))),
    ]
}

/// A device signs that it showed the call, so one that has only the size and the hash of a body does
/// not approve it.
#[test]
fn a_hidden_body_for_a_service_needs_the_passkey() {
    let deletes = service("DELETE", "/v1/incidents/7", "", Shown::of(b""));
    for (what, call, needs) in [
        ("hidden", unshown(), true),
        ("shown", modify(), false),
        ("no body", deletes, false),
        ("a read", read(), false),
    ] {
        let refused = display(&view(call)).err();
        let not_shown = NoDisplay::NeedsPasskey(NeedsPasskey::NotShown);
        assert_eq!(refused, needs.then_some(not_shown), "{what}");
    }
}

/// The device refuses it before it shows a line, so there is no text to compare: these are the lines
/// that both are made of.
#[test]
fn the_page_of_a_hidden_body_for_a_service_has_every_line_of_the_call() {
    let view = view(unshown());
    let page = page_of(&view).into_string();
    let [said, _] = lines_of(&view);
    let labels: Vec<_> = said.iter().map(|(label, _)| label.as_str()).collect();
    let expected = ["can", "warning", "credential", "address", "detail"];
    assert_eq!(labels, expected);
    for (_, value) in &said {
        assert!(page.contains(&escaped(value)), "{value}: {page}");
    }
    without_quoted(&view, &page);
}

/// The address is Warden's own word, so its label does not say that it is from the launcher.
#[test]
fn the_page_of_a_service_call_says_where_it_goes_and_what_is_sent() {
    let hidden = Shown::unshown(&[b'x'; 9_000]).sha256;
    for (call, said) in [
        (
            read(),
            vec![
                " Read-only</strong>",
                "status-api: GET /v1/status?limit=5&amp;state=open</bdo>",
                "The call has no body.",
            ],
        ),
        (
            modify(),
            vec![
                " Can modify: POST</strong>",
                "status-api: POST /v1/incidents</bdo>",
                "The nightly build fails",
            ],
        ),
        (
            unshown(),
            vec![
                " Can modify: POST</strong>",
                "<p class=\"danger-note\">",
                "<code>8.7 KiB (9000 bytes)</code>",
                hidden.as_str(),
            ],
        ),
    ] {
        let page = page_of(&view(call)).into_string();
        for said in said.into_iter().chain([
            "to send one call to <em><bdi>status-api</bdi></em> for \
             <em><bdi>example/service</bdi></em>",
            "<strong>Credential</strong><code><bdi>status-api</bdi></code>\
             <strong>Address</strong><code><bdi>https://api.example.com</bdi></code>",
            "<span>Header (from the launcher)</span>",
            "accept: application/json",
        ]) {
            assert!(page.contains(said), "{said}: {page}");
        }
        assert!(!page.contains("GitHub"), "{page}");
    }
}

#[test]
fn pending_says_where_the_rest_of_a_held_service_call_is() {
    let card = waiting(view(modify())).into_string();
    let said = "Review opens its page, with its query, its headers and what the launcher gave of \
                its body.";
    assert!(card.contains(said), "{card}");
    for left_out in ["nightly build", "application/json"] {
        assert!(!card.contains(left_out), "{card}");
    }
}
