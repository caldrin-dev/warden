//! Tests that name the page module's own items.

use warden_broker_proto::Window;

use super::super::{
    automatic, can_modify_badge, enroll, pending as pending_page, read_only_badge, rule_changes,
};
use super::{LinkHosts, NOW, api_request, goal, pending_entries};

/// A secret that became a provider's certainly changed its kind, whatever else differs.
#[test]
fn a_review_says_that_the_kind_of_secret_changed() {
    use crate::requests::automatic::{ExactDetails, ExactScope, RuleTarget, page_fixture};
    use warden_broker_proto::ApiGrant;

    let mut old = page_fixture().0.scope;
    let grant = ApiGrant {
        secret: "home-api".parse().unwrap(),
        origin: "https://api.example.com".to_owned(),
        methods: vec!["GET".to_owned()],
        path_prefix: "/v1/".to_owned(),
        header: "authorization".to_owned(),
        digest: "1".repeat(64),
    };
    old.target = RuleTarget::Exact(ExactScope {
        access: api_request(goal("Read devices"), &["GET"]).access,
        destination_digest: grant.digest.clone(),
        details: ExactDetails::Api(grant.clone()),
        provider_limit: None,
    });
    let mut new = old.clone();
    new.target = RuleTarget::Exact(ExactScope {
        access: api_request(goal("Read devices"), &["GET"]).access,
        destination_digest: "2".repeat(64),
        // A listed value that differs too.
        details: ExactDetails::Api(ApiGrant {
            header: "x-nomad-token".to_owned(),
            ..grant
        }),
        provider_limit: Some(Window::M15),
    });
    let html = rule_changes::section(&old, &new, None, None).into_string();
    assert!(html.contains("The kind of secret changed."), "{html}");
    assert!(!html.contains("may have changed"), "{html}");
}

/// The class that gives a link its colour in both schemes and a full-height target.
#[test]
fn standalone_links_on_the_automatic_pages_are_styled() {
    let settings = automatic::page(&[], &[], None, NOW, None).into_string();
    assert!(
        settings.contains(r#"<a class="text-link" href="/grants">Back to Access</a>"#),
        "{settings}"
    );
}

#[test]
fn pending_cards_offer_both_decisions_and_never_guess_at_the_scope() {
    let entries = pending_entries();
    let html = pending_page(&entries, &LinkHosts::default(), NOW).into_string();
    assert_eq!(html.matches("<section class=\"card pending\"").count(), 4);
    assert_eq!(html.matches("Review</button>").count(), 4, "{html}");
    assert_eq!(html.matches(">Deny</button>").count(), 4, "{html}");
    for entry in &entries {
        assert!(html.contains(entry.fingerprint.as_str()), "{html}");
        assert!(html.contains(&entry.fingerprint.words()), "{html}");
    }
    assert!(
        html.contains(r#"<bdi class="said">Restart switch-01</bdi>"#),
        "{html}"
    );
    assert!(html.contains("Can modify: POST"), "{html}");
    // No link to a token, and no form: everything goes through a POST.
    assert!(!html.contains("/approve/"), "{html}");
    assert!(!html.contains("<form"), "{html}");

    // With the policy unreadable the card does not say read-only or not.
    let unread = pending_page(&entries[3..], &LinkHosts::default(), NOW).into_string();
    assert!(unread.contains("could not be read"), "{unread}");
    assert!(!unread.contains("Read-only"), "{unread}");
    assert!(!unread.contains("Can modify"), "{unread}");

    let html = pending_page(&[], &LinkHosts::default(), NOW).into_string();
    assert!(html.contains("Nothing waiting"), "{html}");
    // The empty state refreshes too, and has room for what a denial said.
    assert!(html.contains(r#"data-pending="empty""#), "{html}");
    assert!(html.contains(r#"<p class="result" id="result""#), "{html}");
    assert!(html.contains("/static/warden.js"), "{html}");
    assert_eq!(
        html.matches(r#"<a href="/pending" aria-current="page">"#)
            .count(),
        2,
        "{html}"
    );
}

#[test]
fn badges_say_read_only_or_what_can_modify() {
    let read_only = read_only_badge().into_string();
    assert!(
        read_only.starts_with(r#"<strong class="badge readonly"><svg "#),
        "{read_only}"
    );
    assert!(
        read_only.ends_with("</svg> Read-only</strong>"),
        "{read_only}"
    );
    let modify = can_modify_badge("POST, <PUT>").into_string();
    assert!(
        modify.starts_with(r#"<strong class="badge modify"><svg "#),
        "{modify}"
    );
    assert!(
        modify.ends_with("</svg> Can modify: POST, &lt;PUT&gt;</strong>"),
        "{modify}"
    );
}

/// The page must also be true where the code was printed by something other than
/// `warden-server enroll`.
#[test]
fn enrollment_page_covers_a_code_already_shown_in_a_terminal() {
    let html = enroll().into_string();
    assert!(
        html.contains("Enter the enrollment code from your terminal."),
        "{html}"
    );
    assert!(
        html.contains("On a server, <code>warden-server enroll</code> prints one."),
        "{html}"
    );
}
