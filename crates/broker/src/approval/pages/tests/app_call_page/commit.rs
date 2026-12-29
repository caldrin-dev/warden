//! A signature on a commit on the pages that list calls. None of them has the commit.

use super::*;

fn signature() -> CallAccess {
    CallAccess {
        action: CallAction::Commit {},
        ..short()
    }
}

/// How each signature went that History lists, and what it says of that.
fn outcomes() -> [(Sent, &'static str); 4] {
    [
        (Sent::Answered(200), "Warden signed the commit"),
        // No status of a signature means anything.
        (Sent::Answered(500), "Warden signed the commit"),
        (
            Sent::NotPrepared,
            "The commit was not signed: one of warden's checks refused it, or warden could not use \
             its signing key. You can ask again.",
        ),
        (
            Sent::Unanswered,
            "Signature outcome unknown: warden may have signed the commit, but it did not give the \
             signature to the launcher",
        ),
    ]
}

fn past_signatures() -> Html {
    let entries = outcomes().map(|(sent, _)| used_by(signature(), sent));
    history(&entries, &LinkHosts::default())
}

fn waits() -> Html {
    let entry = waiting(signature(), goal(WHY));
    pending(&[entry], &LinkHosts::default(), NOW)
}

pub(in crate::approval::pages::tests) fn pages() -> Vec<(&'static str, Html)> {
    vec![
        ("pending-app-call-commit", waits()),
        ("grants-app-call-commit", access(signature(), goal(WHY))),
        ("history-app-call-commit", past_signatures()),
    ]
}

#[test]
fn a_signature_is_named_on_every_page_that_lists_it() {
    for (name, page) in pages() {
        let html = page.into_string();
        for said in ["Can sign one commit", "commit signature"] {
            assert!(html.contains(said), "{name}: {said}: {html}");
        }
        for never in ["GitHub", "One call", "Read-only", "<div>Permissions"] {
            assert!(!html.contains(never), "{name}: {never}: {html}");
        }
    }
    for (name, page) in pages() {
        let html = page.into_string();
        assert!(!html.contains("sent"), "{name}: nothing is sent: {html}");
    }
}

#[test]
fn access_says_that_one_signature_is_approved_and_what_revoking_leaves() {
    let html = access(signature(), goal(WHY)).into_string();
    for said in [
        "<span class=\"chip\">One signature</span>",
        "<p class=\"detail\">Approved, not signed yet</p>",
        "Revoke stops the signature if the launcher does not have it yet. One that the launcher \
         has stays valid.",
    ] {
        assert!(html.contains(said), "{said}: {html}");
    }
}

#[test]
fn history_says_what_became_of_a_signature() {
    let html = past_signatures().into_string();
    for (_, said) in outcomes() {
        assert!(
            html.contains(&format!("<span>{said}</span>")),
            "{said}: {html}"
        );
    }
    assert!(html.contains("The commit and its signature are not kept."));
}
