//! What the pages say about trusting an app. The role's sentence is warden's own, and comes before
//! anything that the agent wrote.

use maud::{Html, html};
use warden_broker_proto::AppRole;

use super::server_clock::timestamp;
use super::{icon, warning_icon};
use crate::requests::TrustedAppTerms;

/// What an app may do in `role`, and what it still cannot.
const fn means(role: AppRole) -> &'static str {
    match role {
        AppRole::ApprovalScreen => {
            "It can read every waiting request, with its commands and data, deny requests, and \
             carry the answers of your enrolled phones. It cannot approve."
        }
        AppRole::Launcher => {
            "It says which session and project a call comes from, and warden believes it. It \
             cannot approve or make a rule."
        }
    }
}

/// What both roles together allow, whichever of them came first: an approval screen that acknowledges
/// what its own launches ask for has warden not notify the owner of it.
const WITH_BOTH: &str = "With both roles it can stop warden notifying you of its own requests, even \
                         ones it never shows you.";

/// The role that an app has beside the one that it asks for, where it has both.
const fn beside(role: AppRole) -> AppRole {
    match role {
        AppRole::ApprovalScreen => AppRole::Launcher,
        AppRole::Launcher => AppRole::ApprovalScreen,
    }
}

/// The question of the approval page.
pub(super) fn question(terms: &TrustedAppTerms) -> Html {
    html! {
        h1 {
            span.prompt { "Trust " } em { bdi { (terms.app) } }
            " as " (terms.role.words())
            span.prompt { "?" }
        }
    }
}

/// The red warning of what the role allows, and of what it allows together with the other role that the
/// app has at `now`. It stays on the page whatever the owner decides, so it says what the request is
/// for, not what will happen.
pub(super) fn warning(terms: &TrustedAppTerms, now: i64) -> Html {
    html! {
        div.sensitive-note role="note" {
            strong {
                (icon(14, "2.4", &warning_icon()))
                "Makes this app " (terms.role.words())
            }
            p { (means(terms.role)) }
            @if terms.gives_both(now) {
                p { "It is already " (beside(terms.role).words()) ". " (WITH_BOTH) }
            }
        }
    }
}

/// What approving gives, for the approval and pending pages. `warden.js` keeps the key and the line
/// under it in view above Approve, and removes that line once the request is decided.
pub(super) fn access(terms: &TrustedAppTerms, now: i64) -> Html {
    html! {
        (warning(terms, now))
        span { "App " code { bdi { (terms.app) } } }
        span.detail.app-key { "Key " code { (terms.key_fingerprint) } }
        span.detail.app-standing {
            @match &terms.existing {
                None => "warden does not know this app yet. Check that the key is its own.",
                Some((_, None)) => "warden knows this app with this key already. It does not have this role.",
                Some((_, Some(until))) if *until <= now => {
                    "Its earlier time in this role ended: " (timestamp(*until)) ". Approving gives it the role again."
                }
                Some((_, Some(until))) => {
                    "The end that you choose replaces the one it has now: " (timestamp(*until)) "."
                }
            }
        }
    }
}
