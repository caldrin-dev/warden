//! What the pages say about commit signing. Its wording matters: the owner must not
//! come away thinking that approving means reviewing, or that a signature means more
//! than it does.

use maud::{Html, html};

use super::words::{SIGNATURE_MEANING, SIGNS_ANYTHING, SIGNS_WITHOUT_ASKING};
use super::{icon, warning_icon};

/// What approving commit signing gives, for the approval and pending pages.
pub(super) fn access(key_fingerprint: &str) -> Html {
    html! {
        span { "Sign this agent's commits with key " code { (key_fingerprint) } }
        (badge())
        span.detail {
            (SIGNS_ANYTHING) (SIGNATURE_MEANING)
        }
    }
}

pub(super) fn badge() -> Html {
    html! {
        strong.badge.modify {
            (icon(14, "2.4", &warning_icon())) " " (SIGNS_WITHOUT_ASKING)
        }
    }
}

/// What an active commit signing grant gives, for the grants page.
pub(super) fn grant_access(key_fingerprint: &str) -> Html {
    html! {
        span { "Signs this agent's commits with key " code { (key_fingerprint) } }
        span.detail { (SIGNATURE_MEANING) }
    }
}

/// The grants page's note where other grants show what they are doing.
pub(super) fn live_note() -> Html {
    html! {
        p.detail {
            "Every signature is in the audit log. Revoking stops new signatures at once, and does \
             not undo those already made."
        }
    }
}
