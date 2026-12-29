//! Saving a rule with the approval of a call that a trusted app asks for.

use maud::{Html, html};

use super::{Nav, layout};
use crate::launcher::words::NO_RULE_UNSHOWN;

const TITLE: &str = "Review automatic approval";

/// In place of the review, for the call behind `token` of which a part is not shown.
pub(in crate::approval) fn not_possible(token: &str) -> Html {
    let content = html! {
        main.review {
            h1 { "No rule for this call" }
            p { (NO_RULE_UNSHOWN) }
            div.actions {
                a.btn.ghost href=(format!("/approve/{token}")) { "Back" }
            }
        }
    };
    layout(TITLE, Some(Nav::Automatic), false, &content)
}
