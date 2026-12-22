//! What the owner's pages say while the server's clock cannot be read as a date.

use maud::{Html, html};

use super::end_states::{Chip, TO_PENDING, end_state};
use super::{layout, utc_parts, warning_icon};
use crate::requests::is_unusable;

const WRONG: &str = "The server's clock is wrong. ";

/// The warning that opens a page while the clock is wrong at `now`, ending with what
/// `still` works from there. Nothing by a usable clock.
pub(super) fn warning(now: i64, still: &str) -> Html {
    html! {
        @if is_unusable(now) {
            p.warning role="alert" {
                strong { (WRONG) }
                "Until it is set right on the server, warden lets nothing be requested, approved \
                 or used. "
                (still)
            }
        }
    }
}

/// `data-clock` of a page that refreshes itself, which the script compares with what
/// the server says now.
pub(super) fn mark(now: i64) -> Option<&'static str> {
    is_unusable(now).then_some("wrong")
}

/// `YYYY-MM-DD HH:MM:SS UTC`, or when it was if the clock had no time to give then.
pub(super) fn timestamp(time: i64) -> String {
    if is_unusable(time) {
        return "while the server's clock was wrong".to_owned();
    }
    let (date, time) = utc_parts(time);
    format!("{date} {time}")
}

/// The page behind an approval link while the clock is wrong: whether the request
/// still waits cannot be told, and it cannot be approved.
#[must_use]
pub fn clock_wrong() -> Html {
    let content = end_state(
        &Chip {
            icon: warning_icon(),
            text: "Server clock wrong",
        },
        "Nothing can be approved right now",
        &html! {
            (WRONG) "Set it right on the server, then open this link again. If the request is "
            "still waiting, you can deny it under Pending."
        },
        Some(&TO_PENDING),
    );
    layout("Nothing can be approved right now", None, false, &content)
}
