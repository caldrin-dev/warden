//! Choosing what to allow of a request: the choice in a page's address, and the page to
//! make one on. The address says what to keep, never what to remove, and the broker checks
//! it against the request like the `keep` of an approval.

use axum::extract::{Path, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use url::form_urlencoded;

use super::{clock_wrong_page, no_page, pages};
use crate::AppState;
use crate::requests::{
    ALL_REPOSITORIES, Choice, LEAVE_A_METHOD, LEAVE_ONE, NOT_ASKED, NOT_IN_PART, NOT_RESOLVED,
    RequestError,
};

/// Why an address that does not hold a choice in the form the choose page sends is refused.
const MALFORMED: &str = "the address of this page does not hold a choice warden can read";

/// Why there is no page to choose on.
const NOTHING_TO_CHOOSE: &str = "there is nothing to choose from in this request";

/// The choice in `query`: `trim=1`, an `r` for each repository id to keep, a `p` for each
/// permission and an `m` for each method. `None` for a page of the whole request, which
/// has none of these. `trim=1` alone keeps nothing, and is never read as everything.
///
/// # Errors
/// [`MALFORMED`] for anything that is not clearly one of the two.
pub(super) fn choice_in(query: Option<&str>) -> Result<Option<Choice>, &'static str> {
    let mut trim = false;
    let mut choice = Choice::default();
    for (key, value) in form_urlencoded::parse(query.unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "trim" if !trim && value == "1" => trim = true,
            "trim" => return Err(MALFORMED),
            "r" => {
                // Only as the page writes it: no sign, no leading zero.
                let id = value.parse::<u64>().map_err(|_| MALFORMED)?;
                if id.to_string() != value {
                    return Err(MALFORMED);
                }
                choice.repositories.push(id);
            }
            "p" => choice.permissions.push(value.into_owned()),
            "m" => choice.methods.push(value.into_owned()),
            _ => {}
        }
    }
    if trim {
        Ok(Some(choice))
    } else if choice == Choice::default() {
        Ok(None)
    } else {
        Err(MALFORMED)
    }
}

/// Whether a request refused for `why` was refused because of the choice, and not for
/// something that holds without one.
pub(super) fn is_about_choice(why: &str) -> bool {
    matches!(
        why,
        LEAVE_ONE | LEAVE_A_METHOD | NOT_ASKED | ALL_REPOSITORIES | NOT_RESOLVED | NOT_IN_PART
    )
}

/// The page that says `why` the choice in the address, `choice` if it could be read, was
/// not used, for a `token` that is good.
pub(super) fn refused(token: &str, choice: Option<&Choice>, why: &str) -> Response {
    let again = match why {
        // The ticks are good, there are only too few of them.
        LEAVE_ONE | LEAVE_A_METHOD => Some(pages::choose::link(token, choice)),
        NOT_ASKED | ALL_REPOSITORIES | MALFORMED => Some(pages::choose::link(token, None)),
        _ => None,
    };
    (
        StatusCode::BAD_REQUEST,
        pages::choose::refused(why, token, again.as_deref()),
    )
        .into_response()
}

/// The page to choose on, with the ticks its address holds or everything ticked.
pub(super) async fn page(
    State(state): State<AppState>,
    Path(token): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    if let Some(wrong) = clock_wrong_page(&state) {
        return wrong;
    }
    let view = match state.requests.pending_for_token(&token).await {
        Ok(view) => view,
        Err(e) => return no_page(&state, &token, e).await,
    };
    if !view.offers_choice() {
        return refused(&token, None, NOTHING_TO_CHOOSE);
    }
    let ticks = match choice_in(query.as_deref()) {
        Ok(ticks) => ticks,
        Err(why) => return refused(&token, None, why),
    };
    match ticks.as_ref().map_or(Ok(()), |t| view.check_ticks(t)) {
        Ok(()) => pages::choose::page(&view, &token, ticks.as_ref()).into_response(),
        Err(RequestError::Rejected(why)) => refused(&token, None, &why),
        Err(e) => no_page(&state, &token, e).await,
    }
}

#[cfg(test)]
mod tests {
    use super::{MALFORMED, choice_in};
    use crate::requests::Choice;

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|item| (*item).to_owned()).collect()
    }

    #[test]
    fn an_address_without_a_choice_is_the_whole_request() {
        for query in [None, Some(""), Some("from=chat"), Some("R=1&P=x&M=GET")] {
            assert_eq!(choice_in(query), Ok(None), "{query:?}");
        }
    }

    #[test]
    fn an_address_says_what_to_keep() {
        for (query, repositories, permissions) in [
            ("trim=1", &[][..], &[][..]),
            (
                "trim=1&r=7&r=18446744073709551615&p=contents%3Awrite&p=issues:read",
                &[7, u64::MAX],
                &["contents:write", "issues:read"],
            ),
            // Kept as sent: the request says whether it asked for these.
            ("p=x&p=x&r=7&r=7&trim=1", &[7, 7], &["x", "x"]),
        ] {
            let choice = Choice {
                repositories: repositories.to_vec(),
                permissions: strings(permissions),
                ..Choice::default()
            };
            assert_eq!(choice_in(Some(query)), Ok(Some(choice)), "{query}");
        }
        for (query, methods) in [
            ("trim=1&m=GET&m=POST", &["GET", "POST"][..]),
            ("m=get&m=get&trim=1&m=", &["get", "get", ""]),
        ] {
            let choice = Choice {
                methods: strings(methods),
                ..Choice::default()
            };
            assert_eq!(choice_in(Some(query)), Ok(Some(choice)), "{query}");
        }
    }

    #[test]
    fn an_address_that_is_neither_is_refused() {
        for query in [
            "r=1",
            "p=contents:write",
            "m=GET",
            "trim",
            "trim=",
            "trim=0",
            "trim=true",
            "trim=1&trim=1",
            "trim=1&r=",
            "trim=1&r=-1",
            "trim=1&r=%2B1",
            "trim=1&r=01",
            "trim=1&r=1,2",
            "trim=1&r=18446744073709551616",
            "trim=1&r=%FF",
        ] {
            assert_eq!(choice_in(Some(query)), Err(MALFORMED), "{query}");
        }
    }
}
