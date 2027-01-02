//! What was left out against the default as it is now: it is carried over every renewal and
//! counts when a grant is picked, whether the default has it or not, but the page tells
//! only what the default has.

use super::renewed::{approve_extra, left_out, mint_from, renewed, start_renewing};
use super::*;
use crate::common::quiet;

/// What the page says a renewal leaves out, when that is `permission` alone.
fn leaves_out(permission: &str) -> String {
    format!("Leaves out <code class=\"perm\">{permission}</code>, as you chose before")
}

/// An extra that was left out joins the default only after a renewal: that renewal still
/// has to know it.
#[tokio::test]
async fn an_extra_left_out_stays_out_when_it_joins_the_default_later() {
    let mut asked = quiet(Asked::new()).await;
    let grant = asked
        .approve(&choice(
            &[1],
            &["contents:write", "issues:write", "pull_requests:write"],
        ))
        .await;
    let page = start_renewing(&mut asked, &grant).await;
    assert!(!page.contains("as you chose before"), "{page}");
    let grant = renewed::approve_whole(&mut asked).await;

    allow(
        &asked.broker,
        &format!("checks:read,{LEGACY}"),
        "actions:read",
    );
    let page = start_renewing(&mut asked, &grant).await;
    assert!(page.contains(&leaves_out("checks: read")), "{page}");
    assert_eq!(left_out(&asked).await, "checks:read");
    let grant = renewed::approve_whole(&mut asked).await;
    assert_eq!(
        grant["access"]["permissions"],
        "contents:write,issues:write,metadata:read,pull_requests:write"
    );
}

/// The extra had raised a permission of the default, which leaves the default for a while.
#[tokio::test]
async fn an_extra_left_out_stays_out_when_its_name_returns_to_the_default() {
    const DEFAULT: &str = "contents:write,issues:read";
    let mut asked = quiet(Asked::asking(
        "/v1/requests?partial=1",
        DEFAULT,
        "issues:write",
    ))
    .await;
    let grant = asked.approve(&choice(&[1], &["contents:write"])).await;

    allow(&asked.broker, "contents:write", "actions:read");
    let page = start_renewing(&mut asked, &grant).await;
    assert!(!page.contains("as you chose before"), "{page}");
    let grant = renewed::approve_whole(&mut asked).await;

    allow(&asked.broker, DEFAULT, "actions:read");
    let page = start_renewing(&mut asked, &grant).await;
    // At the level the default has, not the one that was left out.
    assert!(page.contains(&leaves_out("issues: read")), "{page}");
    assert_eq!(left_out(&asked).await, "issues:write");
    let grant = renewed::approve_whole(&mut asked).await;
    assert_eq!(
        grant["access"]["permissions"],
        "contents:write,metadata:read"
    );
}

/// The page goes by the default of when it is shown, as it does for what is allowed.
#[tokio::test]
async fn the_page_tells_what_the_default_holds_when_it_is_shown() {
    let mut asked = Asked::new().await;
    let grant = asked
        .approve(&choice(&[1], &["contents:write", "pull_requests:write"]))
        .await;
    let page = start_renewing(&mut asked, &grant).await;
    assert!(page.contains(&leaves_out("issues: write")), "{page}");
    allow(&asked.broker, "contents:write", "checks:read");
    let page = asked.broker.get(&format!("/approve/{}", asked.token)).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    assert!(!page.body.contains("as you chose before"), "{}", page.body);
}

/// The agent asked for everything again before the owner renews: its request is opened, and
/// approving that gives what was left out.
#[tokio::test]
async fn the_agents_own_request_opened_by_renew_tells_what_was_left_out() {
    let mut asked = Asked::new().await;
    let kept = choice(&[1], &["contents:write", "checks:read"]);
    let grant = asked.approve(&kept).await;
    let again = with_extras_for(Window::H1, &[REPO_A], "checks:read");
    let (id, _) = ask(&asked.broker, &asked.key, "/v1/requests?partial=1", &again).await;

    let page = start_renewing(&mut asked, &grant).await;
    assert_eq!(asked.id, id);
    assert!(!page.contains("as you chose before"), "{page}");
    let line = format!(
        "<p>You had left out of it: <code><bdi>{REPO_B}</bdi></code>; \
         <code class=\"perm\">issues: write</code>, \
         <code class=\"perm\">pull_requests: write</code></p>"
    );
    assert!(page.contains(&line), "{page}");
}

/// The extra that was left out had raised a permission of the default, so the grant lacks
/// that one: it serves alone, but loses to a grant with nothing left out, also once it was
/// renewed.
#[tokio::test]
async fn a_mint_naming_nothing_prefers_a_grant_that_kept_a_raised_default() {
    const DEFAULT: &str = "contents:write,issues:read";
    let contents = &[("contents", "write"), ("metadata", "read")][..];
    let whole = &[
        ("contents", "write"),
        ("issues", "read"),
        ("metadata", "read"),
    ][..];
    let mut asked = quiet(Asked::asking(
        "/v1/requests?partial=1",
        DEFAULT,
        "issues:write",
    ))
    .await;
    let mut part = asked.approve(&choice(&[1], &["contents:write"])).await;
    assert_eq!(mint_from(&asked, None, contents).await, part["grant_id"]);
    part = renewed(&mut asked, &part).await;
    assert_eq!(mint_from(&asked, None, contents).await, part["grant_id"]);

    allow(&asked.broker, DEFAULT, "checks:read");
    let full = approve_extra(&mut asked, "checks:read").await;
    for renewal in [false, true] {
        if renewal {
            renewed(&mut asked, &part).await;
        }
        assert_eq!(
            mint_from(&asked, None, whole).await,
            full.as_str(),
            "{renewal}"
        );
    }
}

/// An extra that the default never had counts as well, though the token is the same from
/// either grant.
#[tokio::test]
async fn a_mint_naming_nothing_prefers_a_grant_without_an_extra_left_out() {
    let legacy = &[
        ("contents", "write"),
        ("issues", "write"),
        ("metadata", "read"),
        ("pull_requests", "write"),
    ][..];
    let mut asked = quiet(Asked::new()).await;
    let mut part = asked
        .approve(&choice(
            &[1],
            &["contents:write", "issues:write", "pull_requests:write"],
        ))
        .await;
    let full = approve_extra(&mut asked, "checks:read").await;
    for renewal in [false, true] {
        if renewal {
            part = renewed(&mut asked, &part).await;
        }
        assert_eq!(
            mint_from(&asked, None, legacy).await,
            full.as_str(),
            "{renewal}"
        );
        let named = mint_from(&asked, Some("issues:write"), &legacy[1..3]).await;
        assert_eq!(named, part["grant_id"], "{renewal}");
    }
}
