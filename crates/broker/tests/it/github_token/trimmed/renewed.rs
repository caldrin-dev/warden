//! Renewing a grant that the owner approved in part: what was left out stays out, and a
//! token for no permission in particular comes from a grant with nothing left out when
//! there is one.

use super::*;
use crate::common::quiet;

/// Ask for `REPO_A` with `extras`, approve it whole, and return the grant's id.
pub(super) async fn approve_extra(asked: &mut Asked, extras: &str) -> String {
    let extra = with_extras_for(Window::H1, &[REPO_A], extras);
    let (id, token) = ask(&asked.broker, &asked.key, "/v1/requests", &extra).await;
    asked
        .upstream
        .script_github_token(resolved(&asked.broker, &[(1, REPO_A)]));
    let done = asked
        .broker
        .approve_with(&mut asked.passkey, &token, Window::H1)
        .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    super::super::approved_grant(&asked.broker, &asked.agent, &id).await
}

/// Mint for `REPO_A` naming `wanted`, which must give exactly `granted`, and return the
/// grant it came from.
pub(super) async fn mint_from(
    asked: &Asked,
    wanted: Option<&str>,
    granted: &[(&str, &str)],
) -> Value {
    asked.upstream.script_github_token(token_answer(
        "ghs_test_0123456789",
        asked.broker.clock.now() + 3600,
        &[(1, REPO_A)],
        granted,
        "selected",
    ));
    let minted = asked.mint(REPO_A, wanted).await;
    assert_eq!(minted.status, StatusCode::OK, "{}", minted.body);
    minted.json()["grant_id"].clone()
}

/// What the pending request `asked.id` does not ask for again, as stored.
pub(super) async fn left_out(asked: &Asked) -> String {
    sqlx::query_scalar("SELECT left_out FROM github_permissions WHERE request_id = $1")
        .bind(asked.id.as_str())
        .fetch_one(&asked.broker.state().pool)
        .await
        .unwrap()
}

async fn renew(asked: &Asked, grant: &Value) -> TestResponse {
    let repositories: Vec<(u64, &str)> = grant["access"]["repositories"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["id"].as_u64().unwrap(), r["name"].as_str().unwrap()))
        .collect();
    asked
        .upstream
        .script_github_token(resolved(&asked.broker, &repositories));
    let grant = grant["grant_id"].as_str().unwrap();
    asked
        .broker
        .post_json(&format!("/grants/{grant}/renew"), &json!({}))
        .await
}

/// Start renewing `grant`: `asked` is then about the renewal. Returns its page.
pub(super) async fn start_renewing(asked: &mut Asked, grant: &Value) -> String {
    let renewed = renew(asked, grant).await;
    assert_eq!(renewed.status, StatusCode::OK, "{}", renewed.body);
    let link = renewed.json()["link"].as_str().unwrap().to_owned();
    asked.token = link.rsplit('/').next().unwrap().to_owned();
    let id: String = sqlx::query_scalar("SELECT id FROM requests WHERE status = 'pending'")
        .fetch_one(&asked.broker.state().pool)
        .await
        .unwrap();
    asked.id = id.parse().unwrap();
    let page = asked.broker.get(&format!("/approve/{}", asked.token)).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    page.body
}

/// Approve all that the pending request asks for, and return the grant.
pub(super) async fn approve_whole(asked: &mut Asked) -> Value {
    let done = asked
        .broker
        .approve_with(&mut asked.passkey, &asked.token, Window::H1)
        .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    asked.status().await
}

/// Renew `grant` and approve that whole.
pub(super) async fn renewed(asked: &mut Asked, grant: &Value) -> Value {
    start_renewing(asked, grant).await;
    approve_whole(asked).await
}

#[tokio::test]
async fn a_default_permission_left_out_stays_out_over_every_renewal() {
    const LEFT_OUT: &str = "issues:write,pull_requests:write";
    let mut asked = quiet(Asked::new()).await;
    let mut grant = asked
        .approve(&choice(&[1], &["contents:write", "checks:read"]))
        .await;
    let both = &["issues: write", "pull_requests: write"][..];
    // The page names what the default holds of it, at the default's level.
    for (default, told, holds) in [
        (LEGACY, both, "checks:read,contents:write,metadata:read"),
        (LEGACY, both, "checks:read,contents:write,metadata:read"),
        // The default changes: what is new in it comes in, and what was left out stays
        // out at any level, also when it was gone from the default for a while.
        (
            "actions:read,contents:write,issues:read",
            &["issues: read"],
            "actions:read,checks:read,contents:write,metadata:read",
        ),
        (
            "contents:read",
            &[],
            "checks:read,contents:read,metadata:read",
        ),
        (LEGACY, both, "checks:read,contents:write,metadata:read"),
    ] {
        allow(&asked.broker, default, "checks:read");
        asked
            .upstream
            .answer_github_installation(Some(installation_with(&[
                ("actions", "read"),
                ("checks", "read"),
            ])));
        let page = start_renewing(&mut asked, &grant).await;
        if told.is_empty() {
            assert!(!page.contains("as you chose before"), "{default}: {page}");
        } else {
            let told: Vec<String> = told
                .iter()
                .map(|permission| format!("<code class=\"perm\">{permission}</code>"))
                .collect();
            let line = format!("Leaves out {}, as you chose before", told.join(", "));
            assert!(page.contains(&line), "{default}: {page}");
        }
        assert_eq!(left_out(&asked).await, LEFT_OUT, "{default}");
        grant = approve_whole(&mut asked).await;
        assert_eq!(grant["access"]["permissions"], holds, "{default}");
        assert_eq!(
            grant["access"]["extra_permissions"],
            "checks:read,metadata:read"
        );
        assert_eq!(
            grant["access"]["repositories"],
            json!([{"name": REPO_A, "id": 1}])
        );
        // The renewal was approved whole.
        assert_eq!(grant.get("withheld"), None, "{default}: {grant}");
    }
}

/// The page does not offer it, and neither does the route behind the button.
#[tokio::test]
async fn a_renewal_without_part_of_the_default_cannot_become_a_rule() {
    let mut asked = quiet(Asked::new()).await;
    let grant = asked
        .approve(&choice(&[1], &["contents:write", "checks:read"]))
        .await;
    let page = start_renewing(&mut asked, &grant).await;
    assert!(!page.contains("set-up-rule"), "{page}");
    let review = format!("/approve/{}/automatic", asked.token);
    let review = asked.broker.get(&review).await;
    assert_eq!(review.status, StatusCode::BAD_REQUEST, "{}", review.body);
    assert!(review.body.contains("whole request"), "{}", review.body);
}

/// The owner can leave out more of a renewal: the next one asks for neither.
#[tokio::test]
async fn what_a_renewal_leaves_out_adds_to_what_was_left_out_before() {
    let mut asked = Asked::new().await;
    let first = asked
        .approve(&choice(
            &[1, 2],
            &["contents:write", "pull_requests:write", "checks:read"],
        ))
        .await;
    start_renewing(&mut asked, &first).await;
    assert_eq!(left_out(&asked).await, "issues:write");
    let second = asked
        .approve(&choice(&[1, 2], &["contents:write", "checks:read"]))
        .await;
    assert_eq!(
        second["withheld"],
        json!({"permissions": "pull_requests:write"})
    );
    start_renewing(&mut asked, &second).await;
    assert_eq!(left_out(&asked).await, "issues:write,pull_requests:write");
    let third = approve_whole(&mut asked).await;
    assert_eq!(
        third["access"]["permissions"],
        "checks:read,contents:write,metadata:read"
    );
}

/// An extra left out is not asked for again either. One that raised a permission of the
/// default took all of it out; one the default does not have is kept too, in case it joins
/// the default later.
#[tokio::test]
async fn an_extra_left_out_stays_out_of_a_renewal() {
    let mut asked = Asked::asking(
        "/v1/requests?partial=1",
        "contents:write,issues:read",
        "checks:read,issues:write",
    )
    .await;
    let mut grant = asked.approve(&choice(&[1], &["contents:write"])).await;
    assert_eq!(grant["withheld"]["permissions"], "checks:read,issues:write");
    for _ in 0..2 {
        grant = renewed(&mut asked, &grant).await;
        assert_eq!(left_out(&asked).await, "checks:read,issues:write");
        assert_eq!(
            grant["access"]["permissions"],
            "contents:write,metadata:read"
        );
        assert_eq!(grant["access"].get("extra_permissions"), None, "{grant}");
    }
}

#[tokio::test]
async fn an_extra_left_out_that_joined_the_default_stays_out() {
    let mut asked = quiet(Asked::new()).await;
    let grant = asked
        .approve(&choice(&[1], &["contents:write", "issues:write"]))
        .await;
    allow(
        &asked.broker,
        &format!("checks:read,{LEGACY}"),
        "actions:read",
    );
    let grant = renewed(&mut asked, &grant).await;
    assert_eq!(left_out(&asked).await, "checks:read,pull_requests:write");
    assert_eq!(
        grant["access"]["permissions"],
        "contents:write,issues:write,metadata:read"
    );
}

/// Nothing of the new default is left to ask for: the owner is told, not shown a page
/// that grants nothing.
#[tokio::test]
async fn a_renewal_with_nothing_left_is_not_made() {
    let mut asked = Asked::new().await;
    let grant = asked.approve(&choice(&[1], &["contents:write"])).await;
    allow(&asked.broker, "issues:write", "checks:read");
    let refused = renew(&asked, &grant).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert!(
        refused.body.contains("left out of this grant"),
        "{}",
        refused.body
    );
    assert_eq!(rows(&asked.broker, "grants").await, 1);
    let pending: i64 = sqlx::query_scalar("SELECT count(*) FROM requests WHERE status = 'pending'")
        .fetch_one(&asked.broker.state().pool)
        .await
        .unwrap();
    assert_eq!(pending, 0);
}

/// A grant whose request was stored before there was a `left_out` leaves nothing out:
/// it is renewed with the whole default.
#[tokio::test]
async fn a_row_from_before_leaves_nothing_out() {
    let mut asked = Asked::new().await;
    approve_whole(&mut asked).await;
    let grant = asked.status().await;
    sqlx::raw_sql(
        "CREATE TEMP TABLE kept AS SELECT request_id, permissions, beyond_default \
         FROM github_permissions; \
         DELETE FROM github_permissions; \
         INSERT INTO github_permissions (request_id, permissions, beyond_default) \
         SELECT request_id, permissions, beyond_default FROM kept; \
         DROP TABLE kept",
    )
    .execute(&asked.broker.state().pool)
    .await
    .unwrap();
    assert_eq!(left_out(&asked).await, "");
    let page = start_renewing(&mut asked, &grant).await;
    assert!(!page.contains("as you chose before"), "{page}");
    assert_eq!(left_out(&asked).await, "");
    let again = approve_whole(&mut asked).await;
    assert_eq!(again["access"], grant["access"]);
}

/// What was left out decides what a renewal asks for and which grant a token comes from,
/// so a grant for which it cannot be read allows nothing.
#[tokio::test]
async fn an_unreadable_left_out_refuses_the_grant() {
    // Each case overwrites the entire field. A refusal must leave the grant usable
    // after the original value is restored.
    let mut asked = Asked::new().await;
    let grant = asked.approve(&choice(&[1], &["contents:write"])).await;
    let pool = &asked.broker.state().pool;
    let original: Option<String> = sqlx::query_scalar("SELECT left_out FROM github_permissions")
        .fetch_one(pool)
        .await
        .unwrap();
    for planted in [
        "planted",
        "issues:write,",
        "pull_requests:write,issues:write",
        "issues:read,issues:write",
        "metadata:read",
        // The request asked for it, so it was not left out before.
        "contents:write",
    ] {
        let changed = sqlx::query("UPDATE github_permissions SET left_out = $1")
            .bind(planted)
            .execute(pool)
            .await
            .unwrap();
        assert_eq!(changed.rows_affected(), 1);
        let calls = asked.upstream.received().len();
        for wanted in [None, Some("contents:write")] {
            let minted = asked.mint(REPO_A, wanted).await;
            assert_eq!(
                minted.status,
                StatusCode::INTERNAL_SERVER_ERROR,
                "{planted}: {}",
                minted.body
            );
        }
        let id = grant["grant_id"].as_str().unwrap();
        let renewed = asked
            .broker
            .post_json(&format!("/grants/{id}/renew"), &json!({}))
            .await;
        assert_eq!(asked.upstream.received().len(), calls, "{planted}");
        assert!(
            renewed.status.is_server_error(),
            "{planted}: {}",
            renewed.body
        );
        assert!(!renewed.body.contains("planted"), "{}", renewed.body);
        sqlx::query("UPDATE github_permissions SET left_out = $1")
            .bind(&original)
            .execute(pool)
            .await
            .unwrap();
        assert_eq!(asked.status().await, grant, "{planted}");
    }
}

/// The owner approves an extra without `contents:write`, with an everyday grant live: a
/// plain `git push` goes on with the everyday one, whichever is newer.
#[tokio::test]
async fn a_grant_cut_down_does_not_take_over_from_the_everyday_one() {
    let everyday = async |asked: &mut Asked| {
        let request = TestBroker::github_token_request("push the fix", Window::H1, &[REPO_A]);
        let (id, token) = ask(&asked.broker, &asked.key, "/v1/requests", &request).await;
        asked
            .upstream
            .script_github_token(resolved(&asked.broker, &[(1, REPO_A)]));
        let done = asked
            .broker
            .approve_with(&mut asked.passkey, &token, Window::H1)
            .await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.body);
        quiet(super::super::approved_grant(
            &asked.broker,
            &asked.agent,
            &id,
        ))
        .await
    };
    let kept = choice(
        &[1],
        &["checks:read", "issues:write", "pull_requests:write"],
    );
    let mut asked = quiet(Asked::new()).await;
    for part_is_newer in [true, false] {
        if !part_is_newer {
            asked = asked.by_another("bot-2", "/v1/requests?partial=1").await;
        }
        let whole = if part_is_newer {
            let whole = everyday(&mut asked).await;
            asked.broker.clock.advance(60);
            asked.approve(&kept).await;
            whole
        } else {
            asked.approve(&kept).await;
            asked.broker.clock.advance(60);
            everyday(&mut asked).await
        };
        let legacy = &[
            ("contents", "write"),
            ("issues", "write"),
            ("metadata", "read"),
            ("pull_requests", "write"),
        ];
        assert_eq!(
            mint_from(&asked, None, legacy).await,
            whole,
            "part is newer: {part_is_newer}"
        );
    }
}

/// The part is contained in the whole grant, which serves every plain `git push`; a mint
/// that names what the part holds takes the part, which has the fewest permissions.
#[tokio::test]
async fn a_mint_naming_nothing_passes_over_a_part_of_another_grant() {
    let mut asked = quiet(Asked::new()).await;
    let mut part = asked.approve(&choice(&[1], &["contents:write"])).await;
    let full = approve_extra(&mut asked, "checks:read").await;

    let legacy = &[
        ("contents", "write"),
        ("issues", "write"),
        ("metadata", "read"),
        ("pull_requests", "write"),
    ][..];
    let contents = &[("contents", "write"), ("metadata", "read")][..];
    // The same once the part was renewed, when nothing is withheld from it any more.
    for renewal in [false, true] {
        if renewal {
            part = renewed(&mut asked, &part).await;
        }
        let part = part["grant_id"].as_str().unwrap();
        for (wanted, granted, from) in [
            (None, legacy, full.as_str()),
            (Some("contents:write"), contents, part),
        ] {
            assert_eq!(
                mint_from(&asked, wanted, granted).await,
                from,
                "{wanted:?}, {renewal}"
            );
        }
    }
}
