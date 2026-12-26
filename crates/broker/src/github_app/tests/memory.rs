//! What is remembered of the App's permissions, for how long, and for whom.

use std::time::{Duration, Instant};

use super::{NOW, upstream};
use crate::github_app::{GithubApi, MintError};
use crate::policy::GithubAppKey;
use crate::testkit::github_app::{APP_ID, INSTALLATION_ID, github_app_key};
use crate::testkit::upstream::{Gate, HttpsUpstream, Scripted, installation_json};

const OTHER_KEY: &[u8] =
    include_bytes!("../../../tests/fixtures/throwaway-test-only-rsa-pkcs8.key");

fn holding(permissions: &[(&str, &str)]) -> Scripted {
    Scripted::with_body(200, installation_json(permissions))
}

/// GitHub, whose installation holds `metadata:read` and `checks:read`.
async fn github() -> (HttpsUpstream, GithubApi) {
    let (upstream, api) = upstream().await;
    upstream.answer_github_installation(Some(holding(&[("checks", "read"), ("metadata", "read")])));
    (upstream, api)
}

/// The permissions offered at `at`, and whether they were remembered.
async fn ask(
    api: &GithubApi,
    key: &GithubAppKey,
    at: Instant,
) -> Result<(String, bool), MintError> {
    api.requestable_recently(key, NOW, at)
        .await
        .map(|(set, remembered)| (set.to_string(), remembered))
}

fn lookups(upstream: &HttpsUpstream) -> usize {
    upstream
        .received()
        .iter()
        .filter(|r| r.path_and_query == "/app")
        .count()
}

#[tokio::test]
async fn an_answer_is_used_for_a_minute_from_before_it_was_asked() {
    let (upstream, api) = github().await;
    let key = github_app_key().0;
    let start = Instant::now();
    let held = "checks:read,metadata:read".to_owned();
    assert_eq!(ask(&api, &key, start).await, Ok((held.clone(), false)));
    upstream.answer_github_installation(Some(holding(&[("metadata", "read")])));
    let last = start + Duration::from_millis(59_999);
    assert_eq!(ask(&api, &key, last).await, Ok((held, true)));
    let end = start + Duration::from_secs(60);
    assert_eq!(
        ask(&api, &key, end).await,
        Ok(("metadata:read".to_owned(), false))
    );
    assert_eq!(lookups(&upstream), 2);
}

#[tokio::test]
async fn failures_are_not_remembered() {
    let suspended = |at: serde_json::Value| {
        let body = installation_json(&[("metadata", "read")]);
        let mut body: serde_json::Value = serde_json::from_slice(&body).unwrap();
        body["suspended_at"] = at;
        Scripted::with_body(200, body.to_string())
    };
    let (upstream, api) = github().await;
    let key = github_app_key().0;
    let at = Instant::now();
    for (answer, failure) in [
        (Scripted::with_body(500, ""), MintError::Refused(500)),
        (Scripted::with_body(403, ""), MintError::Refused(403)),
        (Scripted::with_body(404, ""), MintError::Refused(404)),
        (Scripted::with_body(200, "{"), MintError::Malformed),
        (holding(&[("checks", "read")]), MintError::Malformed),
        (
            suspended("2026-11-08T12:00:00Z".into()),
            MintError::WrongScope,
        ),
    ] {
        upstream.script_github_installation(answer);
        assert_eq!(ask(&api, &key, at).await, Err(failure));
    }
    assert_eq!(ask(&api, &key, at).await.map(|(_, was)| was), Ok(false));
    assert_eq!(lookups(&upstream), 7);
}

#[tokio::test]
async fn another_key_app_installation_or_account_is_asked_for() {
    let (upstream, api) = github().await;
    let known = github_app_key().0;
    let at = Instant::now();
    ask(&api, &known, at).await.unwrap();
    let app = |id: &str, installation: u64, pem: &[u8]| {
        GithubAppKey::new(id.to_owned(), installation, pem).unwrap()
    };
    let own_pem = crate::testkit::github_app::RSA2048_PKCS8;
    let mut elsewhere = known.clone();
    elsewhere.owner = Some("someone-else".to_owned());
    // The fixture answers for one App, one installation and one account.
    for (key, expected) in [
        (app(APP_ID, INSTALLATION_ID, OTHER_KEY), Ok(false)),
        (
            app("654321", INSTALLATION_ID, own_pem),
            Err(MintError::WrongScope),
        ),
        (
            app(APP_ID, INSTALLATION_ID + 1, own_pem),
            Err(MintError::WrongScope),
        ),
        (elsewhere, Err(MintError::WrongScope)),
    ] {
        let before = lookups(&upstream);
        assert_eq!(ask(&api, &key, at).await.map(|(_, was)| was), expected);
        assert_eq!(lookups(&upstream), before + 1);
    }
    assert_eq!(ask(&api, &known, at).await.map(|(_, was)| was), Ok(true));
}

#[tokio::test]
async fn the_items_own_limits_are_not_remembered() {
    use crate::policy::GithubPermissionPolicy;
    use warden_broker_proto::github_permissions::PermissionSet;
    let (upstream, api) = github().await;
    let admin = [("checks", "admin"), ("metadata", "read")];
    upstream.answer_github_installation(Some(holding(&admin)));
    let at = Instant::now();
    let with_extra = |extras: &str| {
        github_app_key().0.with_permissions(GithubPermissionPolicy {
            allowed_extras: PermissionSet::parse(extras).unwrap(),
            ..GithubPermissionPolicy::legacy()
        })
    };
    for (extras, offered, remembered) in [
        ("checks:admin", "checks:admin,metadata:read", false),
        ("checks:read", "checks:write,metadata:read", true),
    ] {
        assert_eq!(
            ask(&api, &with_extra(extras), at).await,
            Ok((offered.to_owned(), remembered))
        );
    }
}

#[tokio::test]
async fn two_at_once_share_one_lookup_and_its_failure() {
    for (status, shared) in [(200, true), (500, false)] {
        let (upstream, api) = github().await;
        let key = github_app_key().0;
        let at = Instant::now();
        let gate = Gate::new();
        let body = installation_json(&[("metadata", "read")]);
        upstream.script_github_installation(Scripted::with_body(status, body).held_by(&gate));
        // Polled in order: both wait before the gate opens, and GitHub cannot answer
        // the first until then.
        let (first, second, ()) = tokio::join!(ask(&api, &key, at), ask(&api, &key, at), async {
            gate.open();
        });
        assert_eq!(first.is_ok(), shared);
        assert_eq!(first.map(|(set, _)| set), second.map(|(set, _)| set));
        assert_eq!(lookups(&upstream), 1);
    }
}

#[tokio::test]
async fn a_lookup_under_way_when_it_is_forgotten_is_not_remembered() {
    let (upstream, api) = github().await;
    let key = github_app_key().0;
    let at = Instant::now();
    let (first, ()) = tokio::join!(ask(&api, &key, at), async {
        api.forget_permissions(&key);
    });
    assert_eq!(first.map(|(_, was)| was), Ok(false));
    assert_eq!(ask(&api, &key, at).await.map(|(_, was)| was), Ok(false));
    assert_eq!(lookups(&upstream), 2);
}

#[tokio::test]
async fn a_remembered_answer_that_cannot_be_evaluated_is_asked_for_again() {
    use crate::policy::GithubPermissionPolicy;
    use warden_broker_proto::github_permissions::PermissionSet;
    let (upstream, api) = github().await;
    // Without the public schema, admin held can only be offered when the item names it.
    upstream.script_route(
        "/repos/github/rest-api-description/contents/descriptions/api.github.com/api.github.com.json",
        Scripted::with_body(429, ""),
    );
    upstream.answer_github_installation(Some(holding(&[
        ("future_permission", "admin"),
        ("metadata", "read"),
    ])));
    let at = Instant::now();
    let named = github_app_key().0.with_permissions(GithubPermissionPolicy {
        allowed_extras: PermissionSet::parse("future_permission:admin").unwrap(),
        ..GithubPermissionPolicy::legacy()
    });
    assert_eq!(ask(&api, &named, at).await.map(|(_, was)| was), Ok(false));
    upstream.answer_github_installation(Some(holding(&[
        ("future_permission", "write"),
        ("metadata", "read"),
    ])));
    assert_eq!(
        ask(&api, &github_app_key().0, at).await,
        Ok(("future_permission:write,metadata:read".to_owned(), false))
    );
    assert_eq!(lookups(&upstream), 2);
}

#[tokio::test]
async fn a_cancelled_first_caller_leaves_the_next_to_look_up() {
    let (upstream, api) = github().await;
    let key = github_app_key().0;
    let at = Instant::now();
    let gate = Gate::new();
    let held = installation_json(&[("metadata", "read")]);
    upstream.script_github_installation(Scripted::with_body(200, held).held_by(&gate));
    let mut first = Box::pin(ask(&api, &key, at));
    tokio::select! {
        answer = &mut first => panic!("GitHub's answer is held: {answer:?}"),
        () = async {
            // The installation is the held answer.
            while !upstream
                .received()
                .iter()
                .any(|r| r.path_and_query.starts_with("/app/installations/"))
            {
                tokio::task::yield_now().await;
            }
        } => {}
    }
    // Polled first, so it waits on the first caller before that one is dropped.
    let (next, ()) = tokio::join!(ask(&api, &key, at), async { drop(first) });
    assert_eq!(next.map(|(_, was)| was), Ok(false));
    assert_eq!(lookups(&upstream), 2);
    gate.open();
}
