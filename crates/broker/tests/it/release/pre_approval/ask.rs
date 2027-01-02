//! An agent asks for the next releases of a repository before there is a tag or a commit.

use crate::common::quiet;
use axum::http::StatusCode;
use serde_json::{Value, json};
use ssh_key::PrivateKey;
use warden_broker::policy::ReleaseSigningKey;
use warden_broker::requests::RequestError;
use warden_broker::testkit::upstream::Scripted;
use warden_broker::testkit::{FakeBackend, TestBroker, TestResponse};
use warden_broker_proto::permissions::Answer;
use warden_broker_proto::release::NOT_CONFIGURED;
use warden_broker_proto::{CreateRequest, PendingRequest, Window};

use super::super::{HEAD, Harness, MANIFEST, NOW, REPO, TAG, asked_ahead};
use super::{DAY, ahead, count, granted, next_token, pre_approve, ready, release_app};
use crate::common::ahead::{PATH, answer, need, put_rules_in};
use crate::common::automatic::{AGENT, Credential, create, submit};
use crate::common::request_limits::lower_new_requests;

const REQUESTS: &str = "SELECT count(*) FROM requests";
/// The places in the agent's limits that no stored request holds.
const PLACES: &str = "SELECT count(*) FROM automatic_checks";

/// What a check answers for the access and the time of `request`.
async fn check(h: &Harness, key: &PrivateKey, request: &CreateRequest) -> Answer {
    let access = serde_json::to_value(&request.access).unwrap();
    let secs = request.window.secs().try_into().unwrap();
    answer(&key.post(&h.broker, PATH, &need(&access, secs)).await)
}

#[tokio::test]
async fn releases_can_be_asked_for_ahead() {
    let (h, key) = ready().await;
    let request = ahead(2, 7);
    assert_eq!(check(&h, &key, &request).await, Answer::NeedsApproval);
    let created = create(&h.broker, &key, &request).await;
    assert_eq!(created.created, Some(true));
    assert_eq!((created.automatic, created.rule_note), (None, None));
    let bell = h.broker.capture.next().await;
    assert_eq!(
        bell.title,
        format!("warden: {AGENT} wants the next 2 releases of {REPO}")
    );

    let pending = h.broker.get("/pending").await;
    for shown in [
        "The next 2 releases",
        "You will not see a release before it is made",
        "Tagger ",
    ] {
        assert!(pending.body.contains(shown), "{shown}: {}", pending.body);
    }

    // The case of the repository makes no other request.
    let other_case = asked_ahead("Release this week", "Example-Owner/Example-Repo", 2, 7);
    for same in [request, other_case] {
        let again = create(&h.broker, &key, &same).await;
        assert_eq!(again.created, Some(false));
        assert_eq!(again.id, created.id);
        let pending = Answer::Pending {
            id: created.id.clone(),
        };
        assert_eq!(check(&h, &key, &same).await, pending);
    }
    assert_eq!(count(&h, REQUESTS).await, 1);
    assert_eq!(h.broker.capture.rung().len(), 1);
}

/// Whoever copies the key of a bearer agent gets what the rule allows, so each page that leads to the
/// approval says so before there is a rule.
#[tokio::test]
async fn every_page_warns_that_the_agent_uses_a_plain_token() {
    const WARNING: &str = "This agent uses a plain token.";
    let needs = json!({"goal": "Release this week", "needs": [
        {"access": TestBroker::commit_signing_request("Sign", Window::H1).access, "secs": 3600},
        {"access": ahead(2, 7).access, "secs": 7 * DAY},
    ]});
    let set = "/v1/permissions/request";
    let (h, signing) = ready().await;
    for warns in [true, false] {
        for (path, body, page) in [
            (
                "/v1/requests",
                serde_json::to_value(ahead(2, 7)).unwrap(),
                "approve",
            ),
            (set, needs.clone(), "sets"),
        ] {
            let made = if warns {
                h.agent_key.post(&h.broker, path, &body).await
            } else {
                signing.post(&h.broker, path, &body).await
            };
            assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
            let token = next_token(&h).await;
            for shown in [format!("/{page}/{token}"), "/pending".to_owned()] {
                let shown = h.broker.get(&shown).await;
                assert_eq!(shown.status, StatusCode::OK, "{}", shown.body);
                assert_eq!(
                    shown.body.contains(WARNING),
                    warns,
                    "{page}: {}",
                    shown.body
                );
            }
            // None waits beside the next one, which could show the warning for it.
            let requests = &h.broker.state().requests;
            let agent = if warns { "build-agent" } else { AGENT };
            let agent = agent.parse().unwrap();
            let made = made.json();
            let all = made["results"].as_array().cloned();
            for made in all.unwrap_or_else(|| vec![made]) {
                let id = made["id"].as_str().unwrap().parse().unwrap();
                requests.cancel(&agent, &id).await.unwrap();
            }
        }
    }
}

/// What a repository that cannot be released is without.
#[derive(Debug, Clone, Copy)]
enum Without {
    Key,
    App,
    Installation,
    Answer,
}

#[tokio::test]
async fn a_repository_that_cannot_be_released_is_refused_before_the_owner_is_asked() {
    let unavailable = RequestError::ReleaseUnavailable.to_string();
    let (h, key) = ready().await;
    let backend = &h.broker.backend;
    for (without, status, why) in [
        (Without::Key, StatusCode::BAD_REQUEST, NOT_CONFIGURED),
        (Without::App, StatusCode::BAD_REQUEST, NOT_CONFIGURED),
        (
            Without::Installation,
            StatusCode::BAD_REQUEST,
            "\"the release App is not installed on this repository, or GitHub cannot say\"",
        ),
        (
            Without::Answer,
            StatusCode::SERVICE_UNAVAILABLE,
            unavailable.as_str(),
        ),
    ] {
        // What the round before took away.
        let same = ReleaseSigningKey::for_tests(REPO, h.key.clone(), Some(MANIFEST), true);
        backend.replace_release_keys(same);
        backend.set_release_app(Some(release_app("987654")));
        let mut repository = REPO;
        match without {
            Without::Key => repository = "example-owner/no-key",
            Without::App => backend.set_release_app(None),
            Without::Installation => {
                repository = "example-owner/not-installed";
                let signing =
                    ReleaseSigningKey::for_tests(repository, h.key.clone(), Some(MANIFEST), true);
                backend.replace_release_keys(signing);
            }
            Without::Answer => {
                let answer = Scripted::with_body(500, r#"{"message":"marker-github-said-this"}"#);
                h.upstream.github_release().answer_everything_with(answer);
            }
        }
        let request = asked_ahead("Release this week", repository, 2, 7);
        let refused = submit(&h.broker, &key, &request).await;
        assert_eq!(refused.status, status, "{without:?}: {}", refused.body);
        assert!(refused.body.contains(why), "{without:?}: {}", refused.body);
        assert!(!refused.body.contains("marker"), "{}", refused.body);
        assert_eq!(count(&h, REQUESTS).await, 0, "{without:?}");
        assert!(h.broker.capture.rung().is_empty(), "{without:?}");
    }
}

#[tokio::test]
async fn what_a_rule_allows_already_is_not_asked_again() {
    let (h, key) = quiet(ready()).await;
    let until = NOW + 7 * DAY;
    pre_approve(&h, 2, until).await;
    let before = (count(&h, REQUESTS).await, h.broker.capture.rung().len());
    let allowed = Answer::Allowed { until: Some(until) };
    assert_eq!(check(&h, &key, &ahead(2, 7)).await, allowed);
    let refused = submit(&h.broker, &key, &ahead(2, 7)).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    let why = "a rule of the owner allows this already";
    assert!(refused.body.contains(why), "{}", refused.body);
    let after = (count(&h, REQUESTS).await, h.broker.capture.rung().len());
    assert_eq!(after, before);

    for more in [ahead(3, 7), ahead(2, 8)] {
        assert_eq!(check(&h, &key, &more).await, Answer::NeedsApproval);
    }
    granted(&h, &key, TAG, HEAD).await;
    assert_eq!(check(&h, &key, &ahead(2, 1)).await, Answer::NeedsApproval);
    assert_eq!(check(&h, &key, &ahead(1, 1)).await, allowed);
}

/// The next 2 releases, as one need of a set.
fn next_releases() -> Value {
    json!({"access": ahead(2, 7).access, "secs": 7 * DAY})
}

async fn post_set(h: &Harness, key: &PrivateKey, needs: &[Value]) -> TestResponse {
    let body = json!({"goal": "Release this week", "needs": needs});
    key.post(&h.broker, "/v1/permissions/request", &body).await
}

/// Ask for the next 2 releases as the one need of a set, and return the answer for it.
async fn ask_in_set(h: &Harness, key: &PrivateKey) -> Value {
    let made = post_set(h, key, &[next_releases()]).await;
    assert!(made.status.is_success(), "{}", made.body);
    made.json()["results"][0].clone()
}

/// A request for more than the rule allows waits, and what the rule does allow needs no owner.
#[tokio::test]
async fn a_set_goes_by_the_rule_before_a_request_that_waits() {
    let (h, key) = ready().await;
    let until = NOW + 7 * DAY;
    pre_approve(&h, 2, until).await;
    let waiting = create(&h.broker, &key, &ahead(3, 7)).await;
    assert_eq!(waiting.created, Some(true));
    let before = count(&h, REQUESTS).await;
    let allowed = Answer::Allowed { until: Some(until) };
    assert_eq!(check(&h, &key, &ahead(2, 7)).await, allowed);
    let answer = ask_in_set(&h, &key).await;
    assert_eq!(answer, json!({"result": "allowed", "until": until}));

    // The rule allows nothing under another policy, so the answer is the request that waits.
    let same = ReleaseSigningKey::for_tests(REPO, h.key.clone(), Some(MANIFEST), true);
    let other = same.with_tagger_email("other@example.com");
    h.broker.backend.replace_release_keys(other);
    let answer = ask_in_set(&h, &key).await;
    assert_eq!(answer["result"], "waiting", "{answer}");
    assert_eq!(answer["id"], waiting.id.as_str(), "{answer}");
    assert_eq!(answer["created"], false, "{answer}");
    assert_eq!(count(&h, REQUESTS).await, before);
    assert_eq!(count(&h, PLACES).await, 0);
}

#[tokio::test]
async fn a_set_that_a_rule_allows_gives_its_place_back() {
    const MAX_NEW: u32 = 6;
    let (h, key) = quiet(ready()).await;
    lower_new_requests(&h.broker, MAX_NEW).await;
    pre_approve(&h, 2, NOW + 7 * DAY).await;
    // More often than an agent may ask for something new.
    for _ in 0..=MAX_NEW {
        assert_eq!(ask_in_set(&h, &key).await["result"], "allowed");
        assert_eq!(count(&h, PLACES).await, 0);
    }
    // What the policy refuses uses up the limits, as a request alone does.
    h.broker.backend.set_release_app(None);
    assert_eq!(ask_in_set(&h, &key).await["result"], "impossible");
    assert_eq!(count(&h, PLACES).await, 1);
}

/// The rule cannot be compared with the release policy, so nothing says that it allows this.
#[tokio::test]
async fn an_outage_uses_up_the_limits_also_while_a_request_waits() {
    const MAX_NEW: u32 = 6;
    let (h, key) = quiet(ready()).await;
    lower_new_requests(&h.broker, MAX_NEW).await;
    pre_approve(&h, 2, NOW + 7 * DAY).await;
    create(&h.broker, &key, &ahead(3, 7)).await;
    let made = count(&h, REQUESTS).await;
    let down = Some("connect down");
    h.broker.backend.set_release_app_outage(down);
    for taken in 1..=i64::from(MAX_NEW) - made {
        let refused = post_set(&h, &key, &[next_releases()]).await;
        let status = refused.status;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{}", refused.body);
        assert_eq!(count(&h, PLACES).await, taken);
    }
    h.broker.backend.set_release_app_outage(None);
    let refused = post_set(&h, &key, &[next_releases()]).await;
    let status = refused.status;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{}", refused.body);
    assert_eq!(count(&h, REQUESTS).await, made);
}

/// The rule answers one of them, but only the policy tells that the other waits already.
#[tokio::test]
async fn a_set_keeps_its_place_if_one_of_it_needed_the_policy() {
    let (h, key) = ready().await;
    pre_approve(&h, 2, NOW + 7 * DAY).await;
    let secret = FakeBackend::example_api_secret();
    h.broker.backend.set_api_secret(secret, "not-a-real-secret");
    let read = json!({"access": {"kind": "api", "secret": "github"}, "secs": 900});
    let mut spelled_out = read.clone();
    spelled_out["access"]["methods"] = json!(["GET"]);
    let made = post_set(&h, &key, std::slice::from_ref(&read)).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);

    for (read, places) in [(read, 0), (spelled_out, 1)] {
        for needs in [[next_releases(), read.clone()], [read, next_releases()]] {
            let before = count(&h, PLACES).await;
            let answer = post_set(&h, &key, &needs).await.json();
            let mut results: Vec<&str> = answer["results"]
                .as_array()
                .unwrap()
                .iter()
                .map(|result| result["result"].as_str().unwrap())
                .collect();
            results.sort_unstable();
            assert_eq!(results, ["allowed", "waiting"], "{answer}");
            assert_eq!(count(&h, PLACES).await, before + places, "{answer}");
        }
    }
}

/// The first release would stop the rule for review, and ask the owner at the last minute.
#[tokio::test]
async fn a_rule_of_another_policy_does_not_keep_the_owner_from_being_asked() {
    let (h, key) = quiet(ready()).await;
    let until = NOW + 7 * DAY;
    // A tag gets one grant, whichever rule gives it.
    for (in_set, tag) in [(false, TAG), (true, "v1.2.4")] {
        put_rules_in(&h.broker, "deleted").await;
        let same = ReleaseSigningKey::for_tests(REPO, h.key.clone(), Some(MANIFEST), true);
        h.broker.backend.replace_release_keys(same.clone());
        pre_approve(&h, 2, until).await;
        if in_set {
            let allowed = ask_in_set(&h, &key).await;
            assert_eq!(allowed, json!({"result": "allowed", "until": until}));
        }
        let other = same.with_tagger_email("other@example.com");
        h.broker.backend.replace_release_keys(other);
        if in_set {
            let answer = ask_in_set(&h, &key).await;
            assert_eq!(answer["result"], "waiting", "{answer}");
        } else {
            create(&h.broker, &key, &ahead(2, 7)).await;
        }
        let token = next_token(&h).await;
        let approved = if in_set {
            let mut passkey = h.broker.enroll_soft_passkey().await;
            let week = [json!({"approve": {"window": "7d"}})];
            h.broker.decide_set(&mut passkey, &token, &week).await
        } else {
            h.broker.approve(&token, Window::D7).await
        };
        assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
        granted(&h, &key, tag, HEAD).await;
    }
}

/// Whatever a rule allows, nothing can be released any more.
#[tokio::test]
async fn a_rule_does_not_hide_that_releases_are_not_configured() {
    let (h, key) = ready().await;
    pre_approve(&h, 2, NOW + 7 * DAY).await;
    h.broker.backend.set_release_app(None);
    let refused = submit(&h.broker, &key, &ahead(2, 7)).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    assert!(refused.body.contains(NOT_CONFIGURED), "{}", refused.body);
    let answer = ask_in_set(&h, &key).await;
    let impossible = json!({"result": "impossible", "reason": NOT_CONFIGURED});
    assert_eq!(answer, impossible);
}

#[tokio::test]
async fn a_rule_that_was_stopped_or_ended_allows_nothing_ahead() {
    let (h, key) = ready().await;
    pre_approve(&h, 2, NOW + DAY).await;
    for (state, now) in [
        ("paused", NOW),
        ("needs_review", NOW),
        ("enabled", NOW + DAY),
    ] {
        put_rules_in(&h.broker, "enabled").await;
        assert!(matches!(
            check(&h, &key, &ahead(1, 1)).await,
            Answer::Allowed { .. }
        ));
        put_rules_in(&h.broker, state).await;
        h.broker.clock.set(now);
        let answer = check(&h, &key, &ahead(1, 1)).await;
        assert_eq!(answer, Answer::NeedsApproval, "{state}");
    }
}

#[tokio::test]
async fn a_client_that_does_not_know_the_kind_is_not_shown_it() {
    let (h, key) = ready().await;
    let created = create(&h.broker, &key, &ahead(2, 7)).await;
    let list = async |query: &str| -> Vec<Value> {
        let path = format!("/v1/requests{query}");
        let listed = h.broker.api_signed(&key, AGENT, "GET", &path, b"").await;
        assert_eq!(listed.status, StatusCode::OK, "{}", listed.body);
        serde_json::from_value(listed.json()).unwrap()
    };
    let older = "?operations=true&permissions=true&trusted_apps=true";
    for query in ["", "?permissions=true", older] {
        assert_eq!(list(query).await, Vec::<Value>::new(), "{query}");
    }
    let listed = list(&format!("{older}&release_permissions=true")).await;
    let [one] = listed.as_slice() else {
        panic!("{listed:?}")
    };
    assert_eq!(
        one["access"],
        json!({"kind": "release_permission", "repository": REPO, "count": 2})
    );
    let read: PendingRequest = serde_json::from_value(one.clone()).unwrap();
    assert_eq!(read.id, created.id);
}
