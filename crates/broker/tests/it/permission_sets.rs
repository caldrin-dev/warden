//! Asking for several permissions at once, through the agent API.

use crate::common::quiet;
use axum::http::StatusCode;
use serde_json::{Value, json};
use warden_broker::requests::RequestLimits;
use warden_broker::testkit::upstream::Scripted;
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{
    CapturingNotifier, FakeBackend, TEST_START, TestBroker, TestResponse,
};
use warden_broker_proto::{CreateRequest, Window};

use crate::common::automatic;

const PATH: &str = "/v1/permissions/request";

const LIMITS: RequestLimits = RequestLimits {
    max_pending: 2,
    max_new: 2,
    window_secs: 300,
};

async fn broker(limits: RequestLimits) -> TestBroker {
    let made = TestBroker::with_request_limits(limits).await;
    let secret = FakeBackend::example_api_secret();
    made.backend.set_api_secret(secret, "not-a-real-secret");
    made
}

fn need(request: &CreateRequest) -> Value {
    json!({"access": request.access, "secs": 900})
}

fn ssh() -> Value {
    need(&TestBroker::pi_request("nightly run", Window::M15))
}

fn signing() -> Value {
    need(&TestBroker::commit_signing_request(
        "nightly run",
        Window::M15,
    ))
}

fn api(slot: usize) -> Value {
    let mut need = need(&TestBroker::api_request(
        "github",
        "nightly run",
        Window::M15,
    ));
    need["access"]["path_prefix"] = json!(format!("/repos/{slot}"));
    need
}

async fn ask(broker: &TestBroker, key: &str, needs: Vec<Value>) -> TestResponse {
    let body = json!({"goal": "nightly run", "needs": needs});
    broker.api_post_json(key, PATH, &body).await
}

/// How many requests are stored.
async fn stored(broker: &TestBroker) -> usize {
    broker.audit_events("request_created").await.len()
}

#[tokio::test]
async fn a_set_rings_once_and_takes_one_place() {
    let broker = broker(LIMITS).await;
    let key = broker.add_agent("bot").await;

    let asked = ask(&broker, &key, vec![ssh(), api(1), api(2)]).await;
    assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.body);
    let answer = asked.json();
    assert!(answer["set"].is_string(), "{answer}");
    for result in answer["results"].as_array().unwrap() {
        assert_eq!(result["result"], "waiting", "{answer}");
        assert_eq!(result["created"], true, "{answer}");
        let id = result["id"].as_str().unwrap();
        let status = broker.api_get(&key, &format!("/v1/requests/{id}")).await;
        assert_eq!(status.json()["status"], "pending", "{}", status.body);
    }
    broker.capture.next().await;
    assert_eq!(broker.capture.rung().len(), 1);

    // Both limits leave room for one more, and no other.
    let second = ask(&broker, &key, vec![api(3), api(4)]).await;
    assert_eq!(second.status, StatusCode::CREATED, "{}", second.body);
    let third = ask(&broker, &key, vec![api(5)]).await;
    assert_eq!(third.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(stored(&broker).await, 5);
}

#[tokio::test]
async fn a_set_keeps_its_place_until_its_last_request_ends() {
    let limits = RequestLimits {
        max_pending: 1,
        max_new: 10,
        ..LIMITS
    };
    let broker = broker(limits).await;
    let key = broker.add_agent("bot").await;
    let asked = ask(&broker, &key, vec![api(1), api(2)]).await.json();
    for (at, then) in [(0, StatusCode::TOO_MANY_REQUESTS), (1, StatusCode::CREATED)] {
        let id = asked["results"][at]["id"].as_str().unwrap();
        let cancel = format!("/v1/requests/{id}/cancel");
        let cancelled = broker.api_post(&key, &cancel).await;
        assert_eq!(cancelled.status, StatusCode::NO_CONTENT);
        let next = ask(&broker, &key, vec![api(3)]).await;
        assert_eq!(next.status, then, "{}", next.body);
    }
}

#[tokio::test]
async fn what_waits_or_cannot_be_given_is_not_requested() {
    let broker = broker(RequestLimits::default()).await;
    let key = broker.add_agent("bot").await;
    let first = ask(&broker, &key, vec![api(1)]).await.json();
    let mut unknown = ssh();
    unknown["access"]["target"] = json!("missing");

    let answer = ask(&broker, &key, vec![api(1), unknown, api(2)])
        .await
        .json();
    assert_eq!(answer["results"][0]["id"], first["results"][0]["id"]);
    assert_eq!(answer["results"][0]["created"], false);
    assert_eq!(answer["results"][1]["result"], "impossible", "{answer}");
    assert_eq!(answer["results"][2]["created"], true, "{answer}");
    assert_eq!(stored(&broker).await, 2);

    let again = ask(&broker, &key, vec![api(1), api(2)]).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.body);
    assert!(again.json()["set"].is_null(), "{}", again.body);
}

/// What cannot be looked up now is not impossible: the agent is told to try again, and nothing
/// waits for the owner until it does.
#[tokio::test]
async fn an_outage_is_no_answer_about_a_permission() {
    let (broker, key, github) = quiet(crate::release::ready()).await;
    let secret = FakeBackend::example_api_secret();
    broker.backend.set_api_secret(secret, "not-a-real-secret");
    let needs = vec![api(1), need(&crate::release::asked("nightly run")), ssh()];
    let github = github.unwrap();

    let down = Scripted::with_body(500, "{}");
    github.github_release().answer_everything_with(down);
    let refused = ask(&broker, &key, needs.clone()).await;
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(refused.body.contains("try again"), "{}", refused.body);
    github.github_release().answer_normally();

    broker.backend.set_target_outage(Some("connect down"));
    let refused = ask(&broker, &key, needs.clone()).await;
    assert_eq!(refused.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(refused.body.contains("try again"), "{}", refused.body);
    broker.backend.set_target_outage(None);
    assert_eq!(stored(&broker).await, 0);

    let asked = ask(&broker, &key, needs).await;
    assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.body);
    assert_eq!(stored(&broker).await, 3);
}

#[tokio::test]
async fn a_set_that_cannot_be_stored_whole_stores_nothing() {
    let (broker, key, _github) = quiet(crate::github_token::configured_on_fake()).await;
    let secret = FakeBackend::example_api_secret();
    broker.backend.set_api_secret(secret, "not-a-real-secret");
    let tokens = |repositories: &[&str]| {
        need(&TestBroker::github_token_request(
            "nightly run",
            Window::M15,
            repositories,
        ))
    };
    let apart = vec![tokens(&["example/one"]), tokens(&["example/two"])];
    let asked = ask(&broker, &key, apart).await;
    assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.body);
    let set = asked.json()["set"].as_str().unwrap().to_owned();
    let cancel = format!("/v1/requests/{set}/cancel");
    let cancelled = broker.api_post(&key, &cancel).await;
    assert_eq!(cancelled.status, StatusCode::NO_CONTENT);
    broker.capture.next().await;

    let operation = json!({"secs": 900, "access": {
        "kind": "permission", "target": "cluster", "project": "1".repeat(32),
        "repository": "example/service",
        "provider": {"nomad": {"namespace": "default", "region": "global"}},
        "action": {"nomad": "deploy_job"},
    }});
    let pi = ssh();
    broker.backend.set_target(FakeBackend::relay_target());
    let mut nas = need(&TestBroker::relay_request("nightly run", Window::M15));
    nas["access"]["public_key"] = pi["access"]["public_key"].clone();
    for (why, needs) in [
        ("none", vec![]),
        ("over 20", (0..21).map(api).collect()),
        ("the same twice", vec![api(1), api(1)]),
        (
            "tokens that replace each other",
            vec![
                tokens(&["example/one"]),
                tokens(&["example/one", "example/two"]),
            ],
        ),
        ("one key for two targets", vec![pi.clone(), nas.clone()]),
        ("a call through a launch", vec![api(1), operation.clone()]),
        ("a call through a launch alone", vec![operation.clone()]),
    ] {
        let refused = ask(&broker, &key, needs).await;
        assert!(refused.status.is_client_error(), "{why}: {}", refused.body);
        assert_eq!(stored(&broker).await, 2, "{why}");
    }
    assert_eq!(broker.capture.rung().len(), 1);

    let alone = ask(&broker, &key, vec![pi]).await;
    assert_eq!(alone.status, StatusCode::CREATED, "{}", alone.body);
    let used = ask(&broker, &key, vec![api(1), nas]).await;
    assert_eq!(used.status, StatusCode::CONFLICT, "{}", used.body);
    assert_eq!(stored(&broker).await, 3);
}

/// An automatic approval rule of `bot` for what `request` asks for, which ends at `expires_at`.
/// The grant that came with it is given up.
async fn rule(broker: &TestBroker, key: &str, request: &CreateRequest, expires_at: Option<i64>) {
    let mut authenticator = broker.enroll_soft_passkey().await;
    automatic::create(broker, &key.to_owned(), request).await;
    let token = CapturingNotifier::token(&broker.capture.next().await);
    let end = expires_at.map_or_else(String::new, |end| format!("?expires_at={end}"));
    let review = broker
        .get(&format!("/approve/{token}/automatic{end}"))
        .await;
    let input = json!({
        "approval": {"token": token, "window": request.window},
        "rule": {"agent": "bot", "repositories": [], "cap": "15m", "extras": null,
            "expires_at": expires_at, "replace": null}
    });
    let begun = automatic::begin(broker, &input, &review).await;
    let (ceremony, credential) = TestBroker::sign(&mut authenticator, &begun);
    let finish = json!({"input": input, "ceremony": ceremony, "credential": credential});
    let finished = broker.post_json("/automatic/finish", &finish).await;
    assert_eq!(finished.status, StatusCode::OK, "{}", finished.body);
    let grants = broker.api_get(key, "/v1/grants").await.json();
    let grant = grants[0]["grant_id"].as_str().unwrap();
    let revoke = format!("/v1/grants/{grant}/revoke");
    let revoked = broker.api_post(key, &revoke).await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{}", revoked.body);
}

fn signing_request() -> CreateRequest {
    TestBroker::commit_signing_request("nightly run", Window::M15)
}

#[tokio::test]
async fn what_is_allowed_for_all_of_the_time_is_not_requested() {
    let broker = broker(RequestLimits::default()).await;
    let key = broker.add_agent("bot").await;
    rule(&broker, &key, &signing_request(), None).await;

    let allowed = ask(&broker, &key, vec![signing()]).await;
    assert_eq!(allowed.status, StatusCode::OK, "{}", allowed.body);
    assert_eq!(
        allowed.json(),
        json!({"results": [{"result": "allowed"}]}),
        "by a rule without an end"
    );

    let mut authenticator = broker.enroll_soft_passkey().await;
    let request = TestBroker::api_request("github", "nightly run", Window::M15);
    let (_, token) = broker.create_request("bot", request).await;
    let approved = broker
        .approve_with(&mut authenticator, &token, Window::M15)
        .await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let mut longer = api(2);
    longer["secs"] = json!(1800);
    let before = stored(&broker).await;
    let answer = ask(&broker, &key, vec![api(3), longer]).await.json();
    let until = TEST_START + 900;
    let expected = json!({"result": "allowed", "until": until});
    assert_eq!(answer["results"][0], expected, "by a grant");
    assert_eq!(answer["results"][1]["result"], "waiting", "{answer}");
    assert_eq!(stored(&broker).await, before + 1);
}

/// The rule ends before the asked time does, so the need is requested and the rule approves it.
#[tokio::test]
async fn a_rule_approves_one_of_a_set_and_the_owner_is_asked_for_the_others() {
    let broker = broker(RequestLimits::default()).await;
    let key = broker.add_agent("bot").await;
    rule(&broker, &key, &signing_request(), Some(TEST_START + 600)).await;
    // Nothing is approved of a set that is refused for a key that is in use.
    let other = broker.add_agent("other").await;
    let pi = ssh();
    let used = ask(&broker, &other, vec![pi.clone()]).await;
    assert_eq!(used.status, StatusCode::CREATED, "{}", used.body);
    broker.capture.next().await;
    let refused = ask(&broker, &key, vec![signing(), pi]).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    let grants = broker.api_get(&key, "/v1/grants").await.json();
    assert_eq!(grants, json!([]));
    let rung = broker.capture.rung().len();

    let asked = ask(&broker, &key, vec![api(1), signing(), api(2)]).await;
    assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.body);
    let answer = asked.json();
    let results = ["waiting", "approved", "waiting"];
    for (at, result) in results.into_iter().enumerate() {
        assert_eq!(answer["results"][at]["result"], result, "{answer}");
    }
    let id = answer["results"][1]["id"].as_str().unwrap();
    let status = broker.api_get(&key, &format!("/v1/requests/{id}")).await;
    assert_eq!(status.json()["status"], "approved", "{}", status.body);
    broker.capture.next().await;
    assert_eq!(broker.capture.rung().len(), rung + 1);
}

/// Two rules approve for less than the asked time, and the owner is asked for the rest: all of
/// it is one new request.
#[tokio::test]
async fn what_rules_approve_of_a_set_takes_no_place_of_its_own() {
    let limits = RequestLimits {
        max_pending: 5,
        ..LIMITS
    };
    let broker = broker(limits).await;
    let key = broker.add_agent("bot").await;
    let read = TestBroker::api_request("github", "nightly run", Window::M15);
    for request in [&read, &signing_request()] {
        rule(&broker, &key, request, Some(TEST_START + 600)).await;
    }
    broker.clock.advance(301);

    let asked = ask(&broker, &key, vec![need(&read), signing(), api(1)]).await;
    assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.body);
    let answer = asked.json();
    for (at, result) in ["approved", "approved", "waiting"].into_iter().enumerate() {
        assert_eq!(answer["results"][at]["result"], result, "{answer}");
    }
    let second = ask(&broker, &key, vec![api(2)]).await;
    assert_eq!(second.status, StatusCode::CREATED, "{}", second.body);
    let third = ask(&broker, &key, vec![api(3)]).await;
    assert_eq!(third.status, StatusCode::TOO_MANY_REQUESTS);
}

/// The places in the agents' limits that no stored request holds.
async fn places(broker: &TestBroker) -> i64 {
    let places = "SELECT count(*) FROM automatic_checks";
    let pool = &broker.state().pool;
    sqlx::query_scalar(places).fetch_one(pool).await.unwrap()
}

/// Only the policy tells that it is the request that waits, so each time counts, as for a
/// request alone. Otherwise the agent could make the broker read the backend without end.
#[tokio::test]
async fn what_waits_in_other_words_uses_up_the_limits() {
    let limits = RequestLimits {
        max_new: 3,
        ..LIMITS
    };
    let broker = broker(limits).await;
    let key = broker.add_agent("bot").await;
    let first = ask(&broker, &key, vec![api(1)]).await.json();
    let mut spelled_out = api(1);
    spelled_out["access"]["methods"] = json!(["GET"]);

    for taken in 1..=2 {
        let again = ask(&broker, &key, vec![spelled_out.clone()]).await;
        assert_eq!(again.status, StatusCode::OK, "{}", again.body);
        let answer = again.json();
        assert_eq!(answer["results"][0]["result"], "waiting", "{answer}");
        assert_eq!(answer["results"][0]["id"], first["results"][0]["id"]);
        assert_eq!(places(&broker).await, taken);
    }
    let refused = ask(&broker, &key, vec![spelled_out]).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    // In the same words the database is enough.
    let same = ask(&broker, &key, vec![api(1)]).await;
    assert_eq!(same.status, StatusCode::OK, "{}", same.body);
    assert_eq!(stored(&broker).await, 1);
}

#[tokio::test]
async fn a_set_that_only_a_rule_approved_keeps_its_place() {
    let broker = broker(RequestLimits::default()).await;
    let key = broker.add_agent("bot").await;
    rule(&broker, &key, &signing_request(), Some(TEST_START + 600)).await;
    assert_eq!(places(&broker).await, 0);
    let asked = ask(&broker, &key, vec![signing()]).await;
    assert_eq!(asked.json()["results"][0]["result"], "approved");
    assert_eq!(places(&broker).await, 1);
}

/// What the policy refuses of a set is kept for History, and is not a new request either.
#[tokio::test]
async fn what_the_policy_refuses_of_a_set_takes_no_place_of_its_own() {
    let limits = RequestLimits {
        max_pending: 5,
        ..LIMITS
    };
    let broker = broker(limits).await;
    let key = broker.add_agent("bot").await;
    let token = |name: &str| {
        let access = json!({"kind": "github_token", "repositories": [format!("example/{name}")]});
        json!({"access": access, "secs": 900})
    };
    let needs = vec![token("a"), token("b"), token("c"), api(1)];
    let asked = ask(&broker, &key, needs).await;
    assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.body);
    let refused = "SELECT count(*) FROM github_request_refusals";
    let pool = &broker.state().pool;
    let refused: i64 = sqlx::query_scalar(refused).fetch_one(pool).await.unwrap();
    assert_eq!(refused, 3, "{}", asked.body);
    let second = ask(&broker, &key, vec![api(2)]).await;
    assert_eq!(second.status, StatusCode::CREATED, "{}", second.body);
    let third = ask(&broker, &key, vec![api(3)]).await;
    assert_eq!(third.status, StatusCode::TOO_MANY_REQUESTS);
}

/// One place lets an agent cause as many reads of the backend as the set names policies, not
/// permissions. So does each page that shows the set.
#[tokio::test]
async fn a_policy_that_several_of_a_set_share_is_read_once() {
    let broker = broker(RequestLimits::default()).await;
    let key = broker.add_agent("bot").await;
    broker.enroll_soft_passkey().await;
    let before = broker.backend.policy_reads();
    let asked = ask(&broker, &key, vec![ssh(), api(1), api(2), api(3)]).await;
    assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.body);
    assert_eq!(broker.backend.policy_reads() - before, 2);

    let token = CapturingNotifier::token(&broker.capture.next().await);
    for page in ["/pending".to_owned(), format!("/sets/{token}")] {
        let before = broker.backend.policy_reads();
        let shown = broker.get(&page).await;
        assert_eq!(shown.status, StatusCode::OK, "{}", shown.body);
        assert_eq!(broker.backend.policy_reads() - before, 2, "{page}");
    }
}

/// Two repositories of one owner share its App and the permissions that warden allows there.
#[tokio::test]
async fn the_github_app_that_several_of_a_set_share_is_read_once() {
    let (broker, key, github) = crate::github_token::configured_on_fake().await;
    broker.enroll_soft_passkey().await;
    let repositories = [
        (1001, "example-owner/example-repo"),
        (1002, "example-owner/homebrew-tap"),
    ];
    let needs = repositories
        .map(|(_, name)| need(&TestBroker::github_token_request("x", Window::D1, &[name])));
    let before = broker.backend.github_item_reads();
    let asked = ask(&broker, &key, needs.to_vec()).await;
    assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.body);
    assert_eq!(broker.backend.github_item_reads() - before, 1, "asking");

    let token = CapturingNotifier::token(&broker.capture.next().await);
    for page in ["/pending".to_owned(), format!("/sets/{token}")] {
        // The page of the set asks GitHub which repository each name is.
        for repository in repositories {
            github.script_github_token(crate::github_token::resolved(&broker, &[repository]));
        }
        let before = broker.backend.github_item_reads();
        let shown = broker.get(&page).await;
        assert_eq!(shown.status, StatusCode::OK, "{}", shown.body);
        assert_eq!(broker.backend.github_item_reads() - before, 1, "{page}");
        github.clear_github_tokens();
    }
}

/// Another request takes the agent's last place while a rule approves one of the set.
#[tokio::test]
async fn a_set_over_the_limit_keeps_what_a_rule_approved_and_can_be_asked_again() {
    let limits = RequestLimits {
        max_pending: 1,
        max_new: 10,
        ..LIMITS
    };
    let broker = broker(limits).await;
    let key = broker.add_agent("bot").await;
    let read = TestBroker::api_request("github", "nightly run", Window::M15);
    for request in [&read, &signing_request()] {
        rule(&broker, &key, request, Some(TEST_START + 600)).await;
    }
    let before = stored(&broker).await;

    // The first need has its grant once the rule for the second one reads the key.
    let reads = broker.backend.commit_signing_reads();
    let release = broker.backend.hold_next_commit_signing_read();
    let needs = vec![need(&read), signing(), api(1)];
    let (refused, other) = tokio::join!(ask(&broker, &key, needs.clone()), async {
        within_hang("the rule reading the key", async {
            while broker.backend.commit_signing_reads() == reads {
                tokio::task::yield_now().await;
            }
        })
        .await;
        let other = ask(&broker, &key, vec![api(9)]).await;
        release.send(()).unwrap();
        other
    });
    assert_eq!(other.status, StatusCode::CREATED, "{}", other.body);
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        stored(&broker).await,
        before + 2,
        "the other and the rule's"
    );
    let grants = broker.api_get(&key, "/v1/grants").await.json();
    assert_eq!(grants.as_array().unwrap().len(), 1, "{grants}");

    let id = other.json()["set"].as_str().unwrap().to_owned();
    let cancel = format!("/v1/requests/{id}/cancel");
    let cancelled = broker.api_post(&key, &cancel).await;
    assert_eq!(cancelled.status, StatusCode::NO_CONTENT);
    let again = ask(&broker, &key, needs).await;
    assert_eq!(again.status, StatusCode::CREATED, "{}", again.body);
    let answer = again.json();
    for (at, result) in ["approved", "approved", "waiting"].into_iter().enumerate() {
        assert_eq!(answer["results"][at]["result"], result, "{answer}");
    }
}

#[tokio::test]
async fn a_set_that_the_owner_was_not_told_of_ends_whole() {
    let broker = broker(RequestLimits {
        max_pending: 1,
        max_new: 10,
        ..LIMITS
    })
    .await;
    let key = broker.add_agent("bot").await;
    broker.capture.set_outage(true);
    let asked = ask(&broker, &key, vec![api(1), signing()]).await.json();
    broker.wait_for_audit_kind("notify_failed", 2).await;
    for result in asked["results"].as_array().unwrap() {
        let id = result["id"].as_str().unwrap();
        let status = broker.api_get(&key, &format!("/v1/requests/{id}")).await;
        assert_eq!(status.json()["status"], "error", "{}", status.body);
    }
    broker.capture.set_outage(false);
    let again = ask(&broker, &key, vec![api(1), signing()]).await;
    assert_eq!(again.status, StatusCode::CREATED, "{}", again.body);
}

/// Each need is requested once, whoever comes first, and each call is answered for all of its
/// needs.
#[tokio::test]
async fn sets_asked_for_at_once_share_what_they_have_in_common() {
    let broker = broker(RequestLimits::default()).await;
    let key = broker.add_agent("bot").await;
    let (one, two, three) = tokio::join!(
        ask(&broker, &key, vec![api(1), api(2)]),
        ask(&broker, &key, vec![api(2), api(3)]),
        ask(&broker, &key, vec![api(3), api(1)]),
    );
    let ids = [&one, &two, &three].map(|asked| {
        assert!(asked.status.is_success(), "{}", asked.body);
        [0, 1].map(|at| asked.json()["results"][at]["id"].clone())
    });
    assert_eq!(ids[0][0], ids[2][1]);
    assert_eq!(ids[0][1], ids[1][0]);
    assert_eq!(ids[1][1], ids[2][0]);
    assert_eq!(stored(&broker).await, 3);
}

#[tokio::test]
async fn another_agent_cannot_withdraw_a_set() {
    let broker = broker(RequestLimits::default()).await;
    let key = broker.add_agent("bot").await;
    let other = broker.add_agent("other").await;
    let asked = ask(&broker, &key, vec![api(1), signing()]).await.json();
    let cancel = format!("/v1/requests/{}/cancel", asked["set"].as_str().unwrap());

    let refused = broker.api_post(&other, &cancel).await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND);
    assert_eq!(broker.audit_events("request_cancelled").await.len(), 0);

    let withdrawn = broker.api_post(&key, &cancel).await;
    assert_eq!(withdrawn.status, StatusCode::NO_CONTENT);
    assert_eq!(broker.audit_events("request_cancelled").await.len(), 2);
    let again = broker.api_post(&key, &cancel).await;
    assert_eq!(again.status, StatusCode::CONFLICT);
}
