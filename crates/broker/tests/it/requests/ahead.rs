//! What the check of permissions answers is what the real request then gets, for each kind that
//! is requested here, and it changes nothing.

use std::sync::Arc;

use crate::common::quiet;
use axum::http::StatusCode;
use serde_json::{Value, json};
use sqlx::AssertSqlSafe;
use ssh_key::{Algorithm, PrivateKey};
use warden_broker::agents;
use warden_broker::policy::RelayCredential;
use warden_broker::requests::Clock as _;
use warden_broker::testkit::{CapturingNotifier, FakeBackend, HttpsUpstream, TestBroker};
use warden_broker_proto::commit_signing::DAILY_LIMIT;
use warden_broker_proto::permissions::Answer;
use warden_broker_proto::{Access, AutomaticApproval, CreateRequest, CreatedResponse, Id, Window};

use crate::common::ahead::{PATH, answer, answers, need, put_rules_in, stored, stored_but_checks};
use crate::common::automatic::{
    AGENT, Credential as _, begin, change_agent_key, create, enable, submit,
};
use crate::proxy::device_post;

const KINDS: [&str; 5] = ["ssh", "api", "commit_signing", "github_token", "release"];
const REPO: &str = "acme/home-lab";
/// What the check says about [`KINDS`] when the owner has to approve each.
const NONE: [Answer; KINDS.len()] = [const { Answer::NeedsApproval }; KINDS.len()];
/// An agent that has nothing and asks for nothing.
const OTHER: &str = "other";
const QUARTER: i64 = 900;
const DAY: i64 = 86_400;

/// An agent with a signing key that needs one kind of access.
struct Asker {
    kind: &'static str,
    broker: Arc<TestBroker>,
    key: PrivateKey,
    github: Option<Arc<HttpsUpstream>>,
}

/// One broker and the key of one agent, for an [`Asker`] of every kind.
struct Ready {
    broker: Arc<TestBroker>,
    key: PrivateKey,
    /// The key of [`OTHER`].
    other: PrivateKey,
    github: Arc<HttpsUpstream>,
}

impl Ready {
    async fn new() -> Self {
        let (broker, _, github) = super::ready_for_every_kind().await;
        let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
        let other = broker.add_signing_agent(OTHER, Algorithm::Ed25519).await;
        Self {
            broker: Arc::new(broker),
            key,
            other,
            github: Arc::new(github),
        }
    }

    /// An asker of every kind, in the order of [`KINDS`], and what it asks for.
    fn askers(&self) -> [(Asker, CreateRequest); KINDS.len()] {
        KINDS.map(|kind| {
            let asker = Asker {
                kind,
                broker: self.broker.clone(),
                key: self.key.clone(),
                github: Some(self.github.clone()),
            };
            let request = asker.request(Window::M15);
            (asker, request)
        })
    }

    /// Have GitHub answer `asker` from now on, for an hour, and none of the others.
    fn turn_to(&self, asker: &Asker) {
        self.github.clear_github_tokens();
        let now = self.broker.clock.now();
        self.github.github_release().end_tokens_at(now + 3600);
        asker.let_github_answer();
    }

    /// What one check says to `agent` about each of `wanted` for each of `times`: all for the
    /// first time, then all for the next.
    async fn check_as(
        &self,
        (agent, key): (&str, &PrivateKey),
        wanted: &[(Asker, CreateRequest)],
        times: &[i64],
    ) -> Vec<Vec<Answer>> {
        let needs: Vec<Value> = times
            .iter()
            .flat_map(|secs| {
                let need = move |(_, request): &(Asker, CreateRequest)| {
                    json!({"access": request.access, "secs": secs})
                };
                wanted.iter().map(need)
            })
            .collect();
        let body = json!({"needs": needs}).to_string();
        let response = self
            .broker
            .api_signed(key, agent, "POST", PATH, body.as_bytes())
            .await;
        let answers = answers(&response);
        assert_eq!(answers.len(), needs.len());
        answers.chunks(wanted.len()).map(<[_]>::to_vec).collect()
    }

    /// What the check says about each of `wanted` for `secs`.
    async fn check(&self, wanted: &[(Asker, CreateRequest)], secs: i64) -> Vec<Answer> {
        let of_each_time = self.check_as((AGENT, &self.key), wanted, &[secs]).await;
        of_each_time.concat()
    }

    /// What the check says to an agent that has nothing, about the same.
    async fn check_as_another(&self, wanted: &[(Asker, CreateRequest)], secs: i64) -> Vec<Answer> {
        let of_each_time = self.check_as((OTHER, &self.other), wanted, &[secs]).await;
        of_each_time.concat()
    }

    /// The owner has to approve each of `wanted`, and the real request, denied here, waits for
    /// that.
    async fn assert_asks_the_owner(&self, wanted: &[(Asker, CreateRequest)], state: &str) {
        let answers = self.check(wanted, QUARTER).await;
        assert_eq!(answers, NONE, "{KINDS:?}: {state}");
        for (asker, _) in wanted {
            self.turn_to(asker);
            let created = create(&self.broker, &self.key, &asker.request(Window::M15)).await;
            assert_eq!(created.automatic, None, "{}: {state}", asker.kind);
            let token = CapturingNotifier::token(&self.broker.capture.next().await);
            let denied = self.broker.deny(&token).await;
            assert_eq!(denied.status, StatusCode::OK, "{}: {state}", asker.kind);
        }
    }
}

impl Asker {
    async fn of(kind: &'static str) -> Self {
        let (broker, github) = if kind == "github_token" {
            let (broker, _, github) = crate::github_token::configured_on_fake().await;
            (broker, Some(github))
        } else {
            let broker = TestBroker::new().await;
            let policy = FakeBackend::example_api_secret();
            broker.backend.set_api_secret(policy, "not-a-real-secret");
            (broker, None)
        };
        let key = if kind == "github_token" {
            // The agent of that fixture has a bearer key.
            change_agent_key(&broker, AGENT).await
        } else {
            broker.add_signing_agent(AGENT, Algorithm::Ed25519).await
        };
        let asker = Self {
            kind,
            broker: Arc::new(broker),
            key,
            github: github.map(Arc::new),
        };
        asker.let_github_answer();
        asker
    }

    /// Enough answers of GitHub for all that a test does within the hour.
    fn let_github_answer(&self) {
        if let ("github_token", Some(github)) = (self.kind, &self.github) {
            for _ in 0..20 {
                let names = [(1001, REPO)];
                github.script_github_token(crate::github_token::resolved(&self.broker, &names));
            }
        }
    }

    /// A request for its access. One for SSH has a new key each time.
    fn request(&self, window: Window) -> CreateRequest {
        let goal = "Check what is allowed";
        match self.kind {
            "ssh" => TestBroker::pi_request(goal, window),
            "api" => TestBroker::api_request("github", goal, window),
            "commit_signing" => TestBroker::commit_signing_request(goal, window),
            "github_token" => TestBroker::github_token_request(goal, window, &[REPO]),
            _ => CreateRequest {
                window,
                ..crate::release::asked(goal)
            },
        }
    }

    async fn check(&self, access: &Access, secs: i64) -> Answer {
        let access = serde_json::to_value(access).unwrap();
        answer(
            &self
                .key
                .post(&self.broker, PATH, &need(&access, secs))
                .await,
        )
    }

    /// What the check says, and then the real request for the same.
    async fn check_then_ask(&self, window: Window) -> (Answer, CreatedResponse) {
        let request = self.request(window);
        let secs = i64::try_from(window.secs()).unwrap();
        let answer = self.check(&request.access, secs).await;
        (answer, create(&self.broker, &self.key, &request).await)
    }

    async fn pause(&self, rule: &Id) {
        let path = format!("/automatic/{rule}/pause");
        let paused = self.broker.post_json(&path, &json!({})).await;
        assert_eq!(paused.status, StatusCode::OK, "{}", paused.body);
    }

    /// Turn the saved `rule` on again until `end`.
    async fn enable_until(&self, rule: &Id, end: i64) {
        let path = format!(
            "/automatic/review?agent={AGENT}&repositories=&extras=&cap=15m&replace={rule}\
             &expires_at={end}"
        );
        let review = self.broker.get(&path).await;
        let input = json!({"approval":null,"rule":{"agent":AGENT,"repositories":[],
            "cap":"15m","extras":null,"expires_at":end,"replace":rule}});
        let begun = begin(&self.broker, &input, &review).await;
        assert_eq!(
            begun.status,
            StatusCode::OK,
            "{}: {}",
            self.kind,
            begun.body
        );
        let (ceremony, credential) = self.broker.sign_with_default(&begun).await;
        let finish = json!({"input":input,"ceremony":ceremony,"credential":credential});
        let saved = self.broker.post_json("/automatic/finish", &finish).await;
        assert_eq!(
            saved.status,
            StatusCode::OK,
            "{}: {}",
            self.kind,
            saved.body
        );
    }
}

/// Every kind is in the same state at once, so one check is about all of them.
#[tokio::test]
async fn check_agrees_with_the_real_request() {
    let ready = Box::pin(Ready::new()).await;
    let broker = &ready.broker;
    let wanted = &ready.askers();

    // Nothing, then a request that waits, which a second one joins.
    assert_eq!(ready.check(wanted, QUARTER).await, NONE, "{KINDS:?}");
    let mut waiting = Vec::new();
    let mut pending = Vec::new();
    for (asker, request) in wanted {
        ready.turn_to(asker);
        let created = create(broker, &ready.key, request).await;
        assert_eq!(created.automatic, None, "{}", asker.kind);
        let token = CapturingNotifier::token(&broker.capture.next().await);
        pending.push(Answer::Pending {
            id: created.id.clone(),
        });
        waiting.push((created.id, token));
    }
    assert_eq!(ready.check(wanted, QUARTER).await, pending, "{KINDS:?}");
    for ((asker, request), (id, token)) in wanted.iter().zip(&waiting) {
        let kind = asker.kind;
        ready.turn_to(asker);
        let joined = create(broker, &ready.key, request).await;
        assert_eq!(joined.id, *id, "{kind}");
        let approved = broker.approve(token, Window::M15).await;
        assert_eq!(approved.status, StatusCode::OK, "{kind}: {}", approved.body);
    }

    // A grant, for as long as it lasts and no longer.
    let until = Some(broker.clock.now() + QUARTER);
    let allowed = NONE.map(|_| Answer::Allowed { until });
    assert_eq!(ready.check(wanted, QUARTER).await, allowed, "{KINDS:?}");
    let longer = ready.check(wanted, QUARTER + 120).await;
    assert_eq!(longer, NONE, "{KINDS:?}");
    broker.clock.advance(60);
    let to_its_end = ready.check(wanted, QUARTER - 60).await;
    assert_eq!(to_its_end, allowed, "{KINDS:?}");
    broker.clock.advance(60);
    ready.assert_asks_the_owner(wanted, "ends too soon").await;

    // Another agent learns nothing of the grant, or that its key is taken, as a request
    // with that key does.
    let theirs = ready.check_as_another(wanted, QUARTER - 60).await;
    for ((asker, request), theirs) in wanted.iter().zip(&theirs) {
        if let Answer::Impossible { reason, .. } = theirs {
            assert_eq!(asker.kind, "ssh");
            let refused = submit(broker, &ready.key, request).await;
            assert_eq!(refused.status, StatusCode::CONFLICT);
            assert!(refused.body.contains(reason), "{}", refused.body);
        } else {
            assert_ne!(asker.kind, "ssh");
            assert_eq!(*theirs, Answer::NeedsApproval, "{}", asker.kind);
        }
    }

    broker.clock.advance(QUARTER);
    assert_eq!(ready.check(wanted, 60).await, NONE, "{KINDS:?}");
}

/// As [`check_agrees_with_the_real_request`], for all kinds at once.
#[tokio::test]
async fn check_agrees_with_what_a_rule_does() {
    let ready = Box::pin(Ready::new()).await;
    let broker = &ready.broker;
    let mut rules = Vec::new();
    for (asker, request) in &ready.askers() {
        ready.turn_to(asker);
        let (_, rule) = Box::pin(enable(broker, &ready.key, request)).await;
        rules.push(rule);
    }

    // The rule approves again and again, so it covers a day with grants of 15 minutes. Also for
    // another SSH key, which is not taken as that of the grant is.
    let wanted = &ready.askers();
    let always = [const { Answer::Allowed { until: None } }; KINDS.len()];
    assert_eq!(ready.check(wanted, DAY).await, always, "{KINDS:?}");
    for (asker, _) in wanted {
        ready.turn_to(asker);
        let created = create(broker, &ready.key, &asker.request(Window::D1)).await;
        assert!(created.automatic.is_some(), "{}", asker.kind);
    }
    let theirs = ready.check_as_another(wanted, QUARTER).await;
    assert_eq!(theirs, NONE, "{KINDS:?}");

    for ((asker, _), rule) in wanted.iter().zip(&rules) {
        asker.pause(rule).await;
    }
    ready.assert_asks_the_owner(wanted, "paused").await;
    put_rules_in(broker, "needs_review").await;
    ready.assert_asks_the_owner(wanted, "in review").await;

    // One with an end covers no more than the time until then. A rule for a release in
    // review needs a new request, so this one is only paused.
    put_rules_in(broker, "paused").await;
    let end = broker.clock.now() + 2 * QUARTER;
    for ((asker, _), rule) in wanted.iter().zip(&rules) {
        ready.turn_to(asker);
        asker.enable_until(rule, end).await;
    }
    let until_end = always.map(|_| Answer::Allowed { until: Some(end) });
    let covered = ready.check(wanted, 2 * QUARTER).await;
    assert_eq!(covered, until_end, "{KINDS:?}");
    let longer = ready.check(wanted, 2 * QUARTER + 240).await;
    assert_eq!(longer, NONE, "{KINDS:?}");
}

#[tokio::test]
async fn a_grant_may_end_a_tenth_of_the_time_early_and_at_most_five_minutes() {
    let asker = Asker::of("api").await;
    let broker = &asker.broker;
    // Around a quarter of an hour a tenth of the time may be missing, around an hour 300 s.
    for (window, granted, covered, refused) in [
        (Window::M15, QUARTER, 960, 1020),
        (Window::H1, 3600, 3900, 3960),
    ] {
        let request = asker.request(window);
        create(broker, &asker.key, &request).await;
        let token = CapturingNotifier::token(&broker.capture.next().await);
        let approved = broker.approve(&token, window).await;
        assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
        let allowed = Answer::Allowed {
            until: Some(broker.clock.now() + granted),
        };
        assert_eq!(asker.check(&request.access, covered).await, allowed);
        let longer = asker.check(&request.access, refused).await;
        assert_eq!(longer, Answer::NeedsApproval, "{refused}");
        broker.clock.advance(granted);
    }
}

#[tokio::test]
async fn a_grant_with_no_use_left_today_needs_approval() {
    // A limit of its own for each kind, so that none passes with the limit of another.
    let broker = TestBroker::with_uses_per_day(2, 3, 4).await;
    let policy = FakeBackend::example_api_secret();
    broker.backend.set_api_secret(policy, "not-a-real-secret");
    let credential = RelayCredential::Password("not-a-real-password".to_owned().into());
    broker
        .backend
        .set_relay_target(FakeBackend::relay_target(), credential);
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    let broker = Arc::new(broker);
    for (kind, limit, day, count) in [
        ("api", 2, "use_day", "use_count"),
        ("relay", 3, "use_day", "use_count"),
        ("commit_signing", 4, "signing_day", "signing_count"),
    ] {
        let request = match kind {
            "api" => TestBroker::api_request("github", "Read the status", Window::M15),
            "commit_signing" => TestBroker::commit_signing_request("Sign", Window::M15),
            _ => {
                let mut request = TestBroker::pi_request("Copy the backup", Window::M15);
                if let Access::Ssh { target, user, .. } = &mut request.access {
                    *target = "nas".to_owned().try_into().unwrap();
                    *user = "backup".to_owned().try_into().unwrap();
                }
                request
            }
        };
        let asker = Asker {
            kind,
            broker: broker.clone(),
            key: key.clone(),
            github: None,
        };
        let created = create(&broker, &asker.key, &request).await;
        let token = CapturingNotifier::token(&broker.capture.next().await);
        let approved = broker.approve(&token, Window::M15).await;
        assert_eq!(approved.status, StatusCode::OK, "{kind}: {}", approved.body);
        let now = broker.clock.now();
        let allowed = Answer::Allowed {
            until: Some(now + QUARTER),
        };
        let today = now.div_euclid(DAY);
        for (used_on, used, expected) in [
            (today, limit - 1, allowed.clone()),
            (today, limit, Answer::NeedsApproval),
            (today - 1, limit, allowed),
        ] {
            let update =
                format!("UPDATE grants SET {day} = $1, {count} = $2 WHERE request_id = $3");
            let updated = sqlx::query(AssertSqlSafe(update))
                .bind(used_on)
                .bind(used)
                .bind(created.id.as_str())
                .execute(&broker.state().pool)
                .await
                .unwrap();
            assert_eq!(updated.rows_affected(), 1, "{kind}");
            let answer = asker.check(&request.access, QUARTER).await;
            assert_eq!(answer, expected, "{kind}: {used} used on {used_on}");
        }
    }
}

/// Say that the grants of `broker` were used `used` times on `day`.
async fn sign_times(broker: &TestBroker, day: i64, used: i64) {
    sqlx::query("UPDATE grants SET signing_day = $1, signing_count = $2")
        .bind(day)
        .bind(used)
        .execute(&broker.state().pool)
        .await
        .unwrap();
}

/// What the rule was saved for, and with which key, is not known any more.
#[tokio::test]
async fn a_grant_that_the_decision_of_its_rule_lost_is_of_no_use() {
    let asker = Asker::of("commit_signing").await;
    let (broker, key) = (&asker.broker, &asker.key);
    enable(broker, key, &asker.request(Window::M15)).await;
    let path = "/v1/commit-signing/key";
    let read = async || broker.api_signed(key, AGENT, "GET", path, b"").await.status;
    assert_eq!(read().await, StatusCode::OK);
    let lost = sqlx::query("UPDATE automatic_decisions SET grant_id = NULL")
        .execute(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(lost.rows_affected(), 1);
    assert_eq!(read().await, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_rule_hands_out_the_same_used_up_signing_grant() {
    let broker = quiet(TestBroker::with_commit_signing_per_day(2)).await;
    let key = broker.add_signing_agent(AGENT, Algorithm::Ed25519).await;
    let asker = Asker {
        kind: "commit_signing",
        broker: Arc::new(broker),
        key,
        github: None,
    };
    let broker = &asker.broker;
    enable(broker, &asker.key, &asker.request(Window::M15)).await;
    let today = broker.clock.now().div_euclid(DAY);
    sign_times(broker, today, 2).await;
    let (answer, created) = asker.check_then_ask(Window::D1).await;
    let used_up = Answer::Impossible {
        reason: DAILY_LIMIT.to_owned(),
        misnamed: false,
    };
    assert_eq!(answer, used_up);
    assert_eq!(created.automatic, Some(AutomaticApproval::Reused));

    // Tomorrow it signs again, and once it has ended the rule gives another.
    let allowed = Answer::Allowed { until: None };
    sign_times(broker, today - 1, 2).await;
    let (answer, created) = asker.check_then_ask(Window::D1).await;
    assert_eq!(answer, allowed);
    assert_eq!(created.automatic, Some(AutomaticApproval::Reused));
    sign_times(broker, today, 2).await;
    broker.clock.advance(QUARTER);
    let (answer, created) = asker.check_then_ask(Window::D1).await;
    assert_eq!(answer, allowed);
    assert_eq!(created.automatic, Some(AutomaticApproval::Granted));
}

#[tokio::test]
async fn a_live_grant_for_more_repositories_stops_a_rule() {
    let asker = quiet(Asker::of("github_token")).await;
    let broker = &asker.broker;
    enable(broker, &asker.key, &asker.request(Window::M15)).await;
    broker.clock.advance(QUARTER);

    let both = [(1001, REPO), (1002, "acme/website")];
    let github = asker.github.as_ref().unwrap();
    github.clear_github_tokens();
    for _ in 0..4 {
        github.script_github_token(crate::github_token::resolved(broker, &both));
    }
    let names = both.map(|(_, name)| name);
    let wider = TestBroker::github_token_request("Fix both", Window::M15, &names);
    let created = create(broker, &asker.key, &wider).await;
    assert_eq!(created.automatic, None);
    let token = CapturingNotifier::token(&broker.capture.next().await);
    let approved = broker.approve(&token, Window::M15).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);

    github.clear_github_tokens();
    asker.let_github_answer();
    let (answer, created) = asker.check_then_ask(Window::D1).await;
    assert_eq!(answer, Answer::NeedsApproval);
    assert_eq!(created.automatic, None);
    let token = CapturingNotifier::token(&broker.capture.next().await);
    assert_eq!(broker.deny(&token).await.status, StatusCode::OK);

    broker.clock.advance(QUARTER);
    github.clear_github_tokens();
    asker.let_github_answer();
    let (answer, created) = asker.check_then_ask(Window::D1).await;
    assert_eq!(answer, Answer::Allowed { until: None });
    assert_eq!(created.automatic, Some(AutomaticApproval::Granted));
}

#[tokio::test]
async fn a_rule_covers_more_time_than_the_provider_allows_a_grant() {
    let asker = Asker::of("api").await;
    let broker = &asker.broker;
    let mut policy = FakeBackend::example_api_secret();
    policy.provider_max = Some(Window::M15);
    broker.backend.set_api_secret(policy, "not-a-real-secret");
    enable(broker, &asker.key, &asker.request(Window::M15)).await;
    let (answer, created) = asker.check_then_ask(Window::M15).await;
    assert!(matches!(answer, Answer::Allowed { .. }), "{answer:?}");
    assert_eq!(created.automatic, Some(AutomaticApproval::Granted));
    let request = asker.request(Window::D1);
    let day = asker.check(&request.access, DAY).await;
    assert_eq!(day, Answer::Allowed { until: None });
    // One request still has to stay within the provider's limit.
    let refused = submit(broker, &asker.key, &request).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
}

#[tokio::test]
async fn the_grant_that_ends_last_counts_if_it_has_a_use_left() {
    let asker = Asker::of("api").await;
    let broker = &asker.broker;
    // The longer one is neither the first nor the last to be approved.
    for window in [Window::M15, Window::H1, Window::M30] {
        create(broker, &asker.key, &asker.request(window)).await;
        let token = CapturingNotifier::token(&broker.capture.next().await);
        let approved = broker.approve(&token, window).await;
        assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    }
    let now = broker.clock.now();
    let access = asker.request(Window::M15).access;
    let allowed = |secs| Answer::Allowed {
        until: Some(now + secs),
    };
    assert_eq!(asker.check(&access, 60).await, allowed(3600));
    let used = "UPDATE grants SET use_day = $1, use_count = 1000000 WHERE not_after = $2";
    let updated = sqlx::query(used)
        .bind(now.div_euclid(DAY))
        .bind(now + 3600)
        .execute(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(updated.rows_affected(), 1);
    assert_eq!(asker.check(&access, 60).await, allowed(1800));
    assert_eq!(asker.check(&access, 3600).await, Answer::NeedsApproval);
}

#[tokio::test]
async fn an_unknown_field_of_a_permission_is_refused_by_its_name() {
    let asker = Asker::of("api").await;
    let access = json!({"kind": "api", "secret": "github", "method": ["POST"]});
    let refused = asker
        .key
        .post(&asker.broker, PATH, &need(&access, QUARTER))
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST);
    assert!(refused.body.contains("`method`"), "{}", refused.body);
}

/// What the check could change: what is stored, how often the owner was notified and how often
/// GitHub was asked.
async fn traces(at: &Ready) -> (Vec<(String, String)>, usize, usize) {
    let broker = &at.broker;
    let rung = broker.capture.rung().len();
    // That a notification was sent is recorded after it was.
    broker.wait_for_audit_kind("notified", rung).await;
    (stored(broker).await, rung, at.github.received().len())
}

/// Check every one of `wanted` for a short and a long time while no secret can be read. Returns
/// the answer about each for the short one.
async fn check_unnoticed(
    at: &Ready,
    wanted: &[(Asker, CreateRequest)],
    state: &str,
) -> Vec<(&'static str, Answer)> {
    let backend = &at.broker.backend;
    let fail = |detail| {
        backend.set_api_outage(detail);
        backend.set_target_outage(detail);
        backend.set_commit_signing_outage(detail);
        backend.set_github_app_outage(detail);
        backend.set_release_app_outage(detail);
        backend.set_release_signing_outage(detail);
    };
    let before = traces(at).await;
    fail(Some("the check must not read this"));
    let mut answers = Vec::new();
    for one in wanted {
        let kind = one.0.kind;
        let of_one = std::slice::from_ref(one);
        let times = at.check_as((AGENT, &at.key), of_one, &[QUARTER, DAY]);
        answers.push((kind, times.await.concat().remove(0)));
        assert_eq!(traces(at).await, before, "{kind}: {state}");
    }
    fail(None);
    answers
}

#[tokio::test]
async fn check_changes_nothing() {
    let ready = Box::pin(Ready::new()).await;
    let broker = &ready.broker;
    let wanted = ready.askers();
    let none = KINDS.map(|kind| (kind, Answer::NeedsApproval));
    assert_eq!(check_unnoticed(&ready, &wanted, "nothing").await, none);

    let mut pending = Vec::new();
    for (asker, request) in &wanted {
        ready.turn_to(asker);
        let id = create(broker, &asker.key, request).await.id;
        drop(broker.capture.next().await);
        pending.push((asker.kind, Answer::Pending { id }));
    }
    assert_eq!(check_unnoticed(&ready, &wanted, "pending").await, pending);

    // The check does not end a request that nobody answered in time.
    broker.clock.advance(1800);
    assert_eq!(check_unnoticed(&ready, &wanted, "overdue").await, none);

    broker.state().requests.sweep_expired().await.unwrap();
    for (asker, request) in &wanted {
        ready.turn_to(asker);
        Box::pin(enable(broker, &asker.key, request)).await;
    }
    let answers = check_unnoticed(&ready, &wanted, "grant and rule").await;
    for (kind, answer) in answers {
        assert!(matches!(answer, Answer::Allowed { .. }), "{kind}");
    }
}

#[tokio::test]
async fn answers_each_need_in_order_and_says_why_one_is_impossible() {
    let asker = Asker::of("api").await;
    let request = asker.request(Window::M15);
    enable(&asker.broker, &asker.key, &request).await;
    let saved = serde_json::to_value(&request.access).unwrap();
    let mut other = saved.clone();
    other["secret"] = json!("other");
    let body = json!({"needs": [
        {"access": {"kind": "commit_signing"}, "secs": 900},
        {"access": saved, "secs": 900},
        {"access": {"kind": "ssh", "target": "pi", "user": "deploy", "public_key": "no key"},
         "secs": 900},
        {"access": other, "secs": 900},
    ]});
    let response = asker.key.post(&asker.broker, PATH, &body).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    let answers: Vec<Value> = serde_json::from_value(response.json()["answers"].clone()).unwrap();
    let kinds: Vec<&str> = answers
        .iter()
        .map(|answer| answer["answer"].as_str().unwrap())
        .collect();
    let expected = ["needs_approval", "allowed", "impossible", "needs_approval"];
    assert_eq!(kinds, expected);
    assert_ne!(answers[2]["reason"].as_str().unwrap(), "");
}

#[tokio::test]
async fn a_device_is_allowed_the_reads_that_were_enrolled_for_it() {
    let broker = TestBroker::new().await;
    let policy = FakeBackend::example_api_secret();
    let url = format!("{}/v1/hello", policy.origin.ascii_serialization());
    broker.backend.set_api_secret(policy, "not-a-real-secret");
    let state = broker.state();
    let device = "build-agent".parse().unwrap();
    let reads = [format!("github={url}").parse().unwrap()];
    agents::add_device_with_reads(&state.pool, &state.audit, &device, &reads)
        .await
        .unwrap();
    for (methods, path, is_enrolled) in [
        (json!(["GET"]), json!("/v1/hello"), true),
        (json!(["GET", "POST"]), json!("/v1/hello"), false),
        (json!(["GET"]), json!("/v1/"), false),
        (json!(["GET"]), json!("/hello"), false),
        (json!(["GET"]), Value::Null, false),
        (Value::Null, json!("/v1/hello"), false),
    ] {
        let access = json!({"kind": "api", "secret": "github", "methods": methods,
            "path_prefix": path});
        let checked = answer(&device_post(&broker, PATH, &need(&access, DAY)).await);
        let expected = if is_enrolled {
            Answer::Allowed { until: None }
        } else {
            Answer::NeedsApproval
        };
        assert_eq!(checked, expected, "{access}");
    }
    let mut request = TestBroker::api_request("github", "Check status", Window::D1);
    if let Access::Api {
        methods,
        path_prefix,
        ..
    } = &mut request.access
    {
        *methods = Some(vec!["GET".to_owned()]);
        *path_prefix = Some("/v1/hello".to_owned());
    }
    let body = serde_json::to_value(&request).unwrap();
    let created = device_post(&broker, "/v1/requests", &body).await;
    assert_eq!(created.json()["automatic"], "granted", "{}", created.body);
}

#[tokio::test]
async fn only_an_enrolled_agent_can_check() {
    let broker = TestBroker::new().await;
    let body = need(&json!({"kind": "commit_signing"}), QUARTER);
    let refused = broker.api_post_json("not-a-key", PATH, &body).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_permission_for_calls_that_the_agent_cannot_launch_is_refused() {
    let asker = Asker::of("commit_signing").await;
    let body = json!({"goal": "Deploy the service", "window": "15m", "access": {
        "kind": "permission", "target": "scheduler", "project": "1".repeat(32),
        "repository": "example/service", "action": {"nomad": "list_jobs"},
        "provider": {"nomad": {"namespace": "default", "region": "global"}}}});
    let before = stored_but_checks(&asker.broker).await;
    let refused = asker.key.post(&asker.broker, "/v1/requests", &body).await;
    assert!(refused.status.is_client_error(), "{}", refused.status);
    let says = "not enrolled";
    assert!(refused.body.contains(says), "{}", refused.body);
    assert_eq!(stored_but_checks(&asker.broker).await, before);
    assert_eq!(asker.broker.capture.rung().len(), 0);
}
