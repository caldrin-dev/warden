//! What changes after a rule was found for a call, and before the rule approves it. The transaction
//! that approves reads all of it again, so the rule then approves nothing.

use sqlx::PgConnection;
use warden_broker::testkit::{KeptLauncher, TestResponse};

use super::super::{lock_when_idle, until_waiting};
use super::*;

/// A launch with a rule of the owner for calls such as `asked`.
struct Ruled<'a> {
    broker: &'a TestBroker,
    app: TestLauncher<'a>,
    launch: TestLaunch,
    asked: CreateCall,
    rule: Id,
}

/// A [`Ruled`] without its broker.
struct KeptRuled {
    app: KeptLauncher,
    launch: TestLaunch,
    asked: CreateCall,
    rule: Id,
}

impl KeptRuled {
    fn on<'a>(&self, broker: &'a TestBroker) -> Ruled<'a> {
        Ruled {
            broker,
            app: self.app.on(broker),
            launch: self.launch.clone(),
            asked: self.asked.clone(),
            rule: self.rule.clone(),
        }
    }
}

/// What the project of [`Ruled`] may ask for.
fn enrolled() -> Value {
    may_call(&[("GET", "/v1/status")])
}

/// The launch reads the service at `upstream`.
async fn ruled<'a>(broker: &'a TestBroker, upstream: &HttpsUpstream) -> Ruled<'a> {
    serves(broker, upstream);
    let app = TestLauncher::stored(broker, APP, &enrolled()).await;
    let launch = app.register(&Id::random()).await;
    let (asked, _) = reading(&launch);
    always(broker, &launch, &asked, "session").await;
    let rule = the_rule(broker).await;
    Ruled {
        broker,
        app,
        launch,
        asked,
        rule,
    }
}

impl Ruled<'_> {
    fn kept(self) -> KeptRuled {
        KeptRuled {
            app: self.app.kept(),
            launch: self.launch,
            asked: self.asked,
            rule: self.rule,
        }
    }

    /// Ask for one more call that the rule covers.
    async fn create(&self) -> TestResponse {
        let asked = json!(but(&self.asked, &json!({})));
        self.launch
            .post(self.broker, "/v1/launch/create", &asked)
            .await
    }

    /// Return once the broker reads where the call goes, after `before` such reads. It does so only
    /// after it found the rule.
    async fn found(&self, before: usize) {
        within_hang("the look at the service", async {
            while self.broker.backend.policy_reads() == before {
                tokio::task::yield_now().await;
            }
        })
        .await;
    }

    /// The answer to [`Self::create`] if `change` happens once the rule was found, before the broker
    /// knows where the call goes.
    async fn once_found(&self, change: impl AsyncFnOnce()) -> TestResponse {
        let before = self.broker.backend.policy_reads();
        let release = self.broker.backend.hold_policy_reads();
        let changing = async {
            self.found(before).await;
            change().await;
            drop(release);
        };
        tokio::join!(self.create(), changing).0
    }

    /// The answer to [`Self::create`] if `change` is committed right before the transaction that
    /// approves begins, which waits for the write lock until then.
    async fn before_approval(&self, change: impl AsyncFnOnce(&mut PgConnection)) -> TestResponse {
        let before = self.broker.backend.policy_reads();
        let mut lock = lock_when_idle(self.broker).await;
        let changing = async {
            self.found(before).await;
            until_waiting(&mut lock, 1).await;
            change(&mut lock).await;
            lock.commit().await.unwrap();
        };
        tokio::join!(self.create(), changing).0
    }

    /// As [`Self::before_approval`], for the change that `sql` makes.
    async fn before_approval_sql(&self, sql: &'static str) -> TestResponse {
        self.before_approval(async |conn| {
            let done = sqlx::query(sql).execute(conn).await.unwrap();
            assert!(done.rows_affected() > 0, "{sql}");
        })
        .await
    }

    /// That the rule approved nothing: only the call that it was saved with is approved, and no entry
    /// names it.
    async fn approved_nothing(&self, what: &str) {
        let approved: Vec<String> = sqlx::query_scalar(
            "SELECT approval_token_hash FROM requests
             WHERE status = 'approved' AND launcher_app IS NOT NULL AND call_nonce IS NOT NULL",
        )
        .fetch_all(&self.broker.state().pool)
        .await
        .unwrap();
        assert_eq!(approved.len(), 1, "{what}");
        assert!(!approved[0].starts_with("automatic:"), "{what}");
        let operations: i64 = sqlx::query_scalar("SELECT count(*) FROM proxy_operations")
            .fetch_one(&self.broker.state().pool)
            .await
            .unwrap();
        assert_eq!(operations, 1, "{what}");
        let entries = self.broker.audit_events("proxy_operation").await;
        let by_rule = entries.iter().any(|entry| !entry["rule_id"].is_null());
        assert!(!by_rule, "{what}: {entries:?}");
    }
}

/// That the owner is asked about the call that `answer` is about.
#[track_caller]
fn asks_the_owner(answer: &TestResponse, what: &str) {
    assert_eq!(answer.status, StatusCode::OK, "{what}: {}", answer.body);
    assert_eq!(answer.json()["status"], "waiting", "{what}");
}

#[tokio::test]
async fn a_rule_that_is_stopped_once_it_was_found_approves_nothing() {
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let kept = ruled(&broker, &upstream).await.kept();
    let mut scenes = broker.into_scenes().await;
    for how in ["pause", "delete"] {
        let broker = scenes.next().await;
        let ruled = kept.on(&broker);
        let stopping = async || stop(&broker, &ruled.rule, how).await;
        let answer = ruled.once_found(stopping).await;
        asks_the_owner(&answer, how);
        ruled.approved_nothing(how).await;
    }
    for sql in [
        "UPDATE automatic_rules SET state = 'paused', generation = generation + 1",
        // Stopped, and enabled again since: what the owner decided about it is not what was found.
        "UPDATE automatic_rules SET generation = generation + 2",
    ] {
        let broker = scenes.next().await;
        let ruled = kept.on(&broker);
        let answer = ruled.before_approval_sql(sql).await;
        asks_the_owner(&answer, sql);
        ruled.approved_nothing(sql).await;
    }
}

/// A project that may still ask for something else is told to ask again, and then that it may not.
#[tokio::test]
async fn an_enrolment_that_changes_once_a_rule_was_found_leaves_it_nothing_to_approve() {
    let _few = warden_broker::testkit::few_sessions();
    let upstream = HttpsUpstream::start().await;
    let narrowed = may_call(&[("GET", "/v1/other")]);
    let (withdrawn, unavailable) = (
        (StatusCode::FORBIDDEN, "not_enrolled"),
        (StatusCode::SERVICE_UNAVAILABLE, "unavailable"),
    );
    let broker = TestBroker::new().await;
    let kept = ruled(&broker, &upstream).await.kept();
    let mut scenes = broker.into_scenes().await;
    for (what, entries, (status, code)) in [
        ("withdrawn", vec![json!([])], withdrawn),
        ("narrowed", vec![narrowed], unavailable),
        // What is given again is another permission.
        ("given again", vec![json!([]), enrolled()], unavailable),
    ] {
        let broker = scenes.next().await;
        let ruled = kept.on(&broker);
        let changing = async || {
            for entries in &entries {
                ruled.app.enrol(entries).await;
            }
        };
        let answer = ruled.once_found(changing).await;
        refused(&answer, status, code);
        ruled.approved_nothing(what).await;
        if what == "narrowed" {
            let answer = ruled.create().await;
            assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
            let not_enrolled = json!({"status": "refused", "reason": "not_enrolled"});
            assert_eq!(answer.json(), not_enrolled);
        }
        assert!(!broker.holds_calls(), "{what}");
    }
    let broker = scenes.next().await;
    let ruled = kept.on(&broker);
    let withdrawal = "DELETE FROM proxy_launcher_policy WHERE launcher_app IS NOT NULL";
    let answer = ruled.before_approval_sql(withdrawal).await;
    refused(&answer, StatusCode::FORBIDDEN, "not_enrolled");
    ruled.approved_nothing("before the approval").await;
}

#[tokio::test]
async fn an_app_that_is_no_launcher_once_its_rule_was_found_gets_nothing_by_it() {
    let _few = warden_broker::testkit::few_sessions();
    let upstream = HttpsUpstream::start().await;
    let broker = TestBroker::new().await;
    let kept = ruled(&broker, &upstream).await.kept();
    let mut scenes = broker.into_scenes().await;
    for end in ["remove", "roles/launcher/remove"] {
        let broker = scenes.next().await;
        let ruled = kept.on(&broker);
        let path = format!("/apps/{}/{end}", ruled.app.id().await);
        let ending = async || {
            let ended = broker.post_json(&path, &json!({})).await;
            assert_eq!(ended.status, StatusCode::OK, "{}", ended.body);
        };
        let answer = ruled.once_found(ending).await;
        refused(&answer, StatusCode::GONE, "launch_over");
        ruled.approved_nothing(end).await;
    }
    for sql in [
        "UPDATE trusted_apps SET removed_at = 1",
        "UPDATE trusted_app_roles SET removed_at = 1 WHERE role = 'launcher'",
    ] {
        let broker = scenes.next().await;
        let ruled = kept.on(&broker);
        let answer = ruled.before_approval_sql(sql).await;
        refused(&answer, StatusCode::GONE, "launch_over");
        ruled.approved_nothing(sql).await;
    }
}

#[tokio::test]
async fn a_destination_that_changes_once_the_rule_was_found_needs_a_review() {
    let (upstream, elsewhere) = (HttpsUpstream::start().await, HttpsUpstream::start().await);
    let broker = TestBroker::new().await;
    let ruled = ruled(&broker, &upstream).await;
    let changing = async || serves(&broker, &elsewhere);
    let answer = ruled.once_found(changing).await;
    asks_the_owner(&answer, "another destination");
    ruled.approved_nothing("another destination").await;
    assert_eq!(state_of(&broker, &ruled.rule).await, "needs_review");
}

/// The rule compared the destination by then. Its approval is for that one and no other, as one of
/// the owner is, so the use finds the change and sends nothing.
#[tokio::test]
async fn a_destination_that_changes_right_before_the_approval_gets_nothing() {
    let (upstream, elsewhere) = (HttpsUpstream::start().await, HttpsUpstream::start().await);
    let broker = TestBroker::new().await;
    let ruled = ruled(&broker, &upstream).await;
    let changing = async |_: &mut PgConnection| serves(&broker, &elsewhere);
    let answer = ruled.before_approval(changing).await;
    let Ok(Decided::Approved { operation, .. }) = serde_json::from_value(answer.json()) else {
        panic!("not approved: {}", answer.body);
    };
    let (_, bytes) = reading(&ruled.launch);
    let used = hand_over(&broker, &ruled.launch, operation.as_str(), bytes).await;
    refused(&used, StatusCode::CONFLICT, "changed");
    assert!(upstream.received().is_empty() && elsewhere.received().is_empty());
    // The next call finds it too, and stops the rule.
    asks_the_owner(&ruled.create().await, "the next call");
    assert_eq!(state_of(&broker, &ruled.rule).await, "needs_review");
}
