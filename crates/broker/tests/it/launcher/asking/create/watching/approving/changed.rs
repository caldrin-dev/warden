//! A call that is not what it was when the owner was shown it is not approved, and the owner is told
//! why.

use warden_broker::policy::GithubPermissionPolicy;
use warden_broker::testkit::github_app::other_app_with_permissions;

use super::super::super::super::super::overtaken;
use super::*;

pub(super) const LAUNCH_OVER: &str = "the launch that asked for this call is over, or its app is \
                                      no launcher any more, so nothing was approved";
pub(super) const NOT_ENROLLED: &str = "what this project may ask for changed since the app asked \
                                       for this call, so nothing was approved";
pub(super) const OTHER_APP: &str = "the GitHub App that would make this call changed since the \
                                    app asked for it, so nothing was approved";

const NONCE_USED: &str = "another call has the nonce of this one and was approved, so this one cannot \
                          be: the app has to ask again with a new nonce";

/// A call that waits, and the prompt for it that the owner signed.
pub(super) struct Signed {
    pub(super) operation: Id,
    pub(super) request: RequestId,
    link: String,
    /// The digest of the call, as the page had it.
    target: String,
    prompt: (Value, webauthn_rs::prelude::PublicKeyCredential),
}

pub(super) async fn signed(broker: &TestBroker, launch: &TestLaunch) -> Signed {
    let (operation, request, link) = rung(broker, launch).await;
    let target = broker.page_target_digest(&link).await;
    let begin = broker.begin_approval_for(&link, Window::M15, &target).await;
    Signed {
        operation,
        request,
        link,
        target,
        prompt: broker.sign_with_default(&begin).await,
    }
}

impl Signed {
    pub(super) async fn finish(&self, broker: &TestBroker) -> TestResponse {
        let (ceremony, credential) = &self.prompt;
        broker
            .finish_approval(&self.link, ceremony, credential)
            .await
    }
}

/// That `answer` refuses the approval with `why`, and that nothing came of it.
#[track_caller]
fn says(what: &str, answer: &TestResponse, why: &str) {
    assert_eq!(
        answer.status,
        StatusCode::CONFLICT,
        "{what}: {}",
        answer.body
    );
    assert_eq!(answer.json(), json!({ "error": why }), "{what}");
}

pub(super) async fn nothing_approved(broker: &TestBroker, what: &str) {
    assert_eq!(stored(broker).await, 0, "{what}");
    assert_eq!(approvals(broker).await, Vec::<Value>::new(), "{what}");
}

pub(super) async fn remove(broker: &TestBroker, role: Option<AppRole>) {
    let (name, now) = ("desk-app".parse().unwrap(), broker.clock.now());
    let pool = &broker.state().pool;
    remove_app(pool, &name, role, now).await.unwrap();
}

/// Between the page and the passkey, by what the operator, the owner and the app can do.
#[tokio::test]
async fn a_call_that_changed_since_it_was_shown_is_not_approved() {
    enum Change {
        Withdrawn,
        GivenAgain,
        AnotherApp,
        NoApp,
    }
    use Change::{AnotherApp, GivenAgain, NoApp, Withdrawn};
    let _few = warden_broker::testkit::few_sessions();
    let broker = TestBroker::new().await;
    let (launcher, launch) = with_calls(&broker, "desk-app").await;
    let same = json!([may_ask(PROJECT, "example/service", "issues:write")]);
    for (what, change, why) in [
        ("withdrawn", Withdrawn, NOT_ENROLLED),
        ("given again", GivenAgain, NOT_ENROLLED),
        ("another App", AnotherApp, OTHER_APP),
        ("no App", NoApp, OTHER_APP),
    ] {
        // As it is before each change.
        launcher.enrol(&same).await;
        let github = warden_broker::testkit::github_app_key().0;
        broker.backend.set_github_app(Some(github));
        let signed = signed(&broker, &launch).await;
        let other = json!([may_ask(PROJECT, "example/other", "issues:write")]);
        match change {
            Withdrawn => launcher.enrol(&other).await,
            GivenAgain => {
                launcher.enrol(&other).await;
                launcher.enrol(&same).await;
            }
            AnotherApp => {
                let another = other_app_with_permissions(GithubPermissionPolicy::legacy());
                broker.backend.set_github_app(Some(another));
            }
            NoApp => broker.backend.set_github_app(None),
        }
        says(what, &signed.finish(&broker).await, why);
        // Nor does the page begin another approval.
        let begin = broker.begin_approval(&signed.link, Window::M15).await;
        says(what, &begin, why);
        nothing_approved(&broker, what).await;
        let status = told(&broker, &launch, &signed.operation).await;
        assert_eq!(status["status"], "pending", "{what}");
        assert_eq!(broker.deny(&signed.link).await.status, StatusCode::OK);
    }
}

/// What ends a launch or a call cancels the request with it, and the owner is told of that.
#[tokio::test]
async fn a_call_that_ended_since_it_was_shown_is_not_approved() {
    let _few = warden_broker::testkit::few_sessions();
    let mut broker = TestBroker::new().await;
    let mut launcher = with_calls(&broker, "desk-app").await.0.kept();
    for (what, why) in [
        ("closed", "launch"),
        ("lapsed", "expired before it was approved"),
        ("withdrawn", "Cancelled by the launcher."),
        ("without the role", "launch"),
        ("removed", "launch"),
        ("restarted", "restarted"),
    ] {
        if what == "removed" {
            remove(&broker, None).await;
        }
        if ["removed", "restarted"].contains(&what) {
            // Only another app of that name has the role again.
            launcher = with_calls(&broker, "desk-app").await.0.kept();
        }
        let launch = launcher.on(&broker).register(&Id::random()).await;
        let mut signed = signed(&broker, &launch).await;
        match what {
            "closed" => close(&broker, &launch).await,
            "without the role" => remove(&broker, Some(AppRole::Launcher)).await,
            "removed" => remove(&broker, None).await,
            "lapsed" => {
                // A prompt is good for a shorter time than the call waits.
                broker.clock.advance(LEASE - 1);
                let begin = broker.begin_approval(&signed.link, Window::M15).await;
                signed.prompt = broker.sign_with_default(&begin).await;
                broker.clock.advance(1);
            }
            "withdrawn" => {
                let answer = name_call(&broker, &launch, CANCEL, &signed.operation).await;
                assert_eq!(answer.json()["status"], "cancelled", "{}", answer.body);
            }
            _ => broker = broker.restart().await,
        }
        let finish = signed.finish(&broker).await;
        assert!(finish.status.is_client_error(), "{what}: {}", finish.body);
        // The prompts of a broker are gone once it restarts.
        if what != "restarted" {
            assert!(finish.body.contains(why), "{what}: {}", finish.body);
        }
        // The page that is still open asks for what it showed. Of an end by the app or by time it
        // is told no more than that the request does not wait.
        let begin = broker
            .begin_approval_for(&signed.link, Window::M15, &signed.target)
            .await;
        let (status, why) = match what {
            "lapsed" | "withdrawn" => (StatusCode::NOT_FOUND, NOT_PENDING),
            _ => (StatusCode::CONFLICT, why),
        };
        assert_eq!(begin.status, status, "{what}: {}", begin.body);
        assert!(begin.body.contains(why), "{what}: {}", begin.body);
        let page = broker.get(&format!("/approve/{}", signed.link)).await;
        assert!(!page.body.contains("Approve once"), "{what}: {}", page.body);
        nothing_approved(&broker, what).await;
    }
}

/// After everything was checked and the passkey too, while the approval waits to be stored. Each of
/// these is the only thing that changed, so each is found by what looks for it.
#[tokio::test]
async fn what_changes_right_before_the_commit_is_found_in_it() {
    let _few = warden_broker::testkit::few_sessions();
    let policy = "proxy_launcher_policy";
    let broker = TestBroker::new().await;
    for (what, change, why) in [
        ("withdrawn", format!("DELETE FROM {policy}"), NOT_ENROLLED),
        (
            "given again",
            format!("UPDATE {policy} SET revision = DEFAULT"),
            NOT_ENROLLED,
        ),
        (
            "another repository",
            format!("UPDATE {policy} SET repository_id = 1002"),
            NOT_ENROLLED,
        ),
        (
            "closed",
            "INSERT INTO proxy_closed (principal, generation)
             SELECT principal, generation FROM proxy_launches"
                .to_owned(),
            LAUNCH_OVER,
        ),
        (
            "lapsed",
            "UPDATE proxy_launches SET confirmed_before = started + 1, end_before = started + 1"
                .to_owned(),
            LAUNCH_OVER,
        ),
        (
            "without the role",
            "UPDATE trusted_app_roles SET removed_at = 1 WHERE role = 'launcher'".to_owned(),
            LAUNCH_OVER,
        ),
        (
            "removed",
            "UPDATE trusted_apps SET removed_at = 1".to_owned(),
            LAUNCH_OVER,
        ),
    ] {
        // Another app for each, as a change is of all that there are.
        let name = format!("{}-app", what.replace(' ', "-"));
        let (_, launch) = with_calls(&broker, &name).await;
        broker.clock.advance(1);
        let signed = signed(&broker, &launch).await;
        let answer = overtaken(&broker, signed.finish(&broker), async |lock| {
            sqlx::raw_sql(sqlx::AssertSqlSafe(change))
                .execute(lock)
                .await
                .unwrap();
        });
        says(what, &answer.await, why);
        nothing_approved(&broker, what).await;
        assert_eq!(
            status_of(&broker, &signed.request).await,
            "pending",
            "{what}"
        );
    }
}

/// The ledger has each nonce once, whoever asked by it. One that it has names a call that was
/// approved, so nobody is asked about another by it.
#[tokio::test]
async fn a_nonce_in_the_ledger_is_worth_no_other_call_of_any_app() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let (_, other) = with_calls(&broker, "other-app").await;
    let asked = launch.asking(&broker, &issue("a title")).await;
    let before = broker.capture.rung().len();
    waiting(&create(&broker, &launch, &asked).await);
    until_rung(&broker, before + 1).await;
    let link = CapturingNotifier::token(broker.capture.rung().last().unwrap());
    approve(&broker, &link).await;

    let mut same = other.asking(&broker, &issue("a title")).await;
    same.nonce = asked.nonce.clone();
    let before = left(&broker).await;
    let answer = create(&broker, &other, &same).await;
    refused(&answer, StatusCode::CONFLICT, "conflict");
    assert_eq!(left(&broker).await, before);
    assert!(!broker.holds_calls());
    // The app whose nonce it is has the answer that it had.
    let answer = create(&broker, &launch, &asked).await;
    assert_eq!(answer.json()["status"], "approved", "{}", answer.body);
}

/// Two calls can wait by the same nonce, and only one of them can be approved.
#[tokio::test]
async fn a_call_whose_nonce_was_used_meanwhile_is_not_approved() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let (_, _, first) = rung(&broker, &launch).await;
    approve(&broker, &first).await;
    let one = signed(&broker, &launch).await;
    let entries = approvals(&broker).await;
    let answer = overtaken(&broker, one.finish(&broker), async |lock| {
        let used = "UPDATE proxy_operations
                    SET nonce = (SELECT call_nonce FROM requests WHERE id = $1)";
        let used = sqlx::query(used).bind(one.request.as_str()).execute(lock);
        assert_eq!(used.await.unwrap().rows_affected(), 1);
    });
    says("in the commit", &answer.await, NONCE_USED);
    // Nor is the owner asked for the passkey.
    let begin = broker.begin_approval(&one.link, Window::M15).await;
    says("before it", &begin, NONCE_USED);
    assert_eq!(stored(&broker).await, 1);
    assert_eq!(approvals(&broker).await, entries);
    assert_eq!(status_of(&broker, &one.request).await, "pending");
}

/// The app of the other call is told so too when it asks again: nobody can approve that one.
#[tokio::test]
async fn an_app_is_told_that_the_nonce_of_its_waiting_call_was_used() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let (_, other) = with_calls(&broker, "other-app").await;
    let mut asked = other.asking(&broker, &issue("a title")).await;
    let before = broker.capture.rung().len();
    let first = launch.asking(&broker, &issue("a title")).await;
    waiting(&create(&broker, &launch, &first).await);
    until_rung(&broker, before + 1).await;
    let link = CapturingNotifier::token(broker.capture.rung().last().unwrap());
    asked.nonce = first.nonce.clone();
    let waits = waiting(&create(&broker, &other, &asked).await);
    assert_eq!(waiting(&create(&broker, &other, &asked).await), waits);
    approve(&broker, &link).await;
    let answer = create(&broker, &other, &asked).await;
    refused(&answer, StatusCode::CONFLICT, "decided");
    let why = "the call with this nonce cannot be approved, as another call with it was";
    assert!(answer.body.contains(why), "{}", answer.body);
    let answer = create(&broker, &launch, &first).await;
    assert_eq!(answer.json()["status"], "approved", "{}", answer.body);
}

/// The stored status of `request`.
async fn status_of(broker: &TestBroker, request: &RequestId) -> String {
    sqlx::query_scalar("SELECT status FROM requests WHERE id = $1")
        .bind(request.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

/// The request is no longer the one of the call that was shown, or does not wait any more.
#[tokio::test]
async fn another_request_right_before_the_commit_is_not_approved() {
    let internal = "internal error";
    let broker = TestBroker::new().await;
    with_calls(&broker, "other-app").await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    for (what, change, status, why) in [
        (
            "cancelled",
            "status = 'cancelled', ended_by = 'agent', decided_at = 1",
            StatusCode::CONFLICT,
            "Cancelled by the launcher.",
        ),
        (
            "denied",
            "status = 'denied', ended_by = 'owner', decided_at = 1",
            StatusCode::CONFLICT,
            "already decided",
        ),
        (
            "another link",
            "approval_token_hash = repeat('0', 64)",
            StatusCode::CONFLICT,
            "newer link",
        ),
        (
            "over",
            "expires_at = created_at",
            StatusCode::GONE,
            "expired before it was approved",
        ),
        (
            "another nonce",
            "call_nonce = repeat('0', 32)",
            StatusCode::INTERNAL_SERVER_ERROR,
            internal,
        ),
        (
            "another operation",
            "dedupe_key = agent || '|operation|' || repeat('0', 32)",
            StatusCode::INTERNAL_SERVER_ERROR,
            internal,
        ),
        (
            "another app",
            "(agent, launcher_app) = (SELECT 'launcher:' || id, id FROM trusted_apps
                             WHERE name = 'other-app')",
            StatusCode::INTERNAL_SERVER_ERROR,
            internal,
        ),
        (
            "another call",
            "body = replace(body, '\"repository_id\":1001', '\"repository_id\":1002')",
            StatusCode::INTERNAL_SERVER_ERROR,
            internal,
        ),
    ] {
        let signed = signed(&broker, &launch).await;
        let answer = overtaken(&broker, signed.finish(&broker), async |lock| {
            let change = format!("UPDATE requests SET {change} WHERE id = $1");
            let changed = sqlx::query(sqlx::AssertSqlSafe(change))
                .bind(signed.request.as_str())
                .execute(lock)
                .await
                .unwrap();
            assert_eq!(changed.rows_affected(), 1);
        })
        .await;
        assert_eq!(answer.status, status, "{what}: {}", answer.body);
        assert!(answer.body.contains(why), "{what}: {}", answer.body);
        nothing_approved(&broker, what).await;
        assert_ne!(status_of(&broker, &signed.request).await, "approved");
        // The next one waits alone.
        let end = "UPDATE requests SET status = 'cancelled', ended_by = 'agent', decided_at = 1
                   WHERE id = $1 AND status = 'pending'";
        let end = sqlx::query(end).bind(signed.request.as_str());
        end.execute(broker.operator()).await.unwrap();
    }
}

/// The lock is not held while the backend answers, and an App that cannot be read approves nothing.
#[tokio::test]
async fn a_backend_that_does_not_answer_approves_nothing() {
    let broker = TestBroker::new().await;
    let (_, launch) = with_calls(&broker, "desk-app").await;
    let signed = signed(&broker, &launch).await;
    broker.backend.set_github_app_outage(Some("out of reach"));
    let answer = signed.finish(&broker).await;
    assert_eq!(
        answer.status,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        answer.body
    );
    assert!(!answer.body.contains("out of reach"), "{}", answer.body);
    nothing_approved(&broker, "an outage").await;
    broker.backend.set_github_app_outage(None);
    approve(&broker, &signed.link).await;
    assert_eq!(stored(&broker).await, 1);
}
