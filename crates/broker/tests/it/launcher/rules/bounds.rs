//! Where a rule ends: at the rights that it has, at its date, with the role of its app. And what
//! saves none.

use warden_broker::approval::passkeys;
use warden_broker_proto::{AppRole, CreateRequest};

use super::super::{AGENT, overtaken, trust};
use super::*;

/// Comments by GraphQL, which needs two rights.
fn comment() -> Value {
    let body = json!({
        "query": "mutation($input:AddCommentInput!){addComment(input:$input){commentEdge{node{url}}}}",
        "variables": {"input": {"subjectId": "I_one", "body": "done"}},
    });
    github_payload("POST", "/graphql", "", &body.to_string())
}

#[tokio::test]
async fn a_call_with_two_rights_needs_a_rule_for_both() {
    let reads = github_payload("GET", "/repos/example/service/pulls", "", "");
    for (saved, is_covered) in [(issue("First"), false), (reads, false), (comment(), true)] {
        let (broker, _upstream) = at_github(10).await;
        let rights = ["issues:write", "pull_requests:read"];
        let (_app, launch) = launcher(&broker, APP, &rights).await;
        let asked = launch.asking(&broker, &saved).await;
        always(&broker, &launch, &asked, "session").await;
        let both = launch.asking(&broker, &comment()).await;
        let right = json!(both)["call"]["right"].clone();
        assert_eq!(right, "issues:write,pull_requests:read");
        assert_eq!(passes(&broker, &launch, &both).await, is_covered, "{saved}");
    }
}

#[tokio::test]
async fn a_rule_ends_at_its_date() {
    let broker = TestBroker::new().await;
    let app = TestLauncher::new(&broker, APP, &signs_in(&[(PROJECT, REPOSITORY)])).await;
    let launch = app.register(&Id::random()).await;
    let end = broker.clock.now() + 100;
    let (asked, _) = a_commit(&launch);
    always_until(&broker, &launch, &asked, ("session", Some(end))).await;

    // What it approves is over by then too.
    let decided = ask(&broker, &launch, &a_commit(&launch).0).await;
    let Decided::Approved {
        rule: Some(_),
        use_before,
        operation,
        ..
    } = decided
    else {
        panic!("no rule approved it: {decided:?}");
    };
    assert_eq!(use_before, end);

    broker.clock.advance(99);
    // It ends after it was found, and before it approves.
    let (asked, _) = a_commit(&launch);
    let asking = ask(&broker, &launch, &asked);
    let decided = overtaken(&broker, asking, async |_| broker.clock.advance(1)).await;
    assert!(matches!(decided, Decided::Waiting { .. }), "{decided:?}");
    assert!(!passes(&broker, &launch, &a_commit(&launch).0).await);
    let status = told(&broker, &launch, &operation).await;
    assert_eq!(status["status"], "expired");
}

/// The rule itself is not stopped: an app that is trusted again by the same key is the same app.
#[tokio::test]
async fn a_rule_gives_nothing_while_its_app_is_no_launcher() {
    let broker = TestBroker::new().await;
    let app = TestLauncher::new(&broker, APP, &signs_in(&[(PROJECT, REPOSITORY)])).await;
    let launch = app.register(&Id::random()).await;
    always(&broker, &launch, &a_commit(&launch).0, "all_sessions").await;
    let (operation, rule) = passed(&broker, &launch, &a_commit(&launch).0).await;

    let path = format!("/apps/{}/roles/launcher/remove", app.id().await);
    let ended = broker.post_json(&path, &json!({})).await;
    assert_eq!(ended.status, StatusCode::OK, "{}", ended.body);
    let asked = json!(a_commit(&launch).0);
    let answer = launch.post(&broker, "/v1/launch/create", &asked).await;
    refused(&answer, StatusCode::GONE, "launch_over");
    let phase: String =
        sqlx::query_scalar("SELECT phase FROM proxy_operations WHERE operation = $1")
            .bind(operation.as_str())
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();
    assert_eq!(phase, "revoked");
    assert_eq!(state_of(&broker, &rule).await, "enabled");

    // The next message is the one about the app.
    broker.capture.next().await;
    trust(&broker, &app.app, AppRole::Launcher).await;
    let launch = app.register(&Id::random()).await;
    let (_, by) = passed(&broker, &launch, &a_commit(&launch).0).await;
    assert_eq!(by, rule);
}

/// As for agents, whose rules and what these approved outlive the approver too. A call that the
/// owner approved with the passkey ends with it, also the one that the rule was saved with.
#[tokio::test]
async fn a_rule_outlives_the_passkey_that_saved_it() {
    let broker = TestBroker::new().await;
    let app = TestLauncher::new(&broker, APP, &signs_in(&[(PROJECT, REPOSITORY)])).await;
    let launch = app.register(&Id::random()).await;
    let (asked, _) = a_commit(&launch);
    let by_owner = always_until(&broker, &launch, &asked, ("session", None)).await;
    let (by_rule, rule) = passed(&broker, &launch, &a_commit(&launch).0).await;

    let saved_by: String = sqlx::query_scalar("SELECT passkey_id FROM automatic_rule_versions")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    let state = broker.state();
    passkeys::remove(&state.pool, &state.audit, &saved_by)
        .await
        .unwrap();

    let status = told(&broker, &launch, &by_owner).await;
    assert_eq!(status["status"], "revoked");
    assert_eq!(status["ended"]["by"], "approver removed");
    let status = told(&broker, &launch, &by_rule).await;
    assert_eq!(status["status"], "approved");
    assert_eq!(state_of(&broker, &rule).await, "enabled");
    let (_, again) = passed(&broker, &launch, &a_commit(&launch).0).await;
    assert_eq!(again, rule);
}

/// The answer to an owner who wants to sign `input`.
async fn begun(broker: &TestBroker, input: &Value) -> (StatusCode, String) {
    let begin = json!({"input": input, "digest": "0".repeat(64)});
    let answer = broker.post_json("/automatic/begin", &begin).await;
    let why = answer.json()["error"].as_str().unwrap().to_owned();
    (answer.status, why)
}

#[tokio::test]
async fn a_reach_is_only_for_the_call_that_it_was_chosen_for() {
    let (broker, _upstream) = at_github(10).await;
    broker.enroll_soft_passkey().await;
    let (_app, launch) = pusher(&broker, APP).await;
    assert!(!passes(&broker, &launch, &pushing(&launch, &pack())).await);
    let link = CapturingNotifier::token(broker.capture.rung().last().unwrap());

    let whole = saving(APP, &link, "session", None);
    let mut longer = whole.clone();
    longer["approval"]["window"] = json!("1h");
    let mut unsaid = whole.clone();
    unsaid["rule"]["reach"] = Value::Null;
    let too_far = saving(APP, &link, "all_sessions", None);
    let mut no_call = whole;
    no_call["approval"] = Value::Null;
    no_call["rule"]["agent"] = json!(AGENT);
    let asked: CreateRequest = serde_json::from_value(json!({
        "goal": "sign it", "window": "15m", "access": {"kind": "commit_signing"},
    }))
    .unwrap();
    // The next message is the one about the agent.
    broker.capture.next().await;
    let (_, link) = broker.create_request(AGENT, asked).await;
    let of_agent = saving(AGENT, &link, "session", None);
    let mut wrong = Vec::new();
    for (input, why) in [
        (longer, "a call is approved once, not for a time"),
        (unsaid, "it asks you each time"),
        (too_far, "a rule for this call cannot reach that far"),
        (
            no_call,
            "choose how far a rule reaches only for the call of a trusted app",
        ),
        (
            of_agent,
            "choose how far a rule reaches only for a launcher",
        ),
    ] {
        let (status, said) = begun(&broker, &input).await;
        if status != StatusCode::BAD_REQUEST || !said.contains(why) {
            wrong.push(format!("{why}: {status} {said}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    let rules: i64 = sqlx::query_scalar("SELECT count(*) FROM automatic_rules")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(rules, 0);
}
