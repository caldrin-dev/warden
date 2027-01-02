//! A call of a trusted app among the requests: the owner sees it as one, and no agent does. The
//! test kit stores the calls, so the broker holds none of them.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{Value, json};
use ssh_key::Algorithm;
use warden_broker::agents::{self, AgentError};
use warden_broker::requests::{Clock as _, RequestError, remove_app, revoke_agent};
use warden_broker::testkit::{TestBroker, TestCall, TestLaunch, TestLauncher};
use warden_broker_proto::launch::call::CallAction;
use warden_broker_proto::{AgentName, AppName, Id, Window};

use super::launches::commits_in;

mod told;

const RIGHT: &str = "issues:write";

async fn ask(launcher: &TestLauncher<'_>, launch: &TestLaunch, last: &str) -> TestCall {
    let path = format!("/repos/example/service/{last}");
    let asked = launcher.ask_call(launch, "POST", &path, RIGHT).await;
    asked.unwrap()
}

async fn status_of(broker: &TestBroker, call: &TestCall) -> String {
    sqlx::query_scalar("SELECT status FROM requests WHERE id = $1")
        .bind(call.request.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_call_of_an_app_is_listed_as_a_request() {
    let broker = TestBroker::new().await;
    let project = Id::random().to_string();
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[&project])).await;
    let lapsed = launcher.register(&Id::random()).await;
    let expired = ask(&launcher, &lapsed, "expired").await;
    broker.clock.advance(3_600);
    broker.state().requests.sweep_expired().await.unwrap();
    let closed = launcher.register(&Id::random()).await;
    let cancelled = ask(&launcher, &closed, "cancelled").await;
    let end = json!({"generation": closed.generation});
    let answer = launcher.post("/v1/launch/close", &end).await;
    assert!(answer.status.is_success(), "{}", answer.status);

    let launch = launcher.register(&Id::random()).await;
    let waiting = ask(&launcher, &launch, "waiting").await;
    let denied = ask(&launcher, &launch, "denied").await;
    assert_eq!(broker.deny(&denied.link).await.status, StatusCode::OK);
    let approved = ask(&launcher, &launch, "approved").await;
    launcher.approve_call(&approved).await;

    let calls = [
        (&expired, "expired"),
        (&cancelled, "cancelled"),
        (&waiting, "pending"),
        (&denied, "denied"),
        (&approved, "approved"),
    ];
    let history = broker.get("/history").await.body;
    for (call, status) in calls {
        assert_eq!(status_of(&broker, call).await, status);
        let filtered = format!("/history?agent=desk-app&outcome={status}");
        let filtered = broker.get(&filtered).await.body;
        let last = if status == "pending" {
            "waiting"
        } else {
            status
        };
        for page in [&history, &filtered] {
            assert!(
                page.contains(&format!("/repos/example/service/{last}")),
                "{page}"
            );
            assert!(page.contains("GitHub call on "), "{page}");
        }
        for (other, _) in calls
            .iter()
            .filter(|(other, _)| other.request != call.request)
        {
            let CallAction::Github { path, .. } = &other.access.action else {
                panic!("not a call of GitHub")
            };
            assert!(!filtered.contains(path), "{status} has {path}: {filtered}");
        }
    }
    let of_another = broker.get("/history?agent=build-agent").await;
    assert_eq!(of_another.status, StatusCode::OK, "{}", of_another.body);
    assert!(
        !of_another.body.contains("example/service/"),
        "{}",
        of_another.body
    );
    for (path, shown, others) in [
        (
            "/pending",
            "waiting",
            ["denied", "approved", "cancelled", "expired"],
        ),
        (
            "/grants",
            "approved",
            ["denied", "waiting", "cancelled", "expired"],
        ),
    ] {
        let page = broker.get(path).await.body;
        assert!(page.contains("desk-app"), "{page}");
        // What it can do is said without opening its details.
        assert!(page.contains("Can modify: issues"), "{page}");
        assert!(page.contains(&format!("example/service/{shown}")), "{page}");
        for other in others {
            assert!(
                !page.contains(&format!("example/service/{other}")),
                "{page}"
            );
        }
    }
}

/// Not to any agent, nor to one that has the name of the app.
#[tokio::test]
async fn a_call_of_an_app_is_no_agents() {
    let broker = TestBroker::new().await;
    let signer = broker
        .add_signing_agent("other-agent", Algorithm::Ed25519)
        .await;
    let project = Id::random().to_string();
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[&project])).await;
    let launch = launcher.register(&Id::random()).await;
    let call = ask(&launcher, &launch, "issues").await;
    let one = format!("/v1/requests/{}", call.request);
    let cancel = format!("{one}/cancel");
    for (method, path) in [("GET", one.as_str()), ("POST", cancel.as_str())] {
        let answer = broker
            .api_signed(&signer, "other-agent", method, path, b"")
            .await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{method} {path}");
    }
    let listed = broker
        .api_signed(&signer, "other-agent", "GET", "/v1/requests", b"")
        .await;
    assert_eq!(listed.json(), json!([]));

    let requests = &broker.state().requests;
    for name in ["desk-app", "build-agent"] {
        let name: AgentName = name.parse().unwrap();
        let read = requests.status(&name, &call.request, Duration::ZERO).await;
        assert!(matches!(read, Err(RequestError::NotFound)));
        let ended = requests.cancel(&name, &call.request).await;
        assert!(matches!(ended, Err(RequestError::NotFound)));
    }
    assert_eq!(status_of(&broker, &call).await, "pending");
}

/// The owner can only deny it: the pages say that there is nothing to approve.
#[tokio::test]
async fn a_call_that_the_broker_does_not_hold_cannot_be_approved() {
    let broker = TestBroker::new().await;
    let project = Id::random().to_string();
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[&project])).await;
    let launch = launcher.register(&Id::random()).await;
    let call = ask(&launcher, &launch, "issues").await;
    let page = broker.get(&format!("/approve/{}", call.link)).await;
    assert!(!page.status.is_success(), "{}", page.body);
    for said in [
        "<h1>Cannot approve this call</h1>",
        "Warden does not hold this call, so it cannot be approved. The app can ask again.",
        "You can deny it under Pending.",
    ] {
        assert!(page.body.contains(said), "{said}: {}", page.body);
    }
    assert!(!page.body.contains("Policy unavailable"), "{}", page.body);
    // No passkey is asked for, whatever destination the page is said to have shown.
    let shown = call.access.digest.as_str();
    let begin = broker.begin_approval_for(&call.link, Window::M15, shown);
    let begin = begin.await;
    assert_eq!(begin.status, StatusCode::BAD_REQUEST, "{}", begin.body);
    assert!(
        begin.body.contains("does not hold this call"),
        "{}",
        begin.body
    );
    assert_eq!(status_of(&broker, &call).await, "pending");
    assert_eq!(broker.deny(&call.link).await.status, StatusCode::OK);
    assert_eq!(status_of(&broker, &call).await, "denied");
}

/// Its name stays taken, and an agent that had it all the same would find, end and use nothing.
#[tokio::test]
async fn a_call_of_a_removed_app_is_of_no_agent_with_its_name() {
    let broker = TestBroker::new().await;
    let signer = broker
        .add_signing_agent("other-agent", Algorithm::Ed25519)
        .await;
    let project = Id::random().to_string();
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[&project])).await;
    let launch = launcher.register(&Id::random()).await;
    let approved = ask(&launcher, &launch, "approved").await;
    launcher.approve_call(&approved).await;
    let waiting = ask(&launcher, &launch, "waiting").await;
    let state = broker.state();
    let (pool, now) = (&state.pool, broker.clock.now());
    remove_app(pool, &"desk-app".parse().unwrap(), None, now)
        .await
        .unwrap();
    assert_eq!(status_of(&broker, &waiting).await, "cancelled");

    let name: AgentName = "desk-app".parse().unwrap();
    let added = agents::add(pool, &name).await;
    assert!(matches!(added, Err(AgentError::AlreadyExists)));
    // As if it waited still, and as if an agent had the name.
    for sql in [
        "UPDATE requests SET status = 'pending', ended_by = NULL, decided_at = NULL
         WHERE status = 'cancelled'",
        "UPDATE agents SET name = 'desk-app' WHERE name = 'other-agent'",
    ] {
        let changed = sqlx::query(sql).execute(pool).await.unwrap();
        assert_eq!(changed.rows_affected(), 1, "{sql}");
    }
    for call in [&approved, &waiting] {
        let one = format!("/v1/requests/{}", call.request);
        let cancel = format!("{one}/cancel");
        for (method, path) in [("GET", one.as_str()), ("POST", cancel.as_str())] {
            let answer = broker
                .api_signed(&signer, "desk-app", method, path, b"")
                .await;
            assert_eq!(answer.status, StatusCode::NOT_FOUND, "{method} {path}");
        }
    }
    for path in ["/v1/requests", "/v1/grants"] {
        let listed = broker
            .api_signed(&signer, "desk-app", "GET", path, b"")
            .await;
        assert_eq!(listed.status, StatusCode::OK, "{path}");
        assert_eq!(listed.json(), json!([]), "{path}");
    }
    // The end of that agent ends nothing of the app.
    let ended = revoke_agent(pool, &name, now).await.unwrap();
    assert_eq!(ended.affected, []);
    assert_eq!(status_of(&broker, &waiting).await, "pending");
    assert_eq!(status_of(&broker, &approved).await, "approved");
}

/// So no agent can have what `agent` holds for the call of an app.
#[tokio::test]
async fn no_agent_can_be_named_as_the_rows_name_an_app() {
    let broker = TestBroker::new().await;
    let project = Id::random().to_string();
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[&project])).await;
    let launch = launcher.register(&Id::random()).await;
    let call = ask(&launcher, &launch, "issues").await;
    let stored: String = sqlx::query_scalar("SELECT agent FROM requests WHERE id = $1")
        .bind(call.request.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(stored, format!("launcher:{}", launcher.id().await));
    for name in [stored.as_str(), "launcher:", "launcher:1"] {
        assert!(name.parse::<AgentName>().is_err(), "{name}");
        assert!(name.parse::<AppName>().is_err(), "{name}");
    }
}

#[tokio::test]
async fn nobody_asks_for_such_a_call_at_the_ordinary_route() {
    let broker = TestBroker::new().await;
    let signer = broker
        .add_signing_agent("other-agent", Algorithm::Ed25519)
        .await;
    let project = Id::random().to_string();
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[&project])).await;
    let launch = launcher.register(&Id::random()).await;
    let call = ask(&launcher, &launch, "issues").await;
    let mut access = serde_json::to_value(&call.access).unwrap();
    access["kind"] = json!("call");
    let alone = json!({"goal": "fix the build", "window": "15m", "access": access});
    let needs = json!([{"access": access, "secs": 900}]);
    let together = json!({"goal": "fix the build", "needs": needs});
    let ahead = json!({"needs": needs});
    // The check answers for each permission, and that no approval can give this one.
    for (path, body, status) in [
        ("/v1/requests", &alone, StatusCode::BAD_REQUEST),
        ("/v1/permissions/check", &ahead, StatusCode::OK),
        (
            "/v1/permissions/request",
            &together,
            StatusCode::BAD_REQUEST,
        ),
    ] {
        let sent = body.to_string();
        let by_agent = broker
            .api_signed(&signer, "other-agent", "POST", path, sent.as_bytes())
            .await;
        let said = &by_agent.body;
        assert_eq!(by_agent.status, status, "{path}: {said}");
        assert_eq!(
            said.contains(r#""answer":"impossible""#),
            status == StatusCode::OK,
            "{path}: {said}"
        );
        assert!(
            said.contains("asked for by a trusted app"),
            "{path}: {said}"
        );
        // An app is no agent, so its call gets no further than who it is.
        let by_app = launcher.post(path, body).await;
        assert_eq!(by_app.status, StatusCode::UNAUTHORIZED, "{path}");
    }
    let stored: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM requests WHERE body::jsonb #>> '{access,kind}' = 'call'",
    )
    .fetch_one(&broker.state().pool)
    .await
    .unwrap();
    assert_eq!(stored, 1);

    // Beside a permission that the agent can have, whichever comes first.
    let mut signing = json!({"access": {"kind": "commit_signing"}, "secs": 900});
    let mut call = needs[0].clone();
    let ask = async |needs: Value| {
        let sent = json!({"goal": "fix the build", "needs": needs}).to_string();
        let path = "/v1/permissions/request";
        let answer = broker.api_signed(&signer, "other-agent", "POST", path, sent.as_bytes());
        let answer = answer.await;
        (answer.status, answer.body)
    };
    let of_agent = async || -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM requests WHERE agent = 'other-agent'")
            .fetch_one(&broker.state().pool)
            .await
            .unwrap()
    };
    for _ in 0..2 {
        let (status, said) = ask(json!([signing, call])).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{said}");
        assert!(said.contains("asked for by a trusted app"), "{said}");
        assert_eq!(of_agent().await, 0);
        std::mem::swap(&mut signing, &mut call);
    }
    assert_eq!(ask(json!([signing])).await.0, StatusCode::CREATED);
    assert_eq!(of_agent().await, 1);
}

#[tokio::test]
async fn the_views_and_statistics_count_it() {
    let broker = TestBroker::new().await;
    let project = Id::random().to_string();
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[&project])).await;
    let launch = launcher.register(&Id::random()).await;
    let call = ask(&launcher, &launch, "issues").await;
    let pool = &broker.state().pool;
    for view in ["request_repository_names", "history_repositories"] {
        let sql = format!("SELECT repository FROM {view} WHERE request_id = $1");
        let named: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(call.request.as_str())
            .fetch_all(pool)
            .await
            .unwrap();
        assert_eq!(named, ["example/service"], "{view}");
    }
    let counted: String = sqlx::query_scalar(
        "SELECT pg_get_expr(indpred, indrelid) FROM pg_index
         WHERE indexrelid = 'requests_counted'::regclass",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let counted =
        format!("SELECT count(*) FROM requests WHERE launcher_app IS NOT NULL AND ({counted})");
    let count = async || -> i64 {
        let sql = sqlx::AssertSqlSafe(counted.clone());
        sqlx::query_scalar(sql).fetch_one(pool).await.unwrap()
    };
    assert_eq!(count().await, 1);
    sqlx::query("UPDATE requests SET approval_token_hash = 'automatic:rule' WHERE id = $1")
        .bind(call.request.as_str())
        .execute(pool)
        .await
        .unwrap();
    assert_eq!(count().await, 0);
}
