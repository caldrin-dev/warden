//! What a launcher reads of its own: its rules and its requests, and nothing of anybody else.

use getrandom::{SysRng, rand_core::UnwrapErr};
use serde_json::{Value, json};
use ssh_key::{Algorithm, PrivateKey};
use warden_broker::policy::SshMode;
use warden_broker::requests::{Clock as _, remove_app};
use warden_broker::testkit::{
    TestBroker, TestLaunch, TestLauncher, TestResponse, TrustedAppKey, github_payload,
};
use warden_broker_proto::launch::call::{CreateCall, Decided};
use warden_broker_proto::{AppRole, Id, Window};

use super::StatusCode;
use super::devices::choose;
use super::github::held::owner_revokes;
use super::github::{ISSUES, REPOSITORY, approve, at_github, issue, may, told};
use super::launches::PROJECT;
use super::left::{by_pass, left, waits};
use super::rules::{always, ask, passed, the_rule};
use super::ssh::{may_run, random_key, running, target};
use crate::approver_decisions::Phone;
use crate::common::automatic::enable;

mod kinds;

const APP: &str = "desk-app";
const DAY: i64 = 86_400;
const HOUR: i64 = 3600;
const RULES: &str = "/v1/launch/rules";
const REQUESTS: &str = "/v1/launch/requests";

/// What only a command, a query and a body hold.
const MARKER: &str = "nothing-reads-this-back";

/// An app as it signs: its name, which its key does not tell, and its key.
type Signer<'a> = (&'a str, &'a TrustedAppKey);

async fn get(broker: &TestBroker, (name, app): Signer<'_>, path: &str) -> TestResponse {
    broker.api_signed(&app.key, name, "GET", path, b"").await
}

/// The answer to `path`, which holds nothing of what a call sends.
async fn read(broker: &TestBroker, app: Signer<'_>, path: &str) -> Value {
    let answer = get(broker, app, path).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert!(!answer.body.contains(MARKER), "{}", answer.body);
    answer.json()
}

/// Have a host for commands as `deploy`, which nothing reaches.
fn a_command_target(broker: &TestBroker) {
    let mut host = target(22, SshMode::Cert, &random_key());
    host.users = vec!["deploy".parse().unwrap()];
    broker.backend.set_target(host);
}

/// The IDs of the requests in `page`.
fn ids(page: &Value) -> Vec<String> {
    let requests = page["requests"].as_array().unwrap();
    let ids = requests
        .iter()
        .map(|one| one["id"].as_str().unwrap().to_owned());
    ids.collect()
}

/// The request of `asked`, which waits or is approved.
async fn request_of(broker: &TestBroker, launch: &TestLaunch, asked: &CreateCall) -> Id {
    match ask(broker, launch, asked).await {
        Decided::Waiting { request, .. } | Decided::Approved { request, .. } => request,
        Decided::Refused { reason } => panic!("it is refused: {reason:?}"),
    }
}

/// The only request of the app in `page` with the ID `id`.
fn one<'a>(page: &'a Value, id: &Id) -> &'a Value {
    let requests = page["requests"].as_array().unwrap();
    requests
        .iter()
        .find(|one| one["id"] == id.as_str())
        .unwrap()
}

/// Store `count` more calls as the one of `operation`, which a rule approved: with its app, its time
/// and its rule.
async fn copy(broker: &TestBroker, operation: &Id, count: i32) {
    for (sql, what) in [
        (
            "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, approval_token_hash,
                 status, created_at, expires_at, decided_at, ended_by, launcher_app, call_nonce,
                 call_description)
             SELECT md5('copy' || n), agent, fingerprint, agent || '|operation|' || md5('of' || n),
                 body, 'automatic:' || md5('copy' || n), status, created_at, expires_at, decided_at,
                 ended_by, launcher_app, md5('nonce' || n), call_description
             FROM requests, generate_series(1, $2) n
             WHERE id = (SELECT request_id FROM proxy_operations WHERE operation = $1)",
            "requests",
        ),
        (
            "INSERT INTO proxy_operations
             SELECT (jsonb_populate_record(o, jsonb_build_object('operation', md5('of' || n),
                 'nonce', md5('nonce' || n), 'request_id', md5('copy' || n)))).*
             FROM proxy_operations o, generate_series(1, $2) n WHERE operation = $1",
            "operations",
        ),
    ] {
        let copied = sqlx::query(sql)
            .bind(operation.as_str())
            .bind(count)
            .execute(broker.operator())
            .await
            .unwrap();
        assert_eq!(
            copied.rows_affected(),
            u64::from(count.unsigned_abs()),
            "{what}"
        );
    }
}

#[tokio::test]
async fn a_launcher_lists_its_rules_and_requests() {
    let (broker, _upstream) = at_github(10).await;
    a_command_target(&broker);
    let mut entries = may(&["issues:write", "issues:read"]);
    entries.as_array_mut().unwrap().push(may_run("deploy"));
    let app = TestLauncher::stored(&broker, APP, &entries).await;
    let launch = app.register(&Id::random()).await;

    let body = json!({"title": MARKER}).to_string();
    let payload = github_payload("POST", ISSUES, "", &body);
    let saved_at = broker.clock.now();
    let asked = launch.asking(&broker, &payload).await;
    always(&broker, &launch, &asked, "session").await;
    let rule = the_rule(&broker).await;
    let first: String =
        sqlx::query_scalar("SELECT id FROM requests WHERE launcher_app IS NOT NULL")
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();

    broker.clock.advance(1);
    let again = launch.asking(&broker, &payload).await;
    let by_rule = request_of(&broker, &launch, &again).await;
    broker.clock.advance(1);
    let (command, _) = running(&launch, "deploy", MARKER, MARKER);
    let waiting = request_of(&broker, &launch, &command).await;
    broker.clock.advance(1);
    let query = format!("labels={MARKER}");
    let asked = launch
        .asking(&broker, &github_payload("GET", ISSUES, &query, ""))
        .await;
    let reading = request_of(&broker, &launch, &asked).await;

    assert_eq!(
        read(&broker, (APP, &app.app), RULES).await,
        json!({"rules": [{
            "id": rule,
            "state": "enabled",
            "scope": {"scope": "session", "project": PROJECT, "repository": REPOSITORY,
                      "repository_id": 1001, "session": launch.session},
            "permission": {"kind": "github", "rights": "issues:write,metadata:read"},
            "allows": "desk-app can change issues of example/service in this session",
            "saved_at": saved_at,
            "saved_by": "passkey",
            "last_used_day": (saved_at + 1) / DAY,
        }]})
    );
    let issues = |id: &str, at: i64, by: &str, rule: Option<&Id>| {
        let mut said = json!({
            "id": id, "at": at, "status": "approved", "by": by,
            "project": "service", "repository": REPOSITORY, "session": "fix the build",
            "action": format!("POST {ISSUES}"), "allows": "One call",
        });
        if let Some(rule) = rule {
            said["rule"] = json!(rule);
        }
        said
    };
    let listed = json!({"requests": [
        {"id": reading, "at": saved_at + 3, "status": "pending",
         "project": "service", "repository": REPOSITORY, "session": "fix the build",
         "action": format!("GET {ISSUES}"), "allows": "One call"},
        {"id": waiting, "at": saved_at + 2, "status": "pending",
         "project": "service", "repository": REPOSITORY, "session": "fix the build",
         "action": "ssh deploy@build-host", "allows": "One command"},
        issues(by_rule.as_str(), saved_at + 1, "rule", Some(&rule)),
        issues(&first, saved_at, "passkey", None),
    ], "more": false});
    assert_eq!(read(&broker, (APP, &app.app), REQUESTS).await, listed);

    // Many at one time, so that only their IDs say which is first.
    let asked = launch.asking(&broker, &payload).await;
    passed(&broker, &launch, &asked).await;
    let asked = launch.asking(&broker, &payload).await;
    let (operation, _) = passed(&broker, &launch, &asked).await;
    copy(&broker, &operation, 100).await;
    let newest = read(&broker, (APP, &app.app), REQUESTS).await;
    let mut seen = ids(&newest);
    assert_eq!((seen.len(), &newest["more"]), (100, &json!(true)));
    broker.clock.advance(1);
    let asked = launch.asking(&broker, &payload).await;
    let added = request_of(&broker, &launch, &asked).await;
    let path = format!("{REQUESTS}?before={}", seen.last().unwrap());
    let older = read(&broker, (APP, &app.app), &path).await;
    assert_eq!(older["more"], false);
    seen.extend(ids(&older));
    let mut stored: Vec<String> =
        sqlx::query_scalar("SELECT id FROM requests WHERE launcher_app IS NOT NULL")
            .fetch_all(&broker.state().pool)
            .await
            .unwrap();
    stored.retain(|id| id != added.as_str());
    seen.sort();
    stored.sort();
    assert_eq!(seen, stored);
    let two = read(&broker, (APP, &app.app), &format!("{REQUESTS}?limit=2")).await;
    assert_eq!(
        (ids(&two)[0].as_str(), ids(&two).len()),
        (added.as_str(), 2)
    );
    assert_eq!(two["more"], true);
    for query in ["limit=0", "limit=101", "limit=x", "before=x", "agent=a"] {
        let answer = get(&broker, (APP, &app.app), &format!("{REQUESTS}?{query}")).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{query}");
    }
}

#[tokio::test]
async fn a_request_is_told_as_history_tells_it() {
    let _few = warden_broker::testkit::few_sessions();
    let (broker, _upstream) = at_github(50).await;
    let app = TestLauncher::stored(&broker, APP, &may(&["issues:write"])).await;
    let launch = app.register(&Id::random()).await;
    let phone = Phone::enrol(&broker, &app.app).await;

    // Denied on warden's page, and in the app.
    let asked = launch.asking(&broker, &issue("denied")).await;
    let denied = waits(&broker, &launch, &asked).await;
    assert_eq!(broker.deny(&denied.link).await.status, StatusCode::OK);
    let asked = launch.asking(&broker, &issue("denied in the app")).await;
    let in_app = waits(&broker, &launch, &asked).await;
    let path = format!("/v1/approver/requests/{}/deny", in_app.request);
    let answer = app.post(&path, &json!({})).await;
    assert!(answer.status.is_success(), "{}", answer.body);

    // Withdrawn, and approved and then revoked.
    let asked = launch.asking(&broker, &issue("withdrawn")).await;
    let cancelled = waits(&broker, &launch, &asked).await;
    let named = json!({"generation": launch.generation, "operation": cancelled.operation});
    let answer = launch.post(&broker, "/v1/launch/cancel", &named).await;
    assert!(answer.status.is_success(), "{}", answer.body);
    let asked = launch.asking(&broker, &issue("revoked")).await;
    let revoked = waits(&broker, &launch, &asked).await;
    approve(&broker, &revoked.link).await;
    owner_revokes(&broker, &launch, &revoked.operation).await;

    // Approved for a command that stopped waiting, and that answer used by the next one.
    let asked = launch.asking(&broker, &issue("left")).await;
    let was_left = left(&broker, &launch, &asked).await;
    approve(&broker, &was_left.link).await;
    let asked = launch.asking(&broker, &issue("left")).await;
    let (_, carried) = by_pass(&broker, &launch, &asked).await.unwrap();

    // Nobody answers this one. It waits before the rule below, which would approve it.
    let asked = launch.asking(&broker, &issue("unanswered")).await;
    let unanswered = waits(&broker, &launch, &asked).await;

    // Approved on the phone, which saves a rule that then approves the next.
    let asked = launch.asking(&broker, &issue("on the phone")).await;
    let on_phone = waits(&broker, &launch, &asked).await;
    choose(&broker, (&app.app, &phone), (&on_phone.request, "session")).await;
    assert_eq!(
        told(&broker, &launch, &on_phone.operation).await["status"],
        "approved"
    );
    let rules = read(&broker, (APP, &app.app), RULES).await;
    assert_eq!(rules["rules"][0]["saved_by"], "device", "{rules}");

    let listed = read(&broker, (APP, &app.app), REQUESTS).await;
    let history = broker.state().requests.history(100).await.unwrap();
    for (request, status, by) in [
        (&denied.request, "denied", Some("owner")),
        (&in_app.request, "denied", Some("app")),
        (&cancelled.request, "cancelled", None),
        (&revoked.request, "revoked", Some("passkey")),
        (&carried, "approved", Some("earlier_answer")),
        (&on_phone.request, "approved", Some("device")),
    ] {
        let said = one(&listed, request);
        assert_eq!(
            (said["status"].as_str(), said["by"].as_str()),
            (Some(status), by),
            "{said}"
        );
        let entry = history.iter().find(|entry| &entry.id == request).unwrap();
        assert_eq!(entry.status, status);
    }

    // An hour later, the call that nobody answered and the approvals that were not used are over.
    broker.clock.advance(HOUR);
    broker.state().requests.sweep_expired().await.unwrap();
    let told = async |request: &Id| {
        let listed = read(&broker, (APP, &app.app), REQUESTS).await;
        let history = broker.state().requests.history(100).await.unwrap();
        let entry = history.iter().find(|entry| &entry.id == request).unwrap();
        let said = one(&listed, request);
        assert_eq!(said["status"], entry.status.as_str());
        (said["status"].clone(), said["by"].clone())
    };
    for (request, status, by) in [
        (&unanswered.request, "expired", Value::Null),
        (&on_phone.request, "expired", json!("device")),
        (&was_left.request, "revoked", json!("passkey")),
    ] {
        assert_eq!(told(request).await, (json!(status), by));
    }

    // Two more ends that the database can hold of such a request.
    for (stored, ended_by, status) in [
        ("cancelled", "caller timeout", "caller_timeout"),
        ("error", "not notified", "error"),
    ] {
        sqlx::query("UPDATE requests SET status = $1, ended_by = $2 WHERE id = $3")
            .bind(stored)
            .bind(ended_by)
            .bind(unanswered.request.as_str())
            .execute(broker.operator())
            .await
            .unwrap();
        let said = told(&unanswered.request).await;
        assert_eq!(said, (json!(status), Value::Null));
    }
}

/// Have the agent `bot` save a rule of its own, and return its ID. Call it before any app is
/// trusted, as it takes the first link that rings.
pub(super) async fn a_rule_of_an_agent(broker: &TestBroker) -> Id {
    a_command_target(broker);
    let token = broker.add_agent("bot").await;
    let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
    let key = key.public_key().to_openssh().unwrap();
    let request = serde_json::from_value(json!({
        "goal": "restart the backup job", "window": "15m",
        "access": {"kind": "ssh", "target": "build-host", "user": "deploy", "public_key": key},
    }))
    .unwrap();
    enable(broker, &token, &request).await.1
}

#[tokio::test]
async fn a_launcher_sees_nothing_of_others() {
    let (broker, _upstream) = at_github(10).await;
    let rights = may(&["issues:write"]);
    let agents = a_rule_of_an_agent(&broker).await;
    let earlier = TestLauncher::stored(&broker, APP, &rights).await;
    let agents_request: String = sqlx::query_scalar("SELECT id FROM requests WHERE agent = 'bot'")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();

    // One rule and request of the earlier app of the name, and one of another app.
    let mut kept = Vec::new();
    let other = TestLauncher::stored(&broker, "other-app", &rights).await;
    for (name, app) in [(APP, &earlier), ("other-app", &other)] {
        let launch = app.register(&Id::random()).await;
        let asked = launch.asking(&broker, &issue("theirs")).await;
        always(&broker, &launch, &asked, "session").await;
        // Taken, so that the next link to ring is that of the next request for trust.
        broker.capture.next().await;
        let page = read(&broker, (name, &app.app), REQUESTS).await;
        let rules = read(&broker, (name, &app.app), RULES).await;
        assert_eq!(rules["rules"].as_array().unwrap().len(), 1, "{rules}");
        assert_eq!(ids(&page).len(), 1, "{page}");
        kept.push((ids(&page)[0].clone(), rules));
    }
    let now = broker.clock.now();
    let name = APP.parse().unwrap();
    remove_app(&broker.state().pool, &name, None, now)
        .await
        .unwrap();
    let app = TestLauncher::stored(&broker, APP, &rights).await;

    assert_eq!(
        read(&broker, (APP, &app.app), RULES).await,
        json!({"rules": []})
    );
    assert_eq!(
        read(&broker, (APP, &app.app), REQUESTS).await,
        json!({"requests": [], "more": false})
    );
    let (earlier_request, others_request) = (&kept[0].0, &kept[1].0);
    for before in [&agents_request, earlier_request, others_request] {
        let answer = get(
            &broker,
            (APP, &app.app),
            &format!("{REQUESTS}?before={before}"),
        )
        .await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{}", answer.body);
    }
    let others = read(&broker, ("other-app", &other.app), RULES).await;
    assert_eq!(others, kept[1].1);
    assert_ne!(others["rules"][0]["id"], agents.as_str());
    assert_eq!(
        &ids(&read(&broker, ("other-app", &other.app), REQUESTS).await),
        std::slice::from_ref(others_request)
    );
}

#[tokio::test]
async fn reading_needs_the_role() {
    let broker = TestBroker::new().await;
    let app = TestLauncher::stored(&broker, APP, &may(&["issues:write"])).await;
    let launch = app.register(&Id::random()).await;
    let screen = TrustedAppKey::new(&broker, "screen-app");
    let asked = screen.ask(AppRole::ApprovalScreen, Window::D1);
    let (_, link) = broker.create_request("build-agent", asked).await;
    approve(&broker, &link).await;

    for path in [RULES, REQUESTS] {
        let by_launch = broker.api_send(launch.call("GET", path, &json!({}))).await;
        assert_eq!(by_launch.status, StatusCode::UNAUTHORIZED, "{path}");
        let answer = get(&broker, ("screen-app", &screen), path).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{path}");
    }
    remove_app(
        &broker.state().pool,
        &APP.parse().unwrap(),
        Some(AppRole::Launcher),
        broker.clock.now(),
    )
    .await
    .unwrap();
    for path in [RULES, REQUESTS] {
        let answer = get(&broker, (APP, &app.app), path).await;
        assert_eq!(answer.status, StatusCode::FORBIDDEN, "{path}");
    }
}
