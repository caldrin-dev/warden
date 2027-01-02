//! A permission for calls that the agent asks for before it makes one, and the owner approves.

use futures_util::future::join_all;
use warden_broker::requests::Clock as _;
use warden_broker_proto::Window;
use warden_broker_proto::permissions::Answer;

use super::access::history;
use super::ahead::{changed, check, listing};
use super::rules::{
    asked, call, deployment, enable, project, proposal, relaunch, replace_policy, save, stop,
};
use super::{
    Algorithm, CapturingNotifier, Fixture, StatusCode, TestBroker, TestResponse, Value, json,
    operation, request,
};
use crate::common::ahead::{PATH, answer, need, stored_but_checks};
use crate::policy::{api_item, replace_items};

const HOUR: i64 = 3600;

async fn post(f: &Fixture, path: &str, body: &Value) -> TestResponse {
    let body = body.to_string();
    f.broker
        .api_signed(&f.key, f.agent.as_str(), "POST", path, body.as_bytes())
        .await
}

/// Ask for `access` for an hour, alone.
async fn ask(f: &Fixture, access: &Value) -> TestResponse {
    let body = json!({"goal":"Deploy at night","window":"1h","access":access});
    post(f, "/v1/requests", &body).await
}

/// Ask for `access`, which rings the owner. Returns the ID of the request and its token.
pub(super) async fn waiting(f: &Fixture, access: &Value) -> (String, String) {
    let created = ask(f, access).await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let id = created.json()["id"].as_str().unwrap().to_owned();
    let token = CapturingNotifier::token(&f.rung().await);
    (id, token)
}

async fn status(f: &Fixture, id: &str) -> Value {
    let path = format!("/v1/requests/{id}");
    let told = f
        .broker
        .api_signed(&f.key, f.agent.as_str(), "GET", &path, b"")
        .await;
    assert_eq!(told.status, StatusCode::OK, "{}", told.body);
    told.json()
}

async fn count(f: &Fixture, query: &'static str) -> i64 {
    let count = sqlx::query_scalar(query);
    count.fetch_one(&f.broker.state().pool).await.unwrap()
}

async fn change(f: &Fixture, sql: &'static str) {
    sqlx::query(sql)
        .execute(&f.broker.state().pool)
        .await
        .unwrap();
}

const GRANTS: &str = "SELECT count(*) FROM grants";
const RULES: &str = "SELECT count(*) FROM automatic_rules";
const LIVE: &str = "SELECT count(*) FROM proxy_operations WHERE phase = 'approved'";

#[tokio::test]
async fn an_approved_permission_lets_the_nomad_call_through() {
    let f = Fixture::new().await;
    let body = proposal(&f, &request());
    let access = listing(&f).await;
    let (id, token) = waiting(&f, &access).await;
    assert!(matches!(
        check(&f, &access, HOUR).await,
        Answer::Pending { .. }
    ));
    let page = f.broker.get(&format!("/approve/{token}")).await.body;
    assert!(page.contains("list the jobs"), "{page}");
    assert!(!page.contains("Approve once"), "{page}");

    let approved = f.broker.approve(&token, Window::H1).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let end = f.broker.clock.now() + HOUR;
    assert_eq!(approved.json()["rule_ends"], json!(end));
    assert_eq!(
        status(&f, &id).await,
        json!({"status":"allowed","until":end})
    );
    let until = Answer::Allowed { until: Some(end) };
    assert_eq!(check(&f, &access, HOUR).await, until);
    assert_eq!(asked(&f, "create", &body).await, "approved");
    assert_eq!(count(&f, GRANTS).await, 0);

    let approvals = f.broker.audit_events("permission_approved").await;
    let rules = f.broker.audit_events("automatic_rule_enabled").await;
    assert_eq!((approvals.len(), rules.len()), (1, 1));
    assert_eq!(approvals[0]["id"], json!(id));
    assert_eq!(approvals[0]["until"], json!(end));
    assert_eq!(approvals[0]["rule_id"], rules[0]["rule_id"]);
    assert_eq!(approvals[0]["revision"], rules[0]["revision"]);
    assert_eq!(f.broker.audit_events("approved").await.len(), 0);

    let version = format!(
        "/automatic/{}/versions/1",
        rules[0]["rule_id"].as_str().unwrap()
    );
    let past = f.broker.get("/history?outcome=approved").await.body;
    assert!(past.contains(&version), "{past}");
    assert!(history(&f).await.contains("list the jobs"));
    let found = f.broker.get("/history?repository=example/service").await;
    assert!(found.body.contains("Deploy at night"), "{}", found.body);
    let rules = f.broker.get("/grants").await.body;
    assert!(rules.contains("Asked ahead"), "{rules}");

    f.broker.clock.advance(HOUR);
    assert_eq!(status(&f, &id).await["status"], "expired");
    assert_eq!(check(&f, &access, 60).await, Answer::NeedsApproval);
}

/// The end of the rule stops the call itself, not only what the check says.
#[tokio::test]
async fn the_call_asks_again_once_the_approved_time_is_over() {
    let f = Fixture::new().await;
    let (_, token) = waiting(&f, &listing(&f).await).await;
    let approved = f.broker.approve(&token, Window::MIN).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let body = proposal(&f, &request());
    f.broker.clock.advance(59);
    assert_eq!(asked(&f, "create", &body).await, "approved");
    f.broker.clock.advance(1);
    assert_eq!(asked(&f, "create", &body).await, "pending");
}

#[tokio::test]
async fn an_approved_permission_covers_nothing_beside_it() {
    let mut f = Box::pin(Fixture::new()).await;
    let mut access = listing(&f).await;
    access["action"] = json!({"nomad":"deploy_job"});
    access["provider"] = json!({"nomad":{"namespace":"default","region":"global"}});
    access["resource"] = json!("demo");
    let (_, token) = waiting(&f, &access).await;
    let approved = f.broker.approve(&token, Window::H1).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);

    for (field, value) in [
        ("resource", json!("other")),
        (
            "provider",
            json!({"nomad":{"namespace":"prod","region":"global"}}),
        ),
        ("action", json!({"nomad":"purge_job"})),
        ("logs", json!(true)),
    ] {
        let other = changed(&access, field, value);
        let answer = check(&f, &other, 60).await;
        assert_eq!(answer, Answer::NeedsApproval, "{other}");
    }
    // Where the agent may launch too, and another agent that may do all of it.
    let other = f
        .broker
        .add_signing_agent("other", Algorithm::Ed25519)
        .await;
    change(
        &f,
        "INSERT INTO proxy_launcher_policy(agent, fingerprint, project, repository, target, origin)
         SELECT p.agent, p.fingerprint, repeat('2', 32), p.repository, p.target, p.origin
         FROM proxy_launcher_policy p
         UNION ALL
         SELECT p.agent, p.fingerprint, p.project, 'example/other', p.target, p.origin
         FROM proxy_launcher_policy p
         UNION ALL
         SELECT a.name, a.key_fingerprint, p.project, p.repository, p.target, p.origin
         FROM proxy_launcher_policy p, agents a WHERE a.name = 'other'",
    )
    .await;
    for (field, value) in [
        ("project", json!("2".repeat(32))),
        ("repository", json!("example/other")),
    ] {
        let elsewhere = changed(&access, field, value);
        let answer = check(&f, &elsewhere, 60).await;
        assert_eq!(answer, Answer::NeedsApproval, "{elsewhere}");
    }
    let body = need(&access, 60).to_string();
    let told = f
        .broker
        .api_signed(&other, "other", "POST", PATH, body.as_bytes())
        .await;
    assert_eq!(answer(&told), Answer::NeedsApproval);
    let other = call("DELETE", "/v1/job/demo?purge=true", "");
    let asks = asked(&f, "create", &proposal(&f, &other)).await;
    assert_eq!(asks, "pending");
    let project = project(&f).await;
    relaunch(&mut f, &project, "example/service").await;
    let covered = asked(&f, "deploy", &deployment(&f, "one", false)).await;
    assert_eq!(covered, "approved");
}

#[tokio::test]
async fn what_the_launcher_policy_does_not_cover_never_rings() {
    let f = Fixture::new().await;
    let access = listing(&f).await;
    let before = stored_but_checks(&f.broker).await;
    for (field, value, why) in [
        ("project", json!("2".repeat(32)), "not enrolled"),
        ("repository", json!("example/other"), "not enrolled"),
        ("target", json!("other"), "not enrolled"),
        (
            "action",
            json!({"nomad":"no_such_action"}),
            "does not know this action",
        ),
        ("resource", json!("web"), "takes no resource"),
    ] {
        let refused = ask(&f, &changed(&access, field, value)).await;
        assert!(refused.status.is_client_error(), "{field}");
        assert!(refused.body.contains(why), "{field}: {}", refused.body);
    }
    // The target is a cluster, and a rule for calls to a tailnet would match none.
    let tailnet = json!({"tailscale":{"tailnet":"example.ts.net"}});
    let of_tailnet = changed(&access, "provider", tailnet);
    for (action, why) in [
        (json!({"tailscale":"list_devices"}), "not enrolled"),
        (json!({"nomad":"list_jobs"}), "the provider is another"),
        (
            json!({"tailscale":"no_such_action"}),
            "Those of Tailscale are: list_devices,",
        ),
    ] {
        let refused = ask(&f, &changed(&of_tailnet, "action", action)).await;
        assert!(refused.status.is_client_error(), "{why}");
        assert!(refused.body.contains(why), "{why}: {}", refused.body);
    }
    assert_eq!(stored_but_checks(&f.broker).await, before);
    assert_eq!(f.broker.capture.rung().len(), 0);
}

/// The passkey signs what the page showed: a time, the policy and a replaced rule that are
/// other ones by then approve nothing.
#[tokio::test]
async fn changed_terms_are_refused() {
    let f = Fixture::new().await;
    let access = listing(&f).await;
    let (_, token) = waiting(&f, &access).await;
    let mut auth = f.broker.enroll_soft_passkey().await;

    let wrong = f
        .broker
        .begin_approval_for(&token, Window::H1, &"0".repeat(64))
        .await;
    assert_eq!(wrong.status, StatusCode::CONFLICT, "{}", wrong.body);

    let begun = f.broker.begin_approval(&token, Window::H1).await;
    let (ceremony, credential) = TestBroker::sign(&mut auth, &begun);
    replace_policy(&f.broker.state().pool).await;
    let refused = f
        .broker
        .finish_approval(&token, &ceremony, &credential)
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(count(&f, RULES).await, 0);

    // With a rule that ends too soon, the page says that it is replaced.
    let approved = f.broker.approve_with(&mut auth, &token, Window::M15).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let (_, token) = waiting(&f, &access).await;
    let page = f.broker.get(&format!("/approve/{token}")).await.body;
    assert!(page.contains("replaces your rule"), "{page}");
    assert!(page.contains("have not finished end."), "{page}");
    let begun = f.broker.begin_approval(&token, Window::H1).await;
    let (ceremony, credential) = TestBroker::sign(&mut auth, &begun);
    change(
        &f,
        "UPDATE automatic_rules SET state = 'paused', generation = generation + 1",
    )
    .await;
    let refused = f
        .broker
        .finish_approval(&token, &ceremony, &credential)
        .await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(check(&f, &access, 60).await, {
        let id = status_id(&f).await;
        Answer::Pending { id }
    });

    let approved = f.broker.approve_with(&mut auth, &token, Window::H1).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    assert_eq!(count(&f, RULES).await, 1);
    let end = f.broker.clock.now() + HOUR;
    let until = Answer::Allowed { until: Some(end) };
    assert_eq!(check(&f, &access, HOUR).await, until);
}

/// The one pending request.
async fn status_id(f: &Fixture) -> warden_broker_proto::Id {
    let id: String = sqlx::query_scalar("SELECT id FROM requests WHERE status = 'pending'")
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap();
    id.parse().unwrap()
}

/// Two permissions for calls and an API secret between them.
async fn needs(f: &Fixture) -> Vec<Value> {
    let list = listing(f).await;
    let mut deploy = list.clone();
    deploy["action"] = json!({"nomad":"deploy_job"});
    deploy["resource"] = json!("web");
    let api = TestBroker::api_request("github", "nightly run", Window::M15).access;
    vec![
        json!({"access":list,"secs":HOUR}),
        json!({"access":api,"secs":900}),
        json!({"access":deploy,"secs":HOUR}),
    ]
}

/// Decide a set of [`needs`]. Returns the status of each request.
async fn decide(f: &Fixture, choices: &[Value]) -> Vec<Value> {
    replace_items(&f.catalog, &[&f.item, &api_item()]).await;
    let mut auth = f.broker.enroll_soft_passkey().await;
    let body = json!({"goal":"Deploy at night","needs":needs(f).await});
    let made = post(f, "/v1/permissions/request", &body).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
    let waiting = made.body.matches(r#""result":"waiting""#).count();
    assert_eq!(waiting, choices.len(), "{}", made.body);
    let token = CapturingNotifier::token(&f.rung().await);
    let done = f.broker.decide_set(&mut auth, &token, choices).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let mut told = Vec::new();
    for one in made.json()["results"].as_array().unwrap() {
        told.push(status(f, one["id"].as_str().unwrap()).await);
    }
    told
}

#[tokio::test]
async fn a_set_approves_permissions_beside_other_kinds_and_leaves_one_out() {
    let f = Box::pin(Fixture::new()).await;
    let hour = json!({"approve":{"window":"1h"}});
    let quarter = json!({"approve":{"window":"15m"}});
    let told = decide(&f, &[hour, quarter, json!("leave_out")]).await;
    let end = f.broker.clock.now() + HOUR;
    assert_eq!(told[0], json!({"status":"allowed","until":end}));
    assert_eq!(told[1]["status"], "approved");
    assert_eq!(told[2]["status"], "denied");
    assert_eq!((count(&f, GRANTS).await, count(&f, RULES).await), (1, 1));
    let body = proposal(&f, &request());
    assert_eq!(asked(&f, "create", &body).await, "approved");
}

#[tokio::test]
async fn always_approving_in_a_set_saves_a_rule_without_an_end() {
    let f = Box::pin(Fixture::new()).await;
    let always = json!({"always":{"window":"1h"}});
    let told = decide(&f, &[always, json!("leave_out"), json!("leave_out")]).await;
    assert_eq!(told[0], json!({"status":"allowed"}));
    f.broker.clock.advance(30 * 86_400);
    let access = listing(&f).await;
    let allowed = Answer::Allowed { until: None };
    assert_eq!(check(&f, &access, HOUR).await, allowed);
    let approvals = f.broker.audit_events("permission_approved").await;
    assert_eq!(approvals[0].get("until"), None);
}

#[tokio::test]
async fn removing_the_rule_under_access_ends_the_permission() {
    let f = Fixture::new().await;
    let access = listing(&f).await;
    let (id, token) = waiting(&f, &access).await;
    let approved = f.broker.approve(&token, Window::H1).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
    let rule: String = sqlx::query_scalar("SELECT id FROM automatic_rules")
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap();
    stop(&f, &rule.parse().unwrap(), "delete").await;
    assert_eq!(status(&f, &id).await["status"], "revoked");
    assert_eq!(check(&f, &access, 60).await, Answer::NeedsApproval);
    let body = proposal(&f, &request());
    assert_eq!(asked(&f, "create", &body).await, "pending");
}

/// Only a request for a permission may have a decision that gives neither a grant nor an
/// operation.
#[tokio::test]
async fn a_decision_that_lost_its_call_is_damaged() {
    let f = Fixture::new().await;
    let body = proposal(&f, &request());
    let (rule, _, _) = Box::pin(super::rules::always(&f, "create", &body)).await;
    let answer = f.post("create", &body).await;
    assert_eq!(answer.json()["status"], "approved");
    change(&f, "UPDATE automatic_decisions SET operation = NULL").await;
    let id: String = sqlx::query_scalar("SELECT request_id FROM automatic_decisions LIMIT 1")
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap();
    let path = format!("/v1/requests/{id}");
    let told = f
        .broker
        .api_signed(&f.key, f.agent.as_str(), "GET", &path, b"")
        .await;
    assert!(told.status.is_server_error(), "{}", told.body);
    let past = history(&f).await;
    assert!(past.contains("cannot be read from the database"), "{past}");
    let rules = f.broker.get("/automatic").await.body;
    assert!(!rules.contains("Asked ahead"), "{rules}");

    // Removing the rule still ends the call that it was saved with and the one it approved.
    let before = count(&f, LIVE).await;
    stop(&f, &rule, "delete").await;
    assert_eq!((before, count(&f, LIVE).await), (2, 0));
}

/// The ways to replace a saved rule for calls by one that ends later.
#[derive(Debug, Clone, Copy)]
enum Replaced {
    ByEdit,
    ByRequest,
    InSet,
}

/// What a rule approved ends with that version of it, however the owner replaces it.
#[tokio::test]
async fn replacing_a_rule_ends_the_calls_of_its_earlier_version() {
    let launches = Fixture::several(3).await;
    let [by_edit, by_request, in_set] = &launches[..] else {
        unreachable!("three launches")
    };
    tokio::join!(
        replaces(by_edit, Replaced::ByEdit),
        replaces(by_request, Replaced::ByRequest),
    );
    // Alone, as it changes the catalog.
    replaces(in_set, Replaced::InSet).await;
}

async fn replaces(f: &Fixture, way: Replaced) {
    let access = listing(f).await;
    let (_, token) = waiting(f, &access).await;
    f.approve_for(&token, Window::M15).await;
    let body = proposal(f, &request());
    let call = f.post("create", &body).await.json();
    assert_eq!(call["status"], "approved", "{way:?}: {call}");
    let earlier = json!({"operation_b64":call["operation_b64"]});

    let end = f.broker.clock.now() + HOUR;
    match way {
        Replaced::ByEdit => {
            let rule: String =
                sqlx::query_scalar("SELECT id FROM automatic_rules WHERE agent = $1")
                    .bind(f.launcher())
                    .fetch_one(&f.broker.state().pool)
                    .await
                    .unwrap();
            enable(f, &rule.parse().unwrap(), Some(end)).await;
        }
        Replaced::ByRequest => {
            let (_, token) = waiting(f, &access).await;
            f.approve_for(&token, Window::H1).await;
        }
        Replaced::InSet => {
            let hour = json!({"approve":{"window":"1h"}});
            let told = decide(f, &[hour, json!("leave_out"), json!("leave_out")]).await;
            assert_eq!(told[0]["status"], "allowed");
        }
    }
    let live: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM proxy_operations WHERE phase = 'approved' AND generation = $1",
    )
    .bind(f.generation.as_str())
    .fetch_one(&f.broker.state().pool)
    .await
    .unwrap();
    assert_eq!(live, 0, "{way:?}");
    assert_eq!(f.status(&earlier).await, "revoked", "{way:?}");
    let entries = f.broker.audit_events("proxy_operation").await;
    let id = json!(operation(&earlier["operation_b64"]).scope().operation);
    let ended: Vec<_> = entries
        .iter()
        .filter(|e| !e["by"].is_null() && e["generation"] == json!(f.generation))
        .collect();
    assert_eq!(ended.len(), 1, "{way:?}: {ended:?}");
    assert_eq!(ended[0]["operation"], id, "{way:?}");
    assert_eq!(ended[0]["outcome"], "revoked", "{way:?}");
    assert_eq!(ended[0]["by"], "automatic approval rule stopped", "{way:?}");

    let until = Answer::Allowed { until: Some(end) };
    assert_eq!(check(f, &access, HOUR).await, until, "{way:?}");
    assert_eq!(asked(f, "create", &body).await, "approved", "{way:?}");
}

/// What the review of a rule without an end sends for the request behind `token`.
fn always_input(token: &str) -> Value {
    json!({"approval":{"token":token,"window":"1h"},"rule":{"agent":"launcher",
        "repositories":[],"cap":"1h","extras":null,"expires_at":null,"replace":null}})
}

#[tokio::test]
async fn always_approving_one_permission_saves_a_rule_without_an_end() {
    let f = Box::pin(Fixture::new()).await;
    let access = listing(&f).await;
    // The page offers a rule only once there is a passkey to sign it with.
    f.broker.enroll_soft_passkey().await;
    let (id, token) = waiting(&f, &access).await;
    let page = f.broker.get(&format!("/approve/{token}")).await.body;
    assert!(page.contains("Always approve…"), "{page}");
    let path = format!("/approve/{token}/automatic");
    let review = save(&f, &path, &always_input(&token)).await.body;
    assert!(review.contains("list the jobs"), "{review}");

    assert_eq!(status(&f, &id).await, json!({"status":"allowed"}));
    assert_eq!((count(&f, GRANTS).await, count(&f, RULES).await), (0, 1));
    let approvals = f.broker.audit_events("permission_approved").await;
    let rules = f.broker.audit_events("automatic_rule_enabled").await;
    assert_eq!((approvals.len(), rules.len()), (1, 1));
    assert_eq!(approvals[0]["id"], json!(id));
    assert_eq!(approvals[0].get("until"), None);
    for same in ["rule_id", "revision", "passkey_id"] {
        assert_eq!(approvals[0][same], rules[0][same], "{same}");
    }

    f.broker.clock.advance(30 * 86_400);
    let allowed = Answer::Allowed { until: None };
    assert_eq!(check(&f, &access, HOUR).await, allowed);
}

/// The passkey for a rule without an end signs the terms that its review showed.
#[tokio::test]
async fn changed_terms_save_no_rule_without_an_end() {
    let f = Box::pin(Fixture::new()).await;
    let mut auth = f.broker.enroll_soft_passkey().await;
    let (id, token) = waiting(&f, &listing(&f).await).await;
    let input = always_input(&token);
    let path = format!("/approve/{token}/automatic");
    let review = f.broker.get(&path).await.body;
    let digest = review.split_once("data-digest=\"").unwrap().1;
    let digest = digest.split_once('"').unwrap().0;
    let begin = async |input: &Value, digest: &str| {
        let body = json!({"input":input,"digest":digest});
        f.broker.post_json("/automatic/begin", &body).await
    };
    let mut other = input.clone();
    other["rule"]["expires_at"] = json!(f.broker.clock.now() + HOUR);
    for (input, digest) in [(&input, "0".repeat(64)), (&other, digest.to_owned())] {
        let refused = begin(input, &digest).await;
        assert!(refused.status.is_client_error(), "{}", refused.body);
    }

    let started = begin(&input, digest).await;
    let (ceremony, credential) = TestBroker::sign(&mut auth, &started);
    replace_policy(&f.broker.state().pool).await;
    let finish = json!({"input":input,"ceremony":ceremony,"credential":credential});
    let refused = f.broker.post_json("/automatic/finish", &finish).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(count(&f, RULES).await, 0);
    let approvals = f.broker.audit_events("permission_approved").await;
    assert_eq!(approvals.len(), 0);
    assert_eq!(status(&f, &id).await["status"], "pending");
}

/// The approval of a permission is nothing without the rule that it saved.
#[tokio::test]
async fn an_approved_permission_that_lost_its_rule_is_damaged() {
    const UNREADABLE: &str = "cannot be read from the database";
    // Of one agent, as each row of the table damages what another one has.
    let rows = [
        "DELETE FROM automatic_decisions WHERE request_id",
        "DELETE FROM automatic_rules WHERE id",
        "DELETE FROM automatic_rule_versions WHERE rule_id",
        "UPDATE automatic_decisions SET operation = 'planted' WHERE request_id",
        "UPDATE automatic_decisions SET grant_id = 'planted' WHERE request_id",
    ];
    let launches = Fixture::several(rows.len()).await;
    join_all(launches.iter().zip(rows).map(async |(f, lost)| {
        let (id, token) = waiting(f, &listing(f).await).await;
        let past = history(f).await;
        assert!(past.contains("list the jobs"), "{lost}: {past}");
        assert!(!past.contains(UNREADABLE), "{lost}: {past}");
        f.approve_for(&token, Window::H1).await;
        let past = history(f).await;
        assert!(!past.contains(UNREADABLE), "{lost}: {past}");

        // Whatever damages a database keeps to no foreign key.
        let agent = &f.agent;
        let damage = format!(
            "SET session_replication_role = replica;
             {lost} IN (SELECT id FROM requests WHERE agent = '{agent}'
                        UNION SELECT id FROM automatic_rules WHERE agent = '{agent}');
             SET session_replication_role = origin"
        );
        sqlx::raw_sql(sqlx::AssertSqlSafe(damage))
            .execute(&f.broker.state().pool)
            .await
            .unwrap();
        for outcome in ["", "approved"] {
            let path = format!("/history?agent={agent}&outcome={outcome}");
            let past = f.broker.get(&path).await.body;
            assert_eq!(past.matches(UNREADABLE).count(), 1, "{lost} {path}: {past}");
        }
        let told = f.api("GET", &format!("/v1/requests/{id}")).await;
        assert!(told.status.is_server_error(), "{lost}: {}", told.body);
    }))
    .await;
}

/// Whoever approves these would believe that the agent can now do something.
#[tokio::test]
async fn what_no_call_can_need_never_rings() {
    let f = Fixture::new().await;
    let other = |method: &str, path: &str| {
        let action = json!({"nomad":{"unclassified":{"method":method,"path":path}}});
        (action, None)
    };
    let known = |action: &str, resource: &str| (json!({"nomad":action}), Some(json!(resource)));
    for (action, resource) in [
        other("GET", "/"),
        other("GET", "/v1/"),
        other("GET", "/ui/jobs"),
        known("stop_job", ".."),
        known("plan_job", "."),
    ] {
        let mut access = changed(&listing(&f).await, "action", action);
        if let Some(resource) = resource {
            access["resource"] = resource;
        }
        let refused = ask(&f, &access).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{access}");
    }
    assert_eq!(f.broker.capture.rung().len(), 0);
}
