//! Deciding several permissions of a set on one page, with one passkey.

use crate::common::quiet;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use serde_json::{Value, json};
use url::Url;
use warden_broker::testkit::{
    CapturingNotifier, FakeBackend, SoftAuthenticator, TEST_ORIGIN, TEST_OWNER, TestBroker,
    TestResponse,
};
use warden_broker_proto::{Id, Window};

mod at_finish;
mod damaged;
mod pending;
mod races;

/// A set of three that waits: SSH and two paths of one API secret.
struct Set {
    broker: TestBroker,
    auth: SoftAuthenticator,
    agent: String,
    key: String,
    token: String,
    ids: Vec<String>,
    /// What there was before this set was asked for.
    before: Decided,
}

/// How many grants, rules and entries of an approval there are.
#[derive(Debug, Default, PartialEq)]
struct Decided {
    grants: i64,
    rules: i64,
    approvals: usize,
}

impl Decided {
    async fn on(broker: &TestBroker) -> Self {
        let query = "SELECT (SELECT count(*) FROM grants), (SELECT count(*) FROM automatic_rules)";
        let pool = &broker.state().pool;
        let (grants, rules) = sqlx::query_as(query).fetch_one(pool).await.unwrap();
        let approvals = broker.audit_events("approved").await.len();
        Self {
            grants,
            rules,
            approvals,
        }
    }
}

fn needs(slot: usize) -> Vec<Value> {
    let need = |access: Value| json!({"access": access, "secs": 900});
    let ssh = TestBroker::pi_request("nightly run", Window::M15).access;
    let api = |path: usize| {
        let mut access = json!(TestBroker::api_request("github", "x", Window::M15).access);
        access["path_prefix"] = json!(format!("/repos/{path}"));
        access
    };
    vec![need(json!(ssh)), need(api(slot)), need(api(slot + 1))]
}

/// Ask for `needs` as the agent with `key`: the ids of the requests and the token of the set.
async fn ask(broker: &TestBroker, key: &str, needs: Vec<Value>) -> (Vec<String>, String) {
    let body = json!({"goal": "nightly run", "needs": needs});
    let asked = broker
        .api_post_json(key, "/v1/permissions/request", &body)
        .await;
    assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.body);
    let ids = asked.json()["results"].as_array().unwrap().clone();
    let ids = ids.iter().map(|one| one["id"].as_str().unwrap().to_owned());
    (
        ids.collect(),
        CapturingNotifier::token(&broker.capture.next().await),
    )
}

impl Set {
    async fn waiting() -> Self {
        let broker = TestBroker::new().await;
        let secret = FakeBackend::example_api_secret();
        broker.backend.set_api_secret(secret, "not-a-real-secret");
        let key = broker.add_agent("bot").await;
        let auth = broker.enroll_soft_passkey().await;
        let (ids, token) = ask(&broker, &key, needs(1)).await;
        Self {
            broker,
            auth,
            agent: "bot".to_owned(),
            key,
            token,
            ids,
            before: Decided::default(),
        }
    }

    /// A set that another agent of the same broker asks for. Nothing of the first is decided.
    async fn by_another(self, agent: &str) -> Self {
        let before = Decided::on(&self.broker).await;
        let key = self.broker.add_agent(agent).await;
        let (ids, token) = ask(&self.broker, &key, needs(1)).await;
        Self {
            agent: agent.to_owned(),
            before,
            key,
            token,
            ids,
            ..self
        }
    }

    async fn page(&self) -> TestResponse {
        self.broker.get(&format!("/sets/{}", self.token)).await
    }

    /// What the page's script would send for `choices`, one for each card, in order. The rule
    /// of an "always" is filled in from the page.
    async fn entries(&self, choices: &[Value]) -> Vec<Value> {
        self.broker.set_entries(&self.token, choices).await
    }

    async fn post(&self, step: &str, body: &Value) -> TestResponse {
        let path = format!("/sets/{}/{step}", self.token);
        self.broker.post_json(&path, body).await
    }

    async fn begin(&self, entries: &[Value]) -> TestResponse {
        self.post("begin", &json!({"entries": entries})).await
    }

    /// Sign the challenge of `begin`: the body of `finish`.
    fn signed(&mut self, begin: &TestResponse) -> Value {
        let (ceremony, credential) = TestBroker::sign(&mut self.auth, begin);
        json!({"ceremony": ceremony, "credential": credential})
    }

    /// The status of each request.
    async fn statuses(&self) -> Vec<String> {
        let mut statuses = Vec::new();
        for id in &self.ids {
            let path = format!("/v1/requests/{id}");
            let status = self.broker.api_get(&self.key, &path).await;
            statuses.push(status.json()["status"].as_str().unwrap().to_owned());
        }
        statuses
    }

    async fn count(&self, query: &'static str) -> i64 {
        let pool = &self.broker.state().pool;
        sqlx::query_scalar(query).fetch_one(pool).await.unwrap()
    }

    /// Nothing was approved, and the requests are as `statuses` says.
    async fn assert_nothing_approved(&self, statuses: &[&str]) {
        assert_eq!(self.statuses().await, statuses);
        assert_eq!(Decided::on(&self.broker).await, self.before);
    }
}

fn approve(window: &str) -> Value {
    json!({"approve": {"window": window}})
}

fn always(window: &str) -> Value {
    json!({"always": {"window": window}})
}

fn leave_out() -> Value {
    json!("leave_out")
}

const PENDING: [&str; 3] = ["pending"; 3];

#[tokio::test]
async fn approves_only_the_chosen() {
    let mut set = Set::waiting().await;
    let entries = set
        .entries(&[approve("30m"), leave_out(), always("1h")])
        .await;
    let begin = set.begin(&entries).await;
    let signed = set.signed(&begin);
    let done = set.post("finish", &signed).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);

    assert_eq!(set.statuses().await, ["approved", "denied", "approved"]);
    let mut windows = Vec::new();
    for entry in set.broker.audit_events("approved").await {
        windows.push((entry["id"].clone(), entry["window_secs"].clone()));
    }
    assert_eq!(
        windows,
        [
            (json!(set.ids[0]), json!(1800)),
            (json!(set.ids[2]), json!(3600))
        ]
    );
    let denied = set.broker.audit_events("denied").await;
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0]["id"], json!(set.ids[1]));

    // The rule is for the third alone, with the duration chosen for it.
    let rules = set.broker.audit_events("automatic_rule_enabled").await;
    assert_eq!(rules.len(), 1);
    let scope: Value = serde_json::from_str(rules[0]["scope"].as_str().unwrap()).unwrap();
    assert_eq!(scope["cap"], json!("1h"));
    assert!(scope.to_string().contains("/repos/2"), "{scope}");
    assert_eq!(set.page().await.status, StatusCode::NOT_FOUND);
}

/// The owner signed for the destinations on the page. The secret of the two API permissions
/// now leads elsewhere, and the SSH one, which did not change, is not approved either. So it is
/// for a page that was open before the change, and for one the owner had left out.
#[tokio::test]
async fn a_changed_destination_refuses_the_whole_set() {
    let mut set = Set::waiting().await;
    let entries = set
        .entries(&[approve("15m"), leave_out(), leave_out()])
        .await;
    let begin = set.begin(&entries).await;
    let signed = set.signed(&begin);
    let mut moved = FakeBackend::example_api_secret();
    moved.origin = Url::parse("https://other.example.com").unwrap().origin();
    set.broker
        .backend
        .set_api_secret(moved, "not-a-real-secret");

    for refused in [set.post("finish", &signed).await, set.begin(&entries).await] {
        assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
        // The page loads itself again before it says this.
        assert_eq!(
            refused.json()["error"],
            "What this page showed has changed, so nothing was approved. This is how it is now."
        );
        assert_eq!(refused.header("warden-request"), set.ids[1]);
    }
    set.assert_nothing_approved(&PENDING).await;
}

/// The owner signed for the requests as they were, those they left out included.
#[tokio::test]
async fn a_request_changed_during_the_ceremony_refuses_the_whole_set() {
    let mut set = Set::waiting().await;
    let entries = set
        .entries(&[approve("15m"), leave_out(), leave_out()])
        .await;
    let begin = set.begin(&entries).await;
    let signed = set.signed(&begin);
    sqlx::query("UPDATE requests SET fingerprint = '0000-0000-0000' WHERE id = $1")
        .bind(&set.ids[1])
        .execute(&set.broker.state().pool)
        .await
        .unwrap();
    let refused = set.post("finish", &signed).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert!(!refused.body.contains("reload"), "{}", refused.body);
    set.assert_nothing_approved(&PENDING).await;
}

/// The list must be the whole set in its order, and the rule the one shown. What is chosen is
/// fixed when the ceremony begins: `finish` takes no other choice from the browser.
#[tokio::test]
async fn a_tampered_decision_is_refused() {
    let mut set = quiet(Set::waiting()).await;
    let (_, other) = ask(&set.broker, &set.key, needs(7)).await;
    let good = set
        .entries(&[approve("15m"), leave_out(), always("15m")])
        .await;
    let changed = |change: &dyn Fn(&mut Vec<Value>)| {
        let mut entries = good.clone();
        change(&mut entries);
        entries
    };
    for (why, entries) in [
        ("one missing", changed(&|e| drop(e.pop()))),
        ("one twice", changed(&|e| e[1] = e[0].clone())),
        ("another order", changed(&|e| e.swap(0, 2))),
        ("one more", changed(&|e| e.push(e[0].clone()))),
        (
            "a foreign request",
            changed(&|e| e[1]["id"] = json!(Id::random())),
        ),
        (
            "the target of another",
            changed(&|e| e[0]["target"] = e[1]["target"].clone()),
        ),
        ("no target", changed(&|e| e[0]["target"] = Value::Null)),
        (
            "another rule",
            changed(&|e| e[2]["choice"]["always"]["rule"] = json!("0".repeat(64))),
        ),
        (
            "no duration",
            changed(&|e| e[0]["choice"] = json!({"approve": {}})),
        ),
        ("too long", changed(&|e| e[0]["choice"] = approve("366d"))),
        (
            "nothing chosen",
            changed(&|e| {
                e[0]["choice"] = leave_out();
                e[2]["choice"] = leave_out();
            }),
        ),
    ] {
        let refused = set.begin(&entries).await;
        assert!(refused.status.is_client_error(), "{why}: {}", refused.body);
    }

    let begin = set.begin(&good).await;
    let mut signed = set.signed(&begin);
    signed["entries"] = json!(changed(&|e| e[1]["choice"] = approve("1d")));
    let refused = set.post("finish", &signed).await;
    assert!(refused.status.is_client_error(), "{}", refused.body);

    // A passkey prompt of this set approves nothing on the link of another.
    let begin = set.begin(&good).await;
    let signed = set.signed(&begin);
    let path = format!("/sets/{other}/finish");
    let refused = set.broker.post_json(&path, &signed).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    set.assert_nothing_approved(&PENDING).await;
}

/// The page has a duration for each, so the refusal says which one is too long, and the most
/// that can be chosen for it.
#[tokio::test]
async fn a_duration_over_the_maximum_of_the_provider_names_the_permission() {
    let set = Set::waiting().await;
    let mut limited = FakeBackend::example_api_secret();
    limited.provider_max = Some(Window::H1);
    set.broker
        .backend
        .set_api_secret(limited, "not-a-real-secret");
    let entries = set
        .entries(&[approve("2h"), approve("15m"), approve("2h")])
        .await;
    let refused = set.begin(&entries).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    let error = refused.json()["error"].as_str().unwrap().to_owned();
    assert!(error.contains("15m at most"), "{error}");
    assert_eq!(refused.header("warden-request"), set.ids[2]);
    set.assert_nothing_approved(&PENDING).await;
}

/// A refusal says which request it is about by its ID, as the page numbers its cards and keeps
/// one that ended: a number worked out from what still waits would be that of another card.
#[tokio::test]
async fn a_refusal_names_its_permission_also_after_another_ended() {
    let mut set = Set::waiting().await;
    let denied = set.on_pending(&set.ids[0], "deny").await;
    assert_eq!(denied.status, StatusCode::OK, "{}", denied.body);
    let entries = set.entries(&[approve("15m"), always("15m")]).await;
    let begin = set.begin(&entries).await;
    let signed = set.signed(&begin);

    let mut rule = entries.clone();
    rule[1]["choice"]["always"]["rule"] = json!("0".repeat(64));
    let mut target = entries;
    target[0]["target"] = Value::Null;
    for (entries, at) in [(rule, 2), (target, 1)] {
        let refused = set.begin(&entries).await;
        assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
        assert_eq!(refused.header("warden-request"), set.ids[at]);
    }

    // Since the passkey prompt, the last one names a secret that does not exist.
    let gone = "UPDATE requests SET body = replace(body, '\"github\"', '\"gone\"') WHERE id = $1";
    sqlx::query(gone)
        .bind(&set.ids[2])
        .execute(&set.broker.state().pool)
        .await
        .unwrap();
    let refused = set.post("finish", &signed).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(refused.header("warden-request"), set.ids[2]);
    set.assert_nothing_approved(&["denied", "pending", "pending"])
        .await;
}

/// Alone, a request has all the options of its own page. The page of its set and Pending both
/// lead there, and the set is then decided without it.
#[tokio::test]
async fn one_of_a_set_can_be_opened_and_decided_alone() {
    let mut set = Set::waiting().await;
    let pending = set.broker.get("/pending").await;
    let page = set.page().await;
    for id in &set.ids {
        let control = format!("data-open=\"{id}\"");
        assert_eq!(pending.body.matches(&control).count(), 1, "{control}");
        assert_eq!(page.body.matches(&control).count(), 1, "{control}");
    }

    let opened = set.on_pending(&set.ids[1], "open").await;
    let link = opened.json()["link"].as_str().unwrap().to_owned();
    let (_, token) = link.rsplit_once("/approve/").unwrap();
    let alone = set.broker.get(&format!("/approve/{token}")).await;
    assert!(alone.body.contains("Always approve"), "{}", alone.body);
    let done = set
        .broker
        .approve_with(&mut set.auth, token, Window::M15)
        .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let live = set.live(&set.ids.join(",")).await;
    assert_eq!(live["ended"][0]["title"], "Approved", "{live}");

    let entries = set.entries(&[approve("15m"), leave_out()]).await;
    let begin = set.begin(&entries).await;
    let signed = set.signed(&begin);
    let done = set.post("finish", &signed).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(set.statuses().await, ["approved", "approved", "denied"]);
}

/// The page had not heard yet that some were decided alone, and sends them too. It is told
/// which, as it knows best how it called them.
#[tokio::test]
async fn a_refusal_names_each_that_was_decided_alone_meanwhile() {
    let mut set = Set::waiting().await;
    let entries = set
        .entries(&[approve("15m"), approve("15m"), approve("15m")])
        .await;
    let begin = set.begin(&entries).await;
    let signed = set.signed(&begin);
    let denied = set.on_pending(&set.ids[1], "deny").await;
    assert_eq!(denied.status, StatusCode::OK, "{}", denied.body);
    for refused in [set.post("finish", &signed).await, set.begin(&entries).await] {
        assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
        assert_eq!(refused.header("warden-request"), set.ids[1]);
        assert_eq!(
            refused.json()["error"],
            "It ended or was decided meanwhile, so nothing was approved. This is what still waits."
        );
    }

    let denied = set.on_pending(&set.ids[0], "deny").await;
    assert_eq!(denied.status, StatusCode::OK, "{}", denied.body);
    let refused = set.begin(&entries).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    assert_eq!(
        refused.header("warden-request"),
        format!("{},{}", set.ids[0], set.ids[1])
    );
    assert_eq!(
        refused.json()["error"],
        "They ended or were decided meanwhile, so nothing was approved. This is what still waits."
    );
    set.assert_nothing_approved(&["denied", "denied", "pending"])
        .await;
}

/// Which requests ended is for the owner on the page of their set. Another login or an agent
/// gets nothing, and the link of one set tells nothing about the requests of another.
#[tokio::test]
async fn a_refusal_tells_nobody_else_which_requests_ended() {
    let set = Set::waiting().await;
    let entries = set
        .entries(&[approve("15m"), approve("15m"), approve("15m")])
        .await;
    let (_, other) = ask(&set.broker, &set.key, needs(7)).await;
    let denied = set.on_pending(&set.ids[1], "deny").await;
    assert_eq!(denied.status, StatusCode::OK, "{}", denied.body);

    let begin = |token: &str| {
        Request::post(format!("/sets/{token}/begin"))
            .header("Origin", TEST_ORIGIN)
            .header("Content-Type", "application/json")
    };
    let body = json!({"entries": entries}).to_string();
    let bearer = format!("Bearer {}", set.key);
    for (who, request, status) in [
        (
            "another login",
            begin(&set.token).header("Tailscale-User-Login", "mallory@example.com"),
            StatusCode::FORBIDDEN,
        ),
        (
            "the agent",
            begin(&set.token).header("Authorization", bearer),
            StatusCode::FORBIDDEN,
        ),
        (
            "the owner on the link of another set",
            begin(&other).header("Tailscale-User-Login", TEST_OWNER),
            StatusCode::CONFLICT,
        ),
    ] {
        let request = request.body(Body::from(body.clone())).unwrap();
        let refused = set.broker.send(request).await;
        assert_eq!(refused.status, status, "{who}: {}", refused.body);
        assert!(!refused.headers.contains_key("warden-request"), "{who}");
        for id in &set.ids {
            assert!(!refused.body.contains(id), "{who}: {}", refused.body);
        }
    }
    let told = set.begin(&entries).await;
    assert_eq!(told.header("warden-request"), set.ids[1]);
}

/// One of the set ends after the owner's passkey prompt began: nothing is approved, and the
/// page then shows the others, which can still be decided.
#[tokio::test]
async fn a_member_that_ends_meanwhile_refuses_the_decision() {
    let mut set = quiet(Set::waiting()).await;
    for (n, (how, status)) in [("cancel", "cancelled"), ("deny", "denied")]
        .into_iter()
        .enumerate()
    {
        if n > 0 {
            set = set.by_another("bot-2").await;
        }
        let entries = set
            .entries(&[approve("15m"), approve("15m"), leave_out()])
            .await;
        let begin = set.begin(&entries).await;
        let signed = set.signed(&begin);
        let last = &set.ids[2];
        let ended = if how == "cancel" {
            let path = format!("/v1/requests/{last}/cancel");
            set.broker.api_post(&set.key, &path).await
        } else {
            let path = format!("/pending/{last}/deny");
            set.broker.post_json(&path, &json!({})).await
        };
        assert!(ended.status.is_success(), "{how}: {}", ended.body);

        let refused = set.post("finish", &signed).await;
        assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
        set.assert_nothing_approved(&["pending", "pending", status])
            .await;

        let entries = set.entries(&[approve("15m"), leave_out()]).await;
        let begin = set.begin(&entries).await;
        let signed = set.signed(&begin);
        let done = set.post("finish", &signed).await;
        assert_eq!(done.status, StatusCode::OK, "{how}: {}", done.body);
        assert_eq!(set.statuses().await, ["approved", "denied", status]);
    }
}

#[tokio::test]
async fn denying_ends_all_and_a_later_passkey_does_nothing() {
    let mut set = Set::waiting().await;
    let entries = set
        .entries(&[approve("15m"), leave_out(), leave_out()])
        .await;
    let begin = set.begin(&entries).await;
    let signed = set.signed(&begin);
    let denied = set.post("deny", &json!({})).await;
    assert_eq!(denied.status, StatusCode::OK, "{}", denied.body);
    assert_eq!(set.broker.audit_events("denied").await.len(), 3);

    let refused = set.post("finish", &signed).await;
    assert_eq!(refused.status, StatusCode::CONFLICT, "{}", refused.body);
    let again = set.post("deny", &json!({})).await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.body);
    set.assert_nothing_approved(&["denied"; 3]).await;
}
