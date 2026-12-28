//! A call through the launcher is an ordinary request until the owner approves it, and is sent
//! at most once from then on.

use std::fmt::Write as _;
use std::time::Duration;

use base64::Engine as _;
use warden_broker_proto::Id;

use super::recorded::signed;
use super::{Fixture, STANDARD, Scripted, StatusCode, Value, json, request};

/// Where the call of [`request`] goes.
pub(super) const PATH: &str = "/v1/jobs?namespace=build&region=west";

/// Have the fixture's Nomad answer the call of [`request`].
pub(super) fn answer(f: &Fixture) {
    f.upstream.script_route(
        "/v1/acl/login",
        Scripted::with_body(200, f.token().to_string()),
    );
    f.upstream.script_route(
        PATH,
        Scripted::with_body(200, "[]").header("x-nomad-index", "42"),
    );
}

/// The owner would approve a URL that warden cannot send.
#[tokio::test]
async fn a_url_that_would_be_changed_on_the_way_is_refused_with_the_reason() {
    const ESCAPED: &str = "/v1/jobs?filter=Name==%27web%27";
    const ID: &str = "11111111-1111-4111-8111-111111111111";
    let f = Fixture::new().await;
    let exec = format!(
        "/v1/client/allocation/{ID}/exec?task=app&tty=false&command=[%22echo%22,%22it's%22]&stdin=true"
    );
    for (transport, path) in [
        ("http", "/v1/jobs?filter=Name=='web'"),
        ("http", "/v1/job/a{b}"),
        ("http", "/v1/job/a^b"),
        ("http", "/v1/job/a\"b"),
        ("http", "/v1/x/../jobs"),
        ("http", "/v1/%2e/jobs"),
        ("web_socket", &exec),
    ] {
        let mut raw = request();
        raw["transport"] = json!(transport);
        raw["path_and_query"] = json!(path);
        let proposal = json!({"generation":f.generation,"request":raw});
        let refused = f.post("create", &proposal).await;
        assert_eq!(refused.status, StatusCode::FORBIDDEN, "{path}");
        let said = "cannot send this URL exactly as it is written";
        assert!(refused.body.contains(said), "{path}: {}", refused.body);
    }
    assert_eq!(stored(&f).await, (vec![], vec![]));
    assert_eq!(f.broker.capture.rung().len(), 0);
    assert!(f.upstream.received().is_empty());

    let login = Scripted::with_body(200, f.token().to_string());
    f.upstream.script_route("/v1/acl/login", login);
    let jobs = Scripted::with_body(200, "[]").header("x-nomad-index", "42");
    f.upstream.script_route(ESCAPED, jobs);
    let mut raw = request();
    raw["path_and_query"] = json!(ESCAPED);
    let (reference, url, _) = f.propose_request(&raw).await;
    f.approve(&url).await;
    let call = json!({"operation_b64":reference["operation_b64"],"request":raw});
    let sent = f.post("use", &call).await;
    assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
    let received = f.upstream.received();
    assert!(received.iter().any(|call| call.path_and_query == ESCAPED));
}

/// The state of each request and of each row in the ledger.
async fn stored(f: &Fixture) -> (Vec<String>, Vec<String>) {
    let pool = &f.broker.state().pool;
    let requests = sqlx::query_scalar("SELECT status FROM requests ORDER BY rowid");
    let ledger = sqlx::query_scalar("SELECT phase FROM proxy_operations ORDER BY changed");
    (
        requests.fetch_all(pool).await.unwrap(),
        ledger.fetch_all(pool).await.unwrap(),
    )
}

/// Every row of every table of the broker, as text.
pub(super) async fn dump(f: &Fixture) -> String {
    let pool = &f.broker.state().pool;
    let tables: Vec<String> = sqlx::query_scalar(
        "SELECT table_name::text FROM information_schema.tables
     WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    assert!(tables.iter().any(|table| table == "proxy_operations"));
    let mut all = String::new();
    for table in tables {
        let rows = format!("SELECT t::text FROM \"{table}\" t");
        let rows: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(rows))
            .fetch_all(pool)
            .await
            .unwrap();
        writeln!(all, "{table}: {}", rows.join("\n")).unwrap();
    }
    all
}

/// Two calls of `nomad job run` have the same method and path. The name of the job is all that
/// is kept of their bodies.
#[tokio::test]
async fn a_registration_is_listed_with_its_job_and_nothing_else_of_its_body() {
    let f = Fixture::new().await;
    for (id, before) in [("web", None), ("db", Some("web"))] {
        let mut run = request();
        run["method"] = json!("PUT");
        run["path_and_query"] = json!("/v1/jobs");
        let job = json!({"Job":{"ID":id,"Name":"marker-in-body","Meta":{"marker-in-key":"x"}}});
        run["body_b64"] = json!(STANDARD.encode(job.to_string()));
        let (_, url, _) = f.propose_request(&run).await;
        let said = |id: &str| format!("Deploy a version of job <bdi>{id}</bdi>");
        let shows = async |path: &str, is_listed: bool| {
            let page = f.broker.get(path).await.body;
            assert!(page.contains(&said(id)), "{path}: {page}");
            assert!(!page.contains("marker-in-"), "{path}: {page}");
            if let Some(before) = before {
                assert_eq!(page.contains(&said(before)), is_listed, "{path}: {page}");
            }
        };
        shows("/pending", false).await;
        let listed = f.api("GET", "/v1/requests?operations=true").await.json();
        assert_eq!(listed[0]["access"]["job"], json!(id), "{listed}");
        f.approve(&url).await;
        shows("/grants", true).await;
        shows("/history", true).await;
    }
    let stored = dump(&f).await;
    let told = format!("{:?}", f.broker.capture.rung());
    for id in ["web", "db"] {
        let said = format!("to deploy a version of job {id}: PUT /v1/jobs");
        // The audit log has it too.
        assert!(stored.contains(&format!("{said} once")), "{stored}");
        assert!(told.contains(&said), "{told}");
    }
    assert!(!stored.contains("marker-in-"), "{stored}");
    assert!(!told.contains("marker-in-"), "{told}");
}

#[tokio::test]
async fn stores_nothing_of_the_call_but_the_name_of_its_job() {
    const QUERY: &str = "marker-in-query";
    const HEADER: &str = "marker-in-header";
    const BODY: &str = "marker-in-body";
    let f = Fixture::new().await;
    let mut read = request();
    read["path_and_query"] = json!(format!("/v1/jobs?prefix={QUERY}"));
    read["headers"] = json!([["accept", "Ki8q"], ["user-agent", STANDARD.encode(HEADER)]]);
    let mut plan = request();
    plan["method"] = json!("PUT");
    plan["path_and_query"] = json!("/v1/job/demo/plan");
    let job = json!({"Job":{"ID":"demo","Name":BODY},"Diff":true});
    plan["body_b64"] = json!(STANDARD.encode(job.to_string()));
    let mut search = request();
    search["path_and_query"] = json!(format!("/v1/jobs?filter={QUERY}"));
    let mut purge = request();
    purge["method"] = json!("DELETE");
    purge["path_and_query"] = json!("/v1/job/demo?purge=true&global=true");
    // One that warden does not know.
    let mut unknown = request();
    unknown["path_and_query"] = json!(format!("/v1/job/demo?{QUERY}=1"));

    let mut pages = String::new();
    for raw in [read, plan, search, purge, unknown] {
        let (_, url, _) = f.propose_request(&raw).await;
        pages.push_str(&f.broker.get(&url).await.body);
        let lists = async || {
            for list in ["/pending", "/grants", "/history"] {
                let page = f.broker.get(list).await.body;
                assert!(!page.contains("marker-in-"), "{list}: {page}");
                assert!(!page.contains("purge=true"), "{list}: {page}");
            }
        };
        lists().await;
        f.approve(&url).await;
        lists().await;
    }
    let stored = dump(&f).await;
    let told = format!("{:?}", f.broker.capture.rung());
    for marker in [QUERY, HEADER, BODY] {
        // The owner reviews all of it.
        assert!(pages.contains(marker), "{marker}");
        let hex: String = marker.bytes().fold(String::new(), |mut hex, byte| {
            write!(hex, "{byte:02x}").unwrap();
            hex
        });
        for form in [marker, &hex, &STANDARD.encode(marker)] {
            assert!(!stored.contains(form), "{form} in {stored}");
            assert!(!told.contains(form), "{form} in {told}");
        }
    }
}

/// What can end a request while its owner approves it.
#[derive(Debug, Clone, Copy)]
enum Rival {
    Close,
    Deny,
    /// Its time is over, and the broker has not swept it up yet.
    Deadline,
    Expiry,
    Unheard,
    Cancel,
    Abandon,
}

/// A call that waits, with the signed answer that approves it.
struct Waiting {
    f: Fixture,
    reference: Value,
    url: String,
    finish: Value,
}

impl Waiting {
    async fn against(rival: Rival) -> Self {
        let f = Fixture::new().await;
        let (reference, url, digest) = f.propose().await;
        if matches!(rival, Rival::Deadline | Rival::Expiry) {
            // Its last minute, in which neither the lease nor the signed answer ends.
            f.wait(25).await;
            f.broker.clock.advance(240);
        }
        let finish = signed(&f, &url, &digest).await;
        if matches!(rival, Rival::Unheard) {
            let id = Id::try_from(f.pending().await.remove(0)).unwrap();
            let requests = &f.broker.state().requests;
            drop(requests.listen(&id).await);
        }
        Self {
            f,
            reference,
            url,
            finish,
        }
    }

    async fn approve(&self) -> StatusCode {
        let path = format!("{}/finish", self.url);
        self.f.broker.post_json(&path, &self.finish).await.status
    }

    async fn end(&self, rival: Rival) {
        let f = &self.f;
        let requests = &f.broker.state().requests;
        match rival {
            Rival::Close => {
                let closed = f.post("close", &json!({"generation":f.generation})).await;
                assert!(closed.status.is_success(), "{}", closed.body);
            }
            Rival::Deny => {
                let path = format!("{}/deny", self.url);
                drop(f.broker.post_json(&path, &json!({})).await);
            }
            Rival::Deadline => f.broker.clock.advance(60),
            Rival::Expiry => {
                f.broker.clock.advance(60);
                requests.sweep_expired().await.unwrap();
            }
            Rival::Unheard => {
                let at_once = requests.clone().with_unheard_after(Duration::ZERO);
                at_once.cancel_unheard().await.unwrap();
            }
            Rival::Cancel => {
                let id = sqlx::query_scalar::<_, String>("SELECT id FROM requests")
                    .fetch_one(&f.broker.state().pool)
                    .await
                    .unwrap();
                drop(f.api("POST", &format!("/v1/requests/{id}/cancel")).await);
            }
            Rival::Abandon => {
                let ended = f.post("abandon", &self.reference).await;
                assert_eq!(ended.status, StatusCode::OK, "{}", ended.body);
                let cause = &ended.json()["ended"]["by"];
                assert_eq!(cause, "caller timeout", "{}", ended.body);
            }
        }
    }

    /// Whether the agent could still have the call sent.
    async fn is_usable(&self) -> bool {
        answer(&self.f);
        let send = json!({"operation_b64":self.reference["operation_b64"],"request":request()});
        self.f.post("use", &send).await.status == StatusCode::OK
    }
}

const RIVALS: [Rival; 7] = [
    Rival::Close,
    Rival::Deny,
    Rival::Deadline,
    Rival::Expiry,
    Rival::Unheard,
    Rival::Cancel,
    Rival::Abandon,
];

#[tokio::test]
async fn one_decision_wins() {
    for rival in RIVALS {
        // It ended first.
        let w = Waiting::against(rival).await;
        w.end(rival).await;
        assert!(!w.approve().await.is_success(), "{rival:?}");
        let (requests, ledger) = stored(&w.f).await;
        assert_ne!(requests, ["approved"], "{rival:?}");
        if matches!(rival, Rival::Expiry) {
            assert_eq!(requests, ["expired"]);
        }
        assert!(ledger.is_empty(), "{rival:?}: {ledger:?}");
        assert!(!w.is_usable().await, "{rival:?}");

        // Both at once.
        let w = Waiting::against(rival).await;
        let (approved, ()) = tokio::join!(w.approve(), w.end(rival));
        let (requests, ledger) = stored(&w.f).await;
        assert_eq!(
            approved.is_success(),
            requests == ["approved"],
            "{rival:?}: {approved} {requests:?}"
        );
        assert_eq!(
            ledger.len(),
            usize::from(approved.is_success()),
            "{rival:?}: {ledger:?}"
        );
        if matches!(rival, Rival::Close | Rival::Abandon) {
            assert!(!w.is_usable().await, "{rival:?}: the call was sent");
        }
    }
}

#[tokio::test]
async fn closing_a_launch_after_the_approval_revokes_it() {
    let w = Waiting::against(Rival::Close).await;
    assert!(w.approve().await.is_success());
    w.end(Rival::Close).await;
    let (requests, ledger) = stored(&w.f).await;
    assert_eq!(
        (requests, ledger),
        (vec!["approved".into()], vec!["revoked".into()])
    );
    assert!(!w.is_usable().await);
    let history = w.f.broker.get("/history?outcome=revoked").await.body;
    assert!(history.contains("GET /v1/jobs"), "{history}");
}

#[tokio::test]
async fn closing_a_launch_cancels_its_requests() {
    let f = Fixture::new().await;
    let (reference, url, _) = f.propose().await;
    let (_, _, _) = f.propose().await;
    assert_eq!(f.pending().await.len(), 2);
    let closed = f.post("close", &json!({"generation":f.generation})).await;
    assert!(closed.status.is_success(), "{}", closed.body);
    assert_eq!(f.pending().await.len(), 0);
    assert_eq!(stored(&f).await.0, ["cancelled", "cancelled"]);
    let page = f.broker.get(&url).await;
    assert_eq!(page.status, StatusCode::NOT_FOUND);
    assert!(
        page.body.contains("Its launch ended before you answered."),
        "{}",
        page.body
    );
    assert_eq!(f.status(&reference).await, "cancelled");
    let events = f.broker.audit_events("request_ended").await;
    let causes: Vec<_> = events.iter().map(|event| &event["by"]).collect();
    assert_eq!(causes, ["launch closed", "launch closed"]);
    let late = json!({"generation":f.generation,"request":request()});
    assert_eq!(f.post("create", &late).await.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn restart_cancels_waiting_operations() {
    let mut f = Fixture::new().await;
    let (reference, url, _) = f.propose().await;
    f.broker = f.broker.restart().await;
    assert_eq!(f.pending().await.len(), 0);
    let page = f.broker.get(&url).await;
    assert_eq!(page.status, StatusCode::NOT_FOUND);
    assert!(
        page.body
            .contains("The broker restarted before you answered."),
        "{}",
        page.body
    );
    assert_eq!(f.status(&reference).await, "cancelled");
    let events = f.broker.audit_events("request_ended").await;
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["by"], "broker restarted");
    // The next start finds nothing to cancel.
    f.broker = f.broker.restart().await;
    assert_eq!(f.broker.audit_events("request_ended").await.len(), 1);
}

#[tokio::test]
async fn an_approval_is_sent_once() {
    let f = Fixture::new().await;
    let (reference, url, _) = f.propose().await;
    f.approve(&url).await;
    answer(&f);
    let send = json!({"operation_b64":reference["operation_b64"],"request":request()});
    assert!(f.broker.holds_calls());
    let (a, b) = tokio::join!(f.post("use", &send), f.post("use", &send));
    // An answered call gives its room back at once.
    assert!(!f.broker.holds_calls());
    let mut statuses = [a.status, b.status];
    statuses.sort();
    assert_eq!(statuses, [StatusCode::OK, StatusCode::FORBIDDEN]);
    let received = f.upstream.received();
    let calls = received
        .iter()
        .filter(|call| call.path_and_query.starts_with("/v1/jobs"));
    assert_eq!(calls.count(), 1);
    // Its link approves nothing more.
    let again = f.broker.post_json(&format!("{url}/deny"), &json!({})).await;
    assert_eq!(again.status, StatusCode::CONFLICT, "{}", again.body);
    assert_eq!(f.status(&reference).await, "completed");
}

#[tokio::test]
async fn a_waiting_operation_counts_once() {
    let f = Fixture::new().await;
    let body = json!({"generation":f.generation,"request":request()});
    let (_, url, _) = f.propose().await;
    for _ in 0..4 {
        assert_eq!(f.post("create", &body).await.status, StatusCode::OK);
    }
    assert_eq!(
        f.post("create", &body).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
    let denied = f.broker.post_json(&format!("{url}/deny"), &json!({})).await;
    assert_eq!(denied.status, StatusCode::OK, "{}", denied.body);
    assert_eq!(f.post("create", &body).await.status, StatusCode::OK);
    assert_eq!(
        f.post("create", &body).await.status,
        StatusCode::TOO_MANY_REQUESTS
    );
}

#[tokio::test]
async fn an_agent_whose_calls_fill_its_share_is_told_to_wait() {
    let f = Fixture::new().await;
    // Each byte of the name takes four on the page, so three of these are more than 12 MiB.
    let job = json!({"Job":{"ID":"demo","Name":"\u{e9}".repeat(520_000)},"Diff":true});
    let mut plan = request();
    plan["method"] = json!("PUT");
    plan["path_and_query"] = json!("/v1/job/demo/plan");
    plan["body_b64"] = json!(STANDARD.encode(job.to_string()));
    plan["headers"] = json!([
        ["accept", "Ki8q"],
        ["user-agent", STANDARD.encode("x".repeat(40_000))]
    ]);
    let body = json!({"generation":f.generation,"request":plan});
    for _ in 0..2 {
        let created = f.post("create", &body).await;
        assert_eq!(created.status, StatusCode::OK, "{}", created.body);
    }
    let refused = f.post("create", &body).await;
    assert_eq!(refused.status, StatusCode::TOO_MANY_REQUESTS);
    // Not the limit on pending requests, which has the same status.
    assert!(
        refused.body.contains("holds too many calls"),
        "{}",
        refused.body
    );
}

#[tokio::test]
async fn older_clients_do_not_see_operations() {
    let f = Fixture::new().await;
    drop(f.propose().await);
    for path in ["/v1/requests", "/v1/requests?operations=1"] {
        assert_eq!(f.api("GET", path).await.json(), json!([]), "{path}");
    }
    assert_eq!(f.pending().await.len(), 1);
}

#[tokio::test]
async fn history_finds_an_operation_by_its_repository() {
    let f = Fixture::new().await;
    drop(f.propose().await);
    for (repository, is_found) in [("example/service", true), ("example/other", false)] {
        let path = format!("/history?repository={repository}");
        let page = f.broker.get(&path).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        assert_eq!(page.body.contains("GET /v1/jobs"), is_found, "{repository}");
    }
}

#[tokio::test]
async fn a_purge_is_said_on_every_page_from_the_stored_action() {
    let f = Fixture::new().await;
    let mut stop = request();
    stop["method"] = json!("DELETE");
    stop["path_and_query"] = json!("/v1/job/demo?purge=true");
    let (_, url, _) = f.propose_request(&stop).await;
    let listed = f.api("GET", "/v1/requests?operations=true").await.json();
    assert_eq!(
        listed[0]["access"]["action"],
        json!({"nomad":"purge_job"}),
        "{listed}"
    );
    let said = [
        "Stop a job and delete it for good",
        "Stops this job, whatever its version is by then, and deletes it for good.",
    ];
    let shows = async |path: &str| {
        let page = f.broker.get(path).await.body;
        for said in said {
            assert!(page.contains(said), "{path}: {page}");
        }
    };
    shows(&url).await;
    shows("/pending").await;
    f.approve(&url).await;
    shows("/grants").await;
    shows("/history").await;
    let told = format!("{:?}", f.broker.capture.rung());
    assert!(told.contains("stop a job and delete it for good"), "{told}");
}

/// What another version stored, or what is damaged, is never shown as a read.
#[tokio::test]
async fn a_stored_action_that_cannot_be_read_is_shown_as_unknown() {
    let f = Fixture::new().await;
    let (_, url, _) = f.propose().await;
    assert!(f.broker.get("/pending").await.body.contains("Read-only"));
    let damaged = sqlx::query(
        "UPDATE requests SET body = \
         jsonb_set(body::jsonb, '{access,action}', '{\"nomad\":\"no_such_action\"}')::text",
    )
    .execute(&f.broker.state().pool)
    .await
    .unwrap();
    assert_eq!(damaged.rows_affected(), 1);
    let unknown = async |path: &str| {
        let page = f.broker.get(path).await.body;
        assert!(page.contains("Unknown to warden"), "{path}: {page}");
        assert!(!page.contains("Read-only"), "{path}: {page}");
    };
    unknown("/pending").await;
    f.approve(&url).await;
    unknown("/grants").await;
    unknown("/history").await;
}

#[tokio::test]
async fn an_operation_is_created_by_the_launcher_only() {
    let f = Fixture::new().await;
    drop(f.propose().await);
    let listed = f.api("GET", "/v1/requests?operations=true").await.json();
    let copied = json!({"goal":"check status","window":"15m","access":listed[0]["access"]});
    let refused = f
        .broker
        .api_signed(
            &f.key,
            "launcher",
            "POST",
            "/v1/requests",
            copied.to_string().as_bytes(),
        )
        .await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    let said = "an operation is created by `warden launch`";
    assert!(refused.body.contains(said), "{}", refused.body);
}
