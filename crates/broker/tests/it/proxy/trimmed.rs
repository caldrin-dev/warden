//! Approving an API request without some of its methods, through the pages the owner uses:
//! the proxy refuses what was left out, and the record of it is checked at each call.

use crate::common::quiet;
use axum::http::StatusCode;
use serde_json::{Value, json};
use warden_broker::policy::AllowedMethods;
use warden_broker::testkit::{
    FakeBackend, HttpsUpstream, SoftAuthenticator, TestBroker, TestResponse,
};
use warden_broker_proto::{Access, CreateRequest, Id, Window};

use super::{SECRET, call_as};

const METHOD_REFUSED: &str = r#"{"error":"method is not allowed for this secret"}"#;

const ALL: &[&str] = &["GET", "POST", "DELETE"];

/// A pending request of `bot` for the API secret `svc`, whose item allows these methods
/// and `HEAD`.
struct Asked {
    broker: TestBroker,
    upstream: HttpsUpstream,
    key: String,
    passkey: SoftAuthenticator,
    request: CreateRequest,
    id: Id,
    token: String,
}

/// The value of attribute `name` in `html`, as the browser reads it.
fn attribute(html: &str, name: &str) -> Option<String> {
    let rest = html.split_once(&format!("{name}=\""))?.1;
    Some(rest.split_once('"')?.0.replace("&quot;", "\""))
}

/// The part of an address that keeps `methods`.
fn query(methods: &[&str]) -> String {
    methods.iter().fold("trim=1".to_owned(), |query, method| {
        format!("{query}&m={method}")
    })
}

impl Asked {
    async fn new(methods: Option<&[&str]>) -> Self {
        Self::under(None, methods).await
    }

    /// As [`Self::new`], for paths under `prefix` only.
    async fn under(prefix: Option<&str>, methods: Option<&[&str]>) -> Self {
        let broker = TestBroker::new().await;
        let upstream = HttpsUpstream::start().await;
        let mut policy = upstream.policy("svc");
        policy.methods = AllowedMethods::Listed(
            ["GET", "HEAD", "POST", "DELETE"]
                .map(|m| m.parse().unwrap())
                .to_vec(),
        );
        broker.backend.set_api_secret(policy, SECRET);
        let key = broker.add_agent("bot").await;
        let request = Self::asking(prefix, methods);
        let (created, token) = broker.create_request("bot", request.clone()).await;
        let passkey = broker.enroll_soft_passkey().await;
        Self {
            broker,
            upstream,
            key,
            passkey,
            request,
            id: created.id,
            token,
        }
    }

    /// The same request of another agent of the same broker, which has nothing left of the grants
    /// that there were.
    async fn by_another(self, agent: &str) -> Self {
        sqlx::raw_sql(
            "BEGIN; SET LOCAL session_replication_role = replica;
             DELETE FROM trimmed_approvals; DELETE FROM grants; COMMIT",
        )
        .execute(&self.broker.state().pool)
        .await
        .unwrap();
        let key = self.broker.add_agent(agent).await;
        let asked = self.broker.create_request(agent, self.request.clone());
        let (created, token) = asked.await;
        Self {
            key,
            id: created.id,
            token,
            ..self
        }
    }

    fn asking(prefix: Option<&str>, methods: Option<&[&str]>) -> CreateRequest {
        let mut request = TestBroker::api_request("svc", "tidy up", Window::M30);
        if let Access::Api {
            methods: asked,
            path_prefix,
            ..
        } = &mut request.access
        {
            *asked = methods.map(|list| list.iter().map(|m| (*m).to_owned()).collect());
            *path_prefix = prefix.map(str::to_owned);
        }
        request
    }

    async fn get(&self, rest: &str) -> TestResponse {
        let path = format!("/approve/{}{rest}", self.token);
        self.broker.get(&path).await
    }

    /// The approval page of what `rest` of the address keeps.
    async fn page(&self, rest: &str) -> String {
        let page = self.get(rest).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        page.body
    }

    async fn begin_for(&self, target: &str, keep: Value) -> TestResponse {
        self.broker
            .post_json(
                &format!("/approve/{}/begin", self.token),
                &json!({"window": Window::M30, "target": target, "keep": keep}),
            )
            .await
    }

    /// Begin as the script does on `page`.
    async fn begin(&self, page: &str) -> TestResponse {
        let target = attribute(page, "data-target").unwrap();
        let keep = attribute(page, "data-keep");
        let keep = keep.map_or(Value::Null, |keep| serde_json::from_str(&keep).unwrap());
        self.begin_for(&target, keep).await
    }

    async fn finish(&mut self, begun: &TestResponse) -> TestResponse {
        let (ceremony, credential) = TestBroker::sign(&mut self.passkey, begun);
        self.broker
            .finish_approval(&self.token, &ceremony, &credential)
            .await
    }

    /// Approve on the page that keeps `methods`, and return what the agent is told.
    async fn approve(&mut self, methods: &[&str]) -> Value {
        let page = self.page(&format!("?{}", query(methods))).await;
        let begun = self.begin(&page).await;
        let done = self.finish(&begun).await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.body);
        let status = self.status().await;
        assert_eq!(status["status"], "approved", "{status}");
        status
    }

    async fn status(&self) -> Value {
        let path = format!("/v1/requests/{}", self.id);
        let status = self.broker.api_get(&self.key, &path).await;
        assert_eq!(status.status, StatusCode::OK, "{}", status.body);
        status.json()
    }

    async fn call(&self, status: &Value, method: &str) -> TestResponse {
        self.call_at(status, method, "/v1/items").await
    }

    async fn call_at(&self, status: &Value, method: &str, path: &str) -> TestResponse {
        let grant = status["grant_id"].as_str().unwrap().parse().unwrap();
        let url = self.upstream.url(path);
        call_as(&self.broker, &self.key, &grant, method, &url, None).await
    }

    async fn run(&self, sql: &'static str) {
        let done = sqlx::query(sql)
            .execute(&self.broker.state().pool)
            .await
            .unwrap();
        assert_eq!(done.rows_affected(), 1, "{sql}");
    }

    async fn records(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM trimmed_approvals")
            .fetch_one(&self.broker.state().pool)
            .await
            .unwrap()
    }

    async fn assert_nothing_granted(&self) {
        assert_eq!(self.status().await["status"], "pending");
        assert_eq!(self.records().await, 0);
        assert!(
            !self
                .broker
                .audit_types()
                .await
                .contains(&"approved".to_owned())
        );
    }

    /// The only `approved` entry of the audit log.
    async fn approved_entry(&self) -> Value {
        let log = warden_broker::testkit::audit_text(&self.broker.state().pool).await;
        let mut entries = log
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap()["event"].take())
            .filter(|event| event["type"] == "approved");
        let entry = entries.next().unwrap();
        assert_eq!(entries.next(), None);
        entry
    }
}

#[tokio::test]
async fn a_method_left_out_is_refused_by_the_proxy() {
    let mut asked = Asked::new(Some(ALL)).await;
    let status = asked.approve(&["GET"]).await;
    assert_eq!(status["access"]["methods"], json!(["GET"]), "{status}");
    assert_eq!(
        status["withheld"],
        json!({"methods": ["DELETE", "POST"]}),
        "{status}"
    );
    let listed = asked.broker.api_get(&asked.key, "/v1/grants").await;
    assert_eq!(
        listed.json()[0]["withheld"],
        status["withheld"],
        "{}",
        listed.body
    );

    let read = asked.call(&status, "GET").await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    for method in ["DELETE", "POST", "HEAD"] {
        let refused = asked.call(&status, method).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{method}");
        assert_eq!(refused.body, METHOD_REFUSED, "{method}");
    }
    assert_eq!(asked.upstream.received().len(), 1);

    let entry = asked.approved_entry().await;
    assert_eq!(entry["methods"], json!(["GET"]), "{entry}");
    assert_eq!(
        entry["asked_methods"],
        json!(["DELETE", "GET", "POST"]),
        "{entry}"
    );
}

/// Leaving out a method leaves the path that was asked for as it is.
#[tokio::test]
async fn a_part_keeps_the_path_prefix_that_was_asked() {
    let mut asked = Asked::under(Some("/v1/items"), Some(ALL)).await;
    let status = asked.approve(&["GET"]).await;
    assert_eq!(status["access"]["path_prefix"], "/v1/items", "{status}");
    let outside = asked.call_at(&status, "GET", "/v1/other").await;
    assert_eq!(outside.status, StatusCode::BAD_REQUEST, "{}", outside.body);
    assert_eq!(asked.upstream.received().len(), 0);
    let inside = asked.call(&status, "GET").await;
    assert_eq!(inside.status, StatusCode::OK, "{}", inside.body);

    // Widened in the database, it allows no call at all.
    asked
        .run("UPDATE grants SET view = json_set(view, '$.access.path_prefix', '/')")
        .await;
    for path in ["/v1/other", "/v1/items"] {
        let refused = asked.call_at(&status, "GET", path).await;
        assert!(refused.status.is_server_error(), "{path}: {}", refused.body);
    }
    assert_eq!(asked.upstream.received().len(), 1);
    let access = asked.broker.get("/grants").await.body;
    assert!(access.contains("Unreadable"), "{access}");
}

/// The badge is of what is left, on the page the owner approves and on Access.
#[tokio::test]
async fn the_badge_turns_to_read_only() {
    let mut asked = Asked::new(Some(ALL)).await;
    let whole = asked.page("").await;
    assert!(whole.contains("Can modify: DELETE, POST"), "{whole}");
    assert!(whole.contains("Choose what to allow"), "{whole}");
    assert_eq!(attribute(&whole, "data-keep"), None);

    let part = asked.page(&format!("?{}", query(&["GET"]))).await;
    assert!(part.contains(" Read-only"), "{part}");
    assert!(!part.contains("Can modify"), "{part}");
    assert!(part.contains("You are leaving out"), "{part}");
    assert!(!part.contains("Always approve"), "{part}");

    asked.approve(&["GET"]).await;
    let access = asked.broker.get("/grants").await.body;
    assert!(access.contains(" Read-only"), "{access}");
    assert!(!access.contains("Can modify"), "{access}");
    assert!(access.contains("Approved in part"), "{access}");
    assert!(access.contains("Not granted: "), "{access}");
}

/// The page to choose on is a form that works without the script.
#[tokio::test]
async fn the_page_to_choose_on_needs_no_script() {
    let asked = Asked::new(Some(ALL)).await;
    let page = asked.page("/choose").await;
    assert!(!page.contains("<script"), "{page}");
    let ticked = r#"<input type="checkbox" name="m" value=""#;
    assert_eq!(page.matches(ticked).count(), 3, "{page}");
    assert_eq!(page.matches(" checked>").count(), 3, "{page}");
    assert!(
        page.contains(&format!(
            r#"action="/approve/{}" method="get""#,
            asked.token
        )),
        "{page}"
    );
    let again = asked.page("/choose?trim=1&m=GET").await;
    assert_eq!(again.matches(" checked>").count(), 1, "{again}");
}

/// Without `--methods` a request is for the reading methods of the item. Each is allowed
/// on its own: `GET` does not bring `HEAD`.
#[tokio::test]
async fn a_default_request_can_be_cut_too() {
    let mut asked = Asked::new(None).await;
    let status = asked.approve(&["GET"]).await;
    assert_eq!(status["access"]["methods"], json!(["GET"]), "{status}");
    assert_eq!(status["withheld"], json!({"methods": ["HEAD"]}), "{status}");
    let read = asked.call(&status, "GET").await;
    assert_eq!(read.status, StatusCode::OK, "{}", read.body);
    let refused = asked.call(&status, "HEAD").await;
    assert_eq!(refused.body, METHOD_REFUSED);
}

#[tokio::test]
async fn a_choice_not_made_of_what_was_asked_approves_nothing() {
    let asked = Asked::new(Some(&["GET", "POST"])).await;
    let whole = asked.page("").await;
    let target = attribute(&whole, "data-target").unwrap();
    for (rest, keep) in [
        ("trim=1", json!([])),
        // The item allows it, and the request did not ask for it.
        ("trim=1&m=DELETE", json!(["DELETE"])),
        ("trim=1&m=GET&m=HEAD", json!(["GET", "HEAD"])),
        ("trim=1&m=GET&m=GET", json!(["GET", "GET"])),
        ("trim=1&m=get", json!(["get"])),
        ("trim=1&m=GET,POST", json!(["GET,POST"])),
        ("trim=1&m=", json!([""])),
    ] {
        let page = asked.get(&format!("?{rest}")).await;
        assert_eq!(page.status, StatusCode::BAD_REQUEST, "{rest}");
        assert!(page.body.contains("Nothing was approved"), "{}", page.body);
        let keep = json!({"repositories": [], "permissions": [], "methods": keep});
        let begun = asked.begin_for(&target, keep).await;
        assert_eq!(begun.status, StatusCode::BAD_REQUEST, "{rest}");
    }
    // Items of another kind, and methods without `trim`.
    for rest in ["trim=1&r=1&m=GET", "trim=1&p=contents:write&m=GET", "m=GET"] {
        let page = asked.get(&format!("?{rest}")).await;
        assert_eq!(page.status, StatusCode::BAD_REQUEST, "{rest}");
    }
    asked.assert_nothing_granted().await;
}

#[tokio::test]
async fn the_passkey_is_bound_to_the_choice() {
    let asked = Asked::new(Some(ALL)).await;
    let mut targets = Vec::new();
    for keep in [
        &["GET"][..],
        &["POST"],
        &["GET", "POST"],
        &["GET", "DELETE"],
    ] {
        let page = asked.page(&format!("?{}", query(keep))).await;
        targets.push(attribute(&page, "data-target").unwrap());
    }
    let whole = asked.page("").await;
    targets.push(attribute(&whole, "data-target").unwrap());
    let shown = targets[0].clone();
    targets.sort_unstable();
    targets.dedup();
    assert_eq!(targets.len(), 5);

    // The page of `GET` alone, sent with another choice or without one.
    for keep in [
        json!({"repositories": [], "permissions": [], "methods": ["GET", "POST"]}),
        Value::Null,
    ] {
        let begun = asked.begin_for(&shown, keep).await;
        assert_eq!(begun.status, StatusCode::CONFLICT, "{}", begun.body);
    }
    asked.assert_nothing_granted().await;
}

#[tokio::test]
async fn keeping_every_method_is_approving_the_whole_request() {
    let mut asked = Asked::new(Some(ALL)).await;
    let page = asked.page(&format!("?{}", query(ALL))).await;
    assert_eq!(attribute(&page, "data-keep"), None, "{page}");
    assert_eq!(
        attribute(&page, "data-target"),
        attribute(&asked.page("").await, "data-target")
    );
    // A page can still send all of it.
    let target = attribute(&page, "data-target").unwrap();
    let keep = json!({"repositories": [], "permissions": [], "methods": ALL});
    let begun = asked.begin_for(&target, keep).await;
    let done = asked.finish(&begun).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let status = asked.status().await;
    assert_eq!(status.get("withheld"), None, "{status}");
    assert_eq!(asked.records().await, 0);
    let entry = asked.approved_entry().await;
    assert_eq!(entry["methods"], entry["asked_methods"], "{entry}");
}

/// Whatever is wrong with the record or the grant, no call is made under it.
#[tokio::test]
async fn a_damaged_or_missing_record_refuses_every_call() {
    const LOST: &str = "DELETE FROM trimmed_approvals";
    let cases = [
        (Some(ALL), LOST),
        (None, LOST),
        (
            Some(ALL),
            r#"UPDATE trimmed_approvals SET withheld = '{"methods":["DELETE"]}'"#,
        ),
        (
            Some(ALL),
            r#"UPDATE trimmed_approvals SET withheld = '{"methods":["DELETE","POST","PUT"]}'"#,
        ),
        (
            Some(ALL),
            r#"UPDATE trimmed_approvals SET withheld = '{"methods":["DELETE","GET","POST"]}'"#,
        ),
        (
            None,
            r#"UPDATE trimmed_approvals SET withheld = '{"methods":["POST"]}'"#,
        ),
        (Some(ALL), "UPDATE trimmed_approvals SET withheld = 'x'"),
        (
            Some(ALL),
            "UPDATE trimmed_approvals SET permissions = 'metadata:read'",
        ),
        // A grant widened to a method that was left out, or that was never asked for.
        (
            Some(ALL),
            r#"UPDATE grants SET view = json_set(view, '$.access.methods', json('["GET","POST"]'))"#,
        ),
        (
            None,
            r#"UPDATE grants SET view = json_set(view, '$.access.methods', json('["GET","DELETE"]'))"#,
        ),
    ];
    for methods in [Some(ALL), None] {
        let mut asked = quiet(Asked::new(methods)).await;
        let status = asked.approve(&["GET"]).await;
        let pool = &asked.broker.state().pool;
        sqlx::raw_sql(
            "CREATE TABLE original_record AS TABLE trimmed_approvals;
             CREATE TABLE original_view AS SELECT view FROM grants",
        )
        .execute(pool)
        .await
        .unwrap();
        for (_, damage) in cases.iter().filter(|(scope, _)| *scope == methods) {
            asked.run(damage).await;
            for method in ["GET", "POST", "DELETE"] {
                let refused = asked.call(&status, method).await;
                assert!(
                    refused.status.is_server_error(),
                    "{damage}: {method}: {}",
                    refused.body
                );
            }
            assert_eq!(asked.upstream.received().len(), 0, "{damage}");
            sqlx::raw_sql(
                "DELETE FROM trimmed_approvals;
                 INSERT INTO trimmed_approvals TABLE original_record;
                 UPDATE grants SET view = (SELECT view FROM original_view)",
            )
            .execute(pool)
            .await
            .unwrap();
            assert_eq!(asked.status().await["status"], "approved");
        }
    }
}

/// Neither the owner nor the agent is told that such a grant is what was approved, and the
/// owner can still end it.
#[tokio::test]
async fn a_grant_that_does_not_fit_its_record_is_unreadable() {
    let mut asked = quiet(Asked::new(Some(ALL))).await;
    for (n, damage) in [
        "DELETE FROM trimmed_approvals",
        r#"UPDATE trimmed_approvals SET withheld = '{"methods":["DELETE"]}'"#,
        r#"UPDATE trimmed_approvals SET withheld = '{"methods":["DELETE","GET","POST"]}'"#,
        r#"UPDATE trimmed_approvals SET withheld = '{"permissions":"contents:write"}'"#,
        "UPDATE trimmed_approvals SET withheld = 'x'",
        r#"UPDATE grants SET view = json_set(view, '$.access.methods', json('["GET","POST"]'))"#,
    ]
    .into_iter()
    .enumerate()
    {
        let status = asked.approve(&["GET"]).await;
        let sound = asked.broker.get("/grants").await.body;
        assert!(!sound.contains("Unreadable"), "{sound}");
        asked.run(damage).await;

        let access = asked.broker.get("/grants").await.body;
        assert!(access.contains("Unreadable"), "{damage}: {access}");
        assert!(!access.contains("Read-only"), "{damage}: {access}");
        for path in [
            "/v1/grants".to_owned(),
            format!("/v1/requests/{}", asked.id),
        ] {
            let told = asked.broker.api_get(&asked.key, &path).await;
            assert!(told.status.is_server_error(), "{damage}: {}", told.body);
        }
        let grant = status["grant_id"].as_str().unwrap();
        let ended = asked
            .broker
            .post_json(&format!("/grants/{grant}/revoke"), &json!({}))
            .await;
        assert_eq!(ended.status, StatusCode::OK, "{damage}: {}", ended.body);
        asked = asked.by_another(&format!("bot-{n}")).await;
    }
}

/// A grant that was approved whole is checked against its request as well.
#[tokio::test]
async fn a_whole_grant_widened_in_the_database_refuses_every_call() {
    let mut asked = Asked::new(Some(&["GET"])).await;
    let page = asked.page("").await;
    let begun = asked.begin(&page).await;
    let done = asked.finish(&begun).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let status = asked.status().await;
    asked
        .run(r#"UPDATE grants SET view = json_set(view, '$.access.methods', json('["GET","POST"]'))"#)
        .await;
    let refused = asked.call(&status, "POST").await;
    assert!(refused.status.is_server_error(), "{}", refused.body);
    assert_eq!(asked.upstream.received().len(), 0);
}

/// API grants are not renewed. The same request again is a new prompt for all of it: the
/// grant is not handed out as if it were enough, and stays as it was approved.
#[tokio::test]
async fn asking_again_neither_reuses_nor_widens_the_grant() {
    let mut asked = Asked::new(Some(ALL)).await;
    // Joining a request that waits gets that request's answer.
    let body = serde_json::to_value(&asked.request).unwrap();
    let joined = asked
        .broker
        .api_post_json(&asked.key, "/v1/requests", &body)
        .await;
    assert_eq!(joined.json()["id"], asked.id.to_string());
    assert_eq!(joined.json()["created"], false);
    let status = asked.approve(&["GET"]).await;

    let again = asked
        .broker
        .api_post_json(&asked.key, "/v1/requests", &body)
        .await;
    assert_eq!(again.json()["created"], true, "{}", again.body);
    assert_ne!(again.json()["id"], asked.id.to_string());
    let path = format!("/v1/requests/{}", again.json()["id"].as_str().unwrap());
    let waiting = asked.broker.api_get(&asked.key, &path).await;
    assert_eq!(waiting.json()["status"], "pending");
    let refused = asked.call(&status, "POST").await;
    assert_eq!(refused.body, METHOD_REFUSED);
}

/// One method leaves nothing to choose from.
#[tokio::test]
async fn a_request_for_one_method_offers_no_choice() {
    let asked = Asked::new(Some(&["POST"])).await;
    let page = asked.page("").await;
    assert!(!page.contains("Choose what to allow"), "{page}");
    let choose = asked.get("/choose").await;
    assert_eq!(choose.status, StatusCode::BAD_REQUEST, "{}", choose.body);
}

/// Send `token`'s page back with some methods to keep, which its kind of request has none
/// of, and expect a refusal.
pub(crate) async fn assert_not_in_part(broker: &TestBroker, token: &str) {
    let target = broker.page_target_digest(token).await;
    for methods in [&[][..], &["GET"]] {
        let keep = json!({"repositories": [], "permissions": [], "methods": methods});
        let begun = broker
            .post_json(
                &format!("/approve/{token}/begin"),
                &json!({"window": Window::M30, "target": target, "keep": keep}),
            )
            .await;
        assert_eq!(begun.status, StatusCode::BAD_REQUEST, "{}", begun.body);
        assert!(
            begun.body.contains("can be approved in part"),
            "{}",
            begun.body
        );
    }
    let page = broker.get(&format!("/approve/{token}?trim=1&m=GET")).await;
    assert_eq!(page.status, StatusCode::BAD_REQUEST, "{}", page.body);
    let choose = broker.get(&format!("/approve/{token}/choose")).await;
    assert_eq!(choose.status, StatusCode::BAD_REQUEST, "{}", choose.body);
}

#[tokio::test]
async fn ssh_and_signing_requests_are_not_approved_in_part() {
    let broker = TestBroker::new().await;
    broker.backend.set_target(FakeBackend::relay_target());
    broker.add_agent("bot").await;
    for request in [
        TestBroker::pi_request("read the logs", Window::M30),
        TestBroker::relay_request("read the logs", Window::M30),
        TestBroker::commit_signing_request("sign commits", Window::M30),
    ] {
        let (_, token) = broker.create_request("bot", request).await;
        assert_not_in_part(&broker, &token).await;
    }
}

/// The item can change between the page and the passkey.
#[tokio::test]
async fn a_changed_item_refuses_the_approval() {
    let mut asked = Asked::new(Some(ALL)).await;
    let page = asked.page(&format!("?{}", query(&["GET"]))).await;
    let begun = asked.begin(&page).await;
    asked
        .broker
        .backend
        .set_api_secret(asked.upstream.policy("svc"), SECRET);
    let done = asked.finish(&begun).await;
    assert_eq!(done.status, StatusCode::CONFLICT, "{}", done.body);
    asked.assert_nothing_granted().await;
}
