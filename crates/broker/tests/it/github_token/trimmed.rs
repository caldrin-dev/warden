//! Approving a GitHub token request in part, as a page that shows what is left of it
//! would: only what the owner kept is granted, and the record of that is what the grant
//! is compared with.

mod changed;
mod left_out;
mod pages;
mod renewed;
mod unused;

use crate::common::quiet;
use axum::http::StatusCode;
use serde_json::{Value, json};
use warden_broker::requests::{
    ALL_REPOSITORIES, Choice, Clock as _, LEAVE_ONE, LinkHash, NOT_ASKED,
};
use warden_broker::testkit::github_app::token_answer;
use warden_broker::testkit::upstream::HttpsUpstream;
use warden_broker::testkit::{CapturingNotifier, SoftAuthenticator, TestBroker, TestResponse};
use warden_broker_proto::github_token::NO_ACTIVE_GRANT;
use warden_broker_proto::{Access, CreateRequest, Id, Window};

use super::extras::{LEGACY, allow, installation_with, with_extras_for};
use super::{configured_on_fake, entries, resolved};

const REPO_A: &str = "example-owner/repo-a";
const REPO_B: &str = "example-owner/repo-b";
const BOTH: &[(u64, &str)] = &[(1, REPO_A), (2, REPO_B)];
const ALL: &[&str] = &[
    "contents:write",
    "issues:write",
    "pull_requests:write",
    "checks:read",
];

fn choice(repositories: &[u64], permissions: &[&str]) -> Choice {
    Choice {
        methods: Vec::new(),
        repositories: repositories.to_vec(),
        permissions: permissions.iter().map(|p| (*p).to_owned()).collect(),
    }
}

fn keep(choice: &Choice) -> Value {
    json!({"repositories": choice.repositories, "permissions": choice.permissions})
}

/// A pending request of an agent, `bot` unless said, for both repositories, the legacy default and
/// `checks:read`, which the owner can approve.
struct Asked {
    broker: TestBroker,
    upstream: HttpsUpstream,
    agent: String,
    /// The agent's key.
    key: String,
    /// The owner's passkey.
    passkey: SoftAuthenticator,
    id: Id,
    token: String,
    /// How many grants, records of one and audit entries of an approval there were before.
    earlier: [usize; 3],
}

fn request() -> CreateRequest {
    with_extras_for(Window::H1, &[REPO_A, REPO_B], "checks:read")
}

/// Send `request` as `bot` to `path`, and return its id and approval token.
async fn ask(broker: &TestBroker, key: &str, path: &str, request: &CreateRequest) -> (Id, String) {
    let sent = broker
        .api_post_json(key, path, &serde_json::to_value(request).unwrap())
        .await;
    assert_eq!(sent.status, StatusCode::CREATED, "{}", sent.body);
    let id = sent.json()["id"].as_str().unwrap().parse().unwrap();
    let bell = broker.capture.next().await;
    (id, CapturingNotifier::token(&bell))
}

impl Asked {
    async fn new() -> Self {
        Self::sent_to("/v1/requests?partial=1").await
    }

    async fn sent_to(path: &str) -> Self {
        Self::asking(path, LEGACY, "checks:read").await
    }

    /// As [`Self::new`], for `extras` on top of `default`.
    async fn asking(path: &str, default: &str, extras: &str) -> Self {
        let (broker, key, upstream) = configured_on_fake().await;
        let passkey = broker.enroll_soft_passkey().await;
        let asked = Self {
            broker,
            upstream,
            agent: "bot".to_owned(),
            key,
            passkey,
            id: Id::random(),
            token: String::new(),
            earlier: [0; 3],
        };
        asked.ask_anew(path, default, extras).await
    }

    /// The same request of another agent of the same broker, whose settings are as at the start.
    async fn by_another(mut self, agent: &str, path: &str) -> Self {
        self.key = self.broker.add_agent(agent).await;
        agent.clone_into(&mut self.agent);
        self.ask_anew(path, LEGACY, "checks:read").await
    }

    async fn ask_anew(self, path: &str, default: &str, extras: &str) -> Self {
        let Self {
            broker,
            upstream,
            agent,
            key,
            passkey,
            ..
        } = self;
        allow(&broker, default, extras);
        upstream.answer_github_installation(Some(installation_with(&[("checks", "read")])));
        let earlier = approved(&broker).await;
        let request = with_extras_for(Window::H1, &[REPO_A, REPO_B], extras);
        let (id, token) = ask(&broker, &key, path, &request).await;
        upstream.script_github_token(resolved(&broker, BOTH));
        // The first page asks GitHub what the names are.
        let page = broker.get(&format!("/approve/{token}")).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        Self {
            broker,
            upstream,
            agent,
            key,
            passkey,
            id,
            token,
            earlier,
        }
    }

    /// The digest of a page that shows what `choice` leaves.
    async fn target(&self, choice: Option<&Choice>) -> String {
        self.broker
            .state()
            .requests
            .pending_with_choice(&LinkHash::of_token(&self.token), choice)
            .await
            .unwrap()
            .destination_digest()
    }

    async fn begin_for(&self, target: &str, keep: Value) -> TestResponse {
        self.broker
            .post_json(
                &format!("/approve/{}/begin", self.token),
                &json!({"window": Window::H1, "target": target, "keep": keep}),
            )
            .await
    }

    /// Begin as the page of `choice` does.
    async fn begin(&self, choice: &Choice) -> TestResponse {
        let target = self.target(Some(choice)).await;
        self.begin_for(&target, keep(choice)).await
    }

    async fn finish(&mut self, begun: &TestResponse) -> TestResponse {
        let (ceremony, credential) = TestBroker::sign(&mut self.passkey, begun);
        self.broker
            .finish_approval(&self.token, &ceremony, &credential)
            .await
    }

    /// Approve what `choice` keeps, and return the grant as the agent is told it.
    async fn approve(&mut self, choice: &Choice) -> Value {
        let begun = self.begin(choice).await;
        let done = self.finish(&begun).await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.body);
        self.status().await
    }

    /// What the agent is told about its request.
    async fn status(&self) -> Value {
        let status = self
            .broker
            .api_get(&self.key, &format!("/v1/requests/{}", self.id))
            .await;
        assert_eq!(status.status, StatusCode::OK, "{}", status.body);
        status.json()
    }

    async fn mint(&self, repository: &str, permissions: Option<&str>) -> TestResponse {
        let mut body = json!({"repository": repository});
        if let Some(permissions) = permissions {
            body["permissions"] = json!(permissions);
        }
        self.broker
            .api_post_json(&self.key, "/v1/github-token", &body)
            .await
    }

    /// Nothing was approved: no grant, no record of one, and the request still waits.
    async fn assert_nothing_granted(&self) {
        assert_eq!(approved(&self.broker).await, self.earlier);
        assert_eq!(self.status().await["status"], "pending");
    }
}

/// How many grants, records of a grant approved in part and audit entries of an approval there are.
async fn approved(broker: &TestBroker) -> [usize; 3] {
    [
        usize::try_from(rows(broker, "grants").await).unwrap(),
        usize::try_from(rows(broker, "trimmed_approvals").await).unwrap(),
        entries(broker, "approved").await.len(),
    ]
}

async fn rows(broker: &TestBroker, table: &str) -> i64 {
    let sql = match table {
        "grants" => "SELECT count(*) FROM grants",
        "trimmed_approvals" => "SELECT count(*) FROM trimmed_approvals",
        other => panic!("no count query for {other}"),
    };
    sqlx::query_scalar(sql)
        .fetch_one(&broker.state().pool)
        .await
        .unwrap()
}

#[tokio::test]
async fn only_what_was_kept_is_granted_and_can_be_minted() {
    let mut asked = Asked::new().await;
    let grant = asked
        .approve(&choice(&[1], &["contents:write", "issues:write"]))
        .await;
    let access = &grant["access"];
    assert_eq!(access["repositories"], json!([{"name": REPO_A, "id": 1}]));
    assert_eq!(
        access["permissions"],
        "contents:write,issues:write,metadata:read"
    );
    assert_eq!(access.get("extra_permissions"), None, "{access}");
    let withheld = json!({
        "repositories": [REPO_B],
        "permissions": "checks:read,pull_requests:write",
    });
    assert_eq!(grant["withheld"], withheld);
    let listed = asked.broker.api_get(&asked.key, "/v1/grants").await;
    assert_eq!(listed.json()[0]["withheld"], withheld);
    // It is no part of what is stored as the grant.
    let stored: String = sqlx::query_scalar("SELECT view FROM grants")
        .fetch_one(&asked.broker.state().pool)
        .await
        .unwrap();
    let stored: Value = serde_json::from_str(&stored).unwrap();
    assert_eq!(stored.get("withheld"), None, "{stored}");

    let calls = asked.upstream.received().len();
    let other = asked.mint(REPO_B, None).await;
    assert_eq!(other.status, StatusCode::FORBIDDEN, "{}", other.body);
    assert!(other.body.contains(NO_ACTIVE_GRANT), "{}", other.body);
    for left_out in ["checks:read", "pull_requests:write"] {
        let minted = asked.mint(REPO_A, Some(left_out)).await;
        assert_eq!(minted.status, StatusCode::FORBIDDEN, "{}", minted.body);
    }
    assert_eq!(
        asked.upstream.received().len(),
        calls,
        "GitHub is not asked"
    );
    // Exactly what is asked below: the broker refuses a token that can do more.
    asked.upstream.script_github_token(token_answer(
        "ghs_test_0123456789",
        asked.broker.clock.now() + 3600,
        &[(1, REPO_A)],
        &[("contents", "write"), ("metadata", "read")],
        "selected",
    ));
    let minted = asked.mint(REPO_A, Some("contents:write")).await;
    assert_eq!(minted.status, StatusCode::OK, "{}", minted.body);
}

#[tokio::test]
async fn the_audit_log_holds_what_was_asked_and_what_was_granted() {
    const FULL: &str = "checks:read,contents:write,issues:write,metadata:read,pull_requests:write";
    let mut asked = quiet(Asked::new()).await;
    for (round, choice, granted, ids) in [
        (0, choice(&[1, 2], ALL), FULL, json!([1, 2])),
        (
            1,
            choice(&[2], &["contents:write"]),
            "contents:write,metadata:read",
            json!([2]),
        ),
    ] {
        if round > 0 {
            asked = asked.by_another("bot-2", "/v1/requests?partial=1").await;
        }
        asked.approve(&choice).await;
        let approved = entries(&asked.broker, "approved").await;
        assert_eq!(approved.len(), round + 1);
        let approved = &approved[round];
        assert_eq!(approved["permissions"], granted);
        assert_eq!(approved["repository_ids"], ids);
        assert_eq!(approved["asked_permissions"], FULL);
        assert_eq!(approved["asked_repository_ids"], json!([1, 2]));
    }
}

/// Keeping everything is the same as no choice, metadata named or not.
#[tokio::test]
async fn keeping_everything_is_approving_the_whole_request() {
    let mut asked = Asked::new().await;
    let mut all = choice(&[2, 1], ALL);
    all.permissions.push("metadata:read".to_owned());
    assert_eq!(asked.target(Some(&all)).await, asked.target(None).await);
    let grant = asked.approve(&all).await;
    assert_eq!(grant.get("withheld"), None, "{grant}");
    assert_eq!(
        grant["access"]["extra_permissions"],
        "checks:read,metadata:read"
    );
    assert_eq!(rows(&asked.broker, "trimmed_approvals").await, 0);
}

#[tokio::test]
async fn a_choice_not_made_of_what_was_asked_begins_nothing() {
    let asked = Asked::new().await;
    let whole = asked.target(None).await;
    for (choice, says) in [
        (choice(&[1, 3], ALL), NOT_ASKED),
        (choice(&[1, 1], ALL), NOT_ASKED),
        (
            choice(&[1], &["contents:write", "workflows:write"]),
            NOT_ASKED,
        ),
        (choice(&[1], &["checks:write"]), NOT_ASKED),
        (choice(&[1], &["contents:read"]), NOT_ASKED),
        (choice(&[1], &["issues:write", "issues:write"]), NOT_ASKED),
        (choice(&[], ALL), LEAVE_ONE),
        (choice(&[1], &[]), LEAVE_ONE),
        (choice(&[1], &["metadata:read"]), LEAVE_ONE),
    ] {
        let begun = asked.begin_for(&whole, keep(&choice)).await;
        assert_eq!(begun.status, StatusCode::BAD_REQUEST, "{}", begun.body);
        assert_eq!(begun.json()["error"], says);
    }
    for malformed in [
        json!({"repositories": [1]}),
        json!({"repositories": [1], "permissions": ALL, "extras": []}),
        json!([]),
    ] {
        let begun = asked.begin_for(&whole, malformed).await;
        assert!(begun.status.is_client_error(), "{}", begun.body);
    }
    asked.assert_nothing_granted().await;
}

/// The owner approves what the page showed: a page and a choice that do not belong
/// together begin nothing.
#[tokio::test]
async fn a_choice_the_page_did_not_show_begins_nothing() {
    let asked = Asked::new().await;
    let part = choice(&[1], &["contents:write"]);
    let shown = asked.target(Some(&part)).await;
    let whole = asked.target(None).await;
    for (target, keep) in [
        (&shown, Value::Null),
        (&whole, keep(&part)),
        (&shown, keep(&choice(&[2], &["contents:write"]))),
        (
            &shown,
            keep(&choice(&[1], &["contents:write", "issues:write"])),
        ),
        (&shown, keep(&choice(&[1, 2], &["contents:write"]))),
    ] {
        let begun = asked.begin_for(target, keep).await;
        assert_eq!(begun.status, StatusCode::CONFLICT, "{}", begun.body);
    }
    asked.assert_nothing_granted().await;
}

/// Two pages with other choices: each approves what it shows, and `finish` takes the
/// choice from its own ceremony, not from what the browser sends then.
#[tokio::test]
async fn each_ceremony_keeps_its_own_choice() {
    let mut asked = Asked::new().await;
    let wide = asked.begin(&choice(&[1, 2], ALL)).await;
    let narrow = asked.begin(&choice(&[1], &["contents:write"])).await;
    let (ceremony, credential) = TestBroker::sign(&mut asked.passkey, &narrow);
    let path = format!("/approve/{}/finish", asked.token);
    let body = json!({
        "ceremony": ceremony,
        "credential": credential,
        "keep": keep(&choice(&[1, 2], ALL)),
    });
    let done = asked.broker.post_json(&path, &body).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let grant = asked.status().await;
    assert_eq!(
        grant["access"]["permissions"],
        "contents:write,metadata:read"
    );
    let late = asked.finish(&wide).await;
    assert_eq!(late.status, StatusCode::CONFLICT, "{}", late.body);
    assert_eq!(rows(&asked.broker, "grants").await, 1);
}

/// An older client revokes a grant that lacks a repository, so its request keeps them
/// all. Its permissions can still be left out.
#[tokio::test]
async fn a_client_that_does_not_accept_it_loses_no_repository() {
    const FIRST: &str = "/v1/requests";
    let mut asked = quiet(Asked::sent_to(FIRST)).await;
    for (agent, path) in [
        ("bot", FIRST),
        ("bot-2", "/v1/requests?partial=0"),
        ("bot-3", "/v1/requests?partial=true"),
        ("bot-4", "/v1/requests?partial=1&partial=1"),
    ] {
        if path != FIRST {
            asked = asked.by_another(agent, path).await;
        }
        let whole = asked.target(None).await;
        let begun = asked.begin_for(&whole, keep(&choice(&[1], ALL))).await;
        assert_eq!(begun.status, StatusCode::BAD_REQUEST, "{}", begun.body);
        assert_eq!(begun.json()["error"], ALL_REPOSITORIES, "{path}");
        asked.assert_nothing_granted().await;
        let grant = asked.approve(&choice(&[1, 2], &["contents:write"])).await;
        assert_eq!(
            grant["withheld"],
            json!({"permissions": "checks:read,issues:write,pull_requests:write"})
        );
    }
}

/// `partial=1` is no part of the request: the same request without it joins the pending
/// one, with the same fingerprint, and changes nothing about it.
#[tokio::test]
async fn accepting_a_part_is_no_part_of_the_request() {
    for (first, second, accepts) in [
        ("/v1/requests", "/v1/requests?partial=1", 0_i64),
        ("/v1/requests?partial=1", "/v1/requests", 1),
    ] {
        let (broker, key, _upstream) = configured_on_fake().await;
        allow(&broker, LEGACY, "checks:read");
        let body = serde_json::to_value(request()).unwrap();
        let made = broker.api_post_json(&key, first, &body).await.json();
        let joined = broker.api_post_json(&key, second, &body).await.json();
        assert_eq!(made["id"], joined["id"]);
        assert_eq!(made["fingerprint"], joined["fingerprint"]);
        let stored: (i64, String) = sqlx::query_as("SELECT accepts_partial, body FROM requests")
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();
        assert_eq!(stored.0, accepts);
        let stored: CreateRequest = serde_json::from_str(&stored.1).unwrap();
        assert!(matches!(stored.access, Access::GithubToken(_)));
    }
}

/// A request of another kind is approved whole or not at all.
#[tokio::test]
async fn another_kind_of_request_takes_no_choice() {
    let broker = TestBroker::new().await;
    let key = broker.add_agent("bot").await;
    let request = TestBroker::pi_request("look at the logs", Window::H1);
    let (_, token) = ask(&broker, &key, "/v1/requests?partial=1", &request).await;
    let target = broker.page_target_digest(&token).await;
    let begun = broker
        .post_json(
            &format!("/approve/{token}/begin"),
            &json!({"window": Window::H1, "target": target, "keep": keep(&choice(&[1], ALL))}),
        )
        .await;
    assert_eq!(begun.status, StatusCode::BAD_REQUEST, "{}", begun.body);
    let accepts: i64 = sqlx::query_scalar("SELECT accepts_partial FROM requests")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(accepts, 0);
}

#[tokio::test]
async fn a_failed_audit_write_grants_nothing() {
    let mut asked = quiet(Asked::new()).await;
    let part = choice(&[1], &["contents:write"]);
    let begun = asked.begin(&part).await;
    // The last entry the broker writes on its own, so that the log stays as saved here.
    asked.broker.wait_for_audit_kind("notified", 1).await;
    warden_broker::testkit::break_audit_log(&asked.broker.state().pool).await;

    let done = asked.finish(&begun).await;
    assert!(done.status.is_server_error(), "{}", done.body);
    warden_broker::testkit::repair_audit_log(&asked.broker.state().pool).await;
    asked.assert_nothing_granted().await;
    let grant = asked.approve(&part).await;
    assert_eq!(grant["withheld"]["repositories"], json!([REPO_B]));
}

/// The grant and the record of what was left out of it are stored together or not at all.
#[tokio::test]
async fn no_grant_is_stored_without_its_record() {
    let mut asked = Asked::new().await;
    let begun = asked.begin(&choice(&[1], &["contents:write"])).await;
    sqlx::query(
        "CREATE TRIGGER refuse_trim BEFORE INSERT ON trimmed_approvals \
         FOR EACH ROW EXECUTE FUNCTION test_refuse()",
    )
    .execute(&asked.broker.state().pool)
    .await
    .unwrap();
    let done = asked.finish(&begun).await;
    assert!(done.status.is_server_error(), "{}", done.body);
    assert_eq!(rows(&asked.broker, "grants").await, 0);
    assert_eq!(asked.status().await["status"], "pending");
}
