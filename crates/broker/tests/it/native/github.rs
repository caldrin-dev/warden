use super::{CREATE, PROJECT, REPO, approve, decision, intent, use_once};
use crate::policy::{
    backend,
    github_app::{field, full, with_item},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use std::sync::Arc;
use warden_broker::{
    delegate,
    github_app::GithubApi,
    requests::Clock,
    testkit::{
        HttpsUpstream, TestBroker, TestResponse,
        github_app::{RSA2048_PKCS8, token_answer},
        github_app_key,
        upstream::{Gate, Scripted},
    },
};
use warden_broker_proto::DelegateName;
use wiremock::MockServer;

const CLASSIFY: &str = "/v1/delegate/classify";
pub(crate) const TOKEN: &str = "fixture-token-5127";

pub(crate) fn api_of(upstream: &HttpsUpstream) -> GithubApi {
    GithubApi::pinned(
        upstream.origin().parse().unwrap(),
        upstream.origin().parse().unwrap(),
        upstream.ca_pem().as_bytes().to_vec(),
    )
}

pub(super) struct Setup {
    pub b: TestBroker,
    pub key: String,
    pub upstream: HttpsUpstream,
}
impl Setup {
    pub(super) async fn new(permissions: &[Value]) -> Self {
        let upstream = HttpsUpstream::start().await;
        let b = TestBroker::with_github_api(api_of(&upstream)).await;
        b.backend.set_github_app(Some(github_app_key().0));
        Self::enrolled(b, upstream, permissions).await
    }
    /// The App is an item in a Connect server. Its default is only metadata, and without
    /// `extra_permissions` it sets no limit.
    pub(super) async fn with_connect(permissions: &[Value]) -> (Self, MockServer) {
        let mut fields = full(RSA2048_PKCS8);
        fields.push(field("default_permissions", "metadata:read"));
        let connect = with_item(fields).await;
        let upstream = HttpsUpstream::start().await;
        let source = Arc::new(backend(&connect));
        let b = TestBroker::with_secret_backend_and_github_api(source, api_of(&upstream)).await;
        (Self::enrolled(b, upstream, permissions).await, connect)
    }
    async fn enrolled(b: TestBroker, upstream: HttpsUpstream, permissions: &[Value]) -> Self {
        let key = b.add_delegate("controller").await;
        let setup = Self { b, key, upstream };
        setup.allow(permissions).await;
        setup
    }
    /// Let the controller do `permissions` and nothing else.
    pub(super) async fn allow(&self, permissions: &[Value]) {
        let b = &self.b;
        let policy:Vec<_>=permissions.iter().map(|p|json!({"project":PROJECT,"repository":REPO,"repository_id":1001,"permission":p})).collect();
        delegate::configure(
            &b.state().pool,
            &b.state().audit,
            &DelegateName::try_from("controller".to_owned()).unwrap(),
            &serde_json::to_vec(&policy).unwrap(),
            b.clock.now(),
        )
        .await
        .unwrap();
    }
    pub(super) fn answer(&self, permissions: &[(&str, &str)]) {
        self.upstream
            .script_github_token(self.token(REPO, permissions));
    }
    fn token(&self, repo: &str, permissions: &[(&str, &str)]) -> Scripted {
        token_answer(
            TOKEN,
            self.b.clock.now() + 3600,
            &[(1001, repo)],
            permissions,
            "selected",
        )
    }
    pub(super) async fn classify(&self, wire: &Value) -> TestResponse {
        self.b.api_post_json(&self.key, CLASSIFY, wire).await
    }
    async fn approved(&self, n: u32, wire: &Value) -> Value {
        let c = self.classify(wire).await;
        assert_eq!(c.status, 200, "{wire}");
        let i = intent(
            &self.b,
            n,
            c.json()["action"].clone(),
            wire.to_string().as_bytes(),
        );
        approve(&self.b, &self.key, &i).await
    }
}

#[tokio::test]
async fn prior_github_usage_limits_http_fetch_and_push_until_the_hour_boundary() {
    let s = Setup::new(&[
        right("metadata:read"),
        json!({"kind":"fetch"}),
        json!({"kind":"push","prefix":"topic/"}),
    ])
    .await;
    let wire = json!({"repository":REPO,"method":"GET","path":"/repos/example/service"});
    let http = s.approved(1, &wire).await;
    // Model a full rolling window written by the v1 broker before upgrade.
    sqlx::query("WITH RECURSIVE n(i) AS (VALUES(1) UNION ALL SELECT i+1 FROM n WHERE i<$1)
            INSERT INTO native_requests(delegate,nonce,generation,revision,envelope,fingerprint,destination,budget,used,created,expires,state,changed)
            SELECT delegate,'prior-'||i,generation,revision,envelope,fingerprint,destination,'github',$2,created,expires,'consumed',changed
            FROM native_requests CROSS JOIN n WHERE state='approved'")
        .bind(i64::from(warden_broker::requests::MINTS_PER_HOUR))
        .bind(s.b.clock.now()-3599)
        .execute(&s.b.state().pool).await.unwrap();
    for (n, kind) in [(2, "fetch"), (3, "push")] {
        let e = approve(
            &s.b,
            &s.key,
            &intent(&s.b, n, json!({"kind":kind}), b"invalid"),
        )
        .await;
        assert_eq!(use_once(&s.b, &s.key, &e, b"invalid").await.status, 429);
    }
    let bytes = wire.to_string();
    assert_eq!(
        use_once(&s.b, &s.key, &http, bytes.as_bytes()).await.status,
        429
    );
    s.b.clock.advance(1);
    s.answer(&[("metadata", "read")]);
    s.upstream
        .script_route("/repos/example/service", Scripted::with_body(200, "ok"));
    assert_eq!(
        use_once(&s.b, &s.key, &http, bytes.as_bytes()).await.status,
        200
    );
}

/// Give `broker` an App with the legacy default whose owner limits extras to `extras`.
fn limit_extras(broker: &TestBroker, extras: &str) {
    let mut policy = warden_broker::policy::GithubPermissionPolicy::legacy();
    policy.allowed_extras =
        Some(warden_broker_proto::github_permissions::PermissionSet::parse(extras).unwrap());
    broker.backend.set_github_app(Some(
        warden_broker::testkit::github_app::app_with_permissions(policy),
    ));
}

#[tokio::test]
async fn compound_rights_cannot_be_assembled_across_launches() {
    let s = Setup::new(&[]).await;
    let b = &s.b;
    limit_extras(b, "checks:read");
    let action = json!({"kind":"github","method":"GET","path":"/repos/example/service","right":"checks:read,pull_requests:read"});
    let envelope = intent(b, 41, action, b"");
    let scope = |name: &str| json!({"project":PROJECT,"repository":REPO,"repository_id":1001,"permission":right(name),"session":envelope["session"],"generation":envelope["generation"]});
    let mut policy = json!([scope("checks:read"), scope("pull_requests:read")]);
    let name = DelegateName::try_from("controller".to_owned()).unwrap();
    let replace = async |v: Value| {
        delegate::configure(
            &b.state().pool,
            &b.state().audit,
            &name,
            &serde_json::to_vec(&v).unwrap(),
            b.clock.now(),
        )
        .await
    };
    let mut detached = policy.clone();
    detached[1].as_object_mut().unwrap().remove("session");
    assert!(replace(detached).await.is_err());
    for field in ["session", "generation"] {
        let mut bad = policy.clone();
        bad[1][field] = Value::Null;
        assert!(replace(bad).await.is_err());
        let mut separate = policy.clone();
        separate[1][field] = json!(super::OTHER);
        replace(separate).await.unwrap();
        assert_eq!(b.api_post_json(&s.key, CREATE, &envelope).await.status, 403);
    }
    policy[0].as_object_mut().unwrap().remove("generation");
    replace(policy).await.unwrap();
    super::request(b, &s.key, &envelope).await;
    let catalogue = b
        .api_post_json(
            &s.key,
            "/v1/delegate/github/permissions",
            &json!({"project":PROJECT,"repository":REPO}),
        )
        .await;
    assert_eq!(catalogue.status, 403);
    assert!(s.upstream.received().is_empty());
}

fn graph(query: &str, variables: Value) -> Value {
    let mut doc = json!({"query":query});
    doc["variables"] = variables;
    json!({"repository":REPO,"method":"POST","path":"/graphql","body_b64":STANDARD.encode(doc.to_string())})
}

fn right(name: &str) -> Value {
    json!({"kind":"github","right":name})
}

#[tokio::test]
async fn classifies_only_repository_bound_cli_operations_without_network_access() {
    let s = Setup::new(&[right("pull_requests:read")]).await;
    let rest = |p: &str| json!({"repository":REPO,"method":"GET","path":p});
    for (path, permission) in [
        ("", "metadata:read"),
        ("/pulls/12", "pull_requests:read"),
        ("/issues/8/comments", "issues:read"),
        ("/actions/runs", "actions:read"),
        ("/releases/tags/v1.0.0", "contents:read"),
        ("/commits/main/check-runs", "checks:read"),
        ("/commits/main/status", "statuses:read"),
    ] {
        let c = s
            .classify(&rest(&format!("/repos/example/service{path}")))
            .await;
        assert_eq!(c.json()["action"]["right"], permission);
    }
    let query = "query Read($owner:String!,$repo:String!){repository(owner:$owner,name:$repo){pullRequest(number:1){statusCheckRollup:commits(last:1){nodes{commit{statusCheckRollup{contexts(first:20){totalCount}}}}}}}}";
    let vars = json!({"owner":"example","repo":"service"});
    let checks = graph(query, vars.clone());
    let c = s.classify(&checks).await;
    assert_eq!(
        c.json()["action"]["right"],
        "checks:read,pull_requests:read,statuses:read"
    );
    let i = intent(
        &s.b,
        1,
        c.json()["action"].clone(),
        checks.to_string().as_bytes(),
    );
    assert_eq!(s.b.api_post_json(&s.key, CREATE, &i).await.status, 403);
    let full = Setup::new(&[
        right("checks:read"),
        right("pull_requests:read"),
        right("statuses:read"),
    ])
    .await;
    // This App's limit lacks checks and statuses. Isolate both policy layers.
    limit_extras(&full.b, "metadata:read");
    assert_eq!(
        full.b.api_post_json(&full.key, CREATE, &i).await.status,
        403
    );
    for setup in [&s, &full] {
        limit_extras(&setup.b, "checks:read,statuses:read");
    }
    let partial = intent(
        &s.b,
        2,
        c.json()["action"].clone(),
        checks.to_string().as_bytes(),
    );
    assert_eq!(
        s.b.api_post_json(&s.key, CREATE, &partial).await.status,
        403
    );
    full.approved(2, &checks).await;
    let mutation = "mutation Update($input:MergePullRequestInput!){mergePullRequest(input:$input){clientMutationId}}";
    for wire in [
        rest("/repos/example/service-old"),
        rest("/repos/example/service/../other"),
        rest("/repos/example/service/hooks"),
        rest("/repos/example/service/actions/secrets"),
        json!({"repository":REPO,"method":"GET","path":"/repos/example/service","authorization":"Bearer unwanted"}),
        json!({"repository":REPO,"method":"GET","path":"/repos/example/service","query":"page=1&page=2"}),
        graph(query, json!({"owner":"other","repo":"service"})),
        graph(
            "{a:repository(owner:\"example\",name:\"service\"){id} b:repository(owner:\"example\",name:\"other\"){id}}",
            Value::Null,
        ),
        graph(
            "query PullRequestByNumber { viewer { login } }",
            Value::Null,
        ),
        graph(
            "query A { viewer{login}} query B { viewer{login}}",
            Value::Null,
        ),
        graph(
            "mutation X($input:AddCommentInput!){deleteRepository(input:$input){clientMutationId}}",
            vars,
        ),
        graph(
            mutation,
            json!({"input":{"pullRequestId":"PR_target","mergeMethod":"MERGE"}}),
        ),
        graph(
            "mutation X($input:CreatePullRequestInput!){createPullRequest(input:$input){pullRequest{id}}}",
            json!({"input":{"repositoryId":"r","baseRefName":"main","headRefName":"other:work","title":"x"}}),
        ),
    ] {
        assert!(s.classify(&wire).await.status.is_client_error(), "{wire}");
    }
    assert!(s.upstream.received().is_empty());
}

#[tokio::test]
async fn explicit_rest_routes_need_each_right_and_the_exact_method_and_path_for_this_launch() {
    let s = Setup::new(&[]).await;
    let b = &s.b;
    let path = "/repos/example/service/issues/7/timeline";
    let body = br#"{"query":[["per_page","5"]],"body_b64":""}"#;
    let action = json!({"kind":"github_rest","method":"GET","path":path,"right":"issues:read,pull_requests:read"});
    let envelope = intent(b, 1, action.clone(), body);
    let scope = |permission: Value| json!({"project":PROJECT,"repository":REPO,"repository_id":1001,"permission":permission,"session":envelope["session"],"generation":envelope["generation"]});
    let policy = json!([
        scope(json!({"kind":"github_rest","method":"GET","path":path,"right":"issues:read"})),
        scope(
            json!({"kind":"github_rest","method":"GET","path":path,"right":"pull_requests:read"})
        )
    ]);
    let name = DelegateName::try_from("controller".to_owned()).unwrap();
    let apply = async |p: &Value| {
        delegate::configure(
            &b.state().pool,
            &b.state().audit,
            &name,
            &serde_json::to_vec(p).unwrap(),
            b.clock.now(),
        )
        .await
    };
    let mut shared = policy.clone();
    shared[0].as_object_mut().unwrap().remove("generation");
    assert!(apply(&shared).await.is_err());
    for name in [
        "administration:write",
        "new_permission:read",
        "issues:admin",
    ] {
        let mut sensitive = policy.clone();
        sensitive[0]["permission"]["right"] = json!(name);
        assert!(apply(&sensitive).await.is_err());
    }
    let mut split = policy.clone();
    split[1]["permission"]["path"] = json!("/repos/example/service/labels");
    apply(&split).await.unwrap();
    assert_eq!(b.api_post_json(&s.key, CREATE, &envelope).await.status, 403);
    apply(&policy).await.unwrap();
    for (n, k, v) in [
        (2, "method", "DELETE"),
        (3, "path", "/repos/example/service/issues/8/timeline"),
        (4, "path", "/repos/other/service/issues/7/timeline"),
        (5, "right", "administration:write"),
        (6, "right", "issues:read,issues:write"),
        (7, "right", "new_permission:read"),
    ] {
        let mut bad = action.clone();
        bad[k] = json!(v);
        assert!(
            b.api_post_json(&s.key, CREATE, &intent(b, n, bad, body))
                .await
                .status
                .is_client_error()
        );
    }
    let other = json!({"kind":"github","method":"GET","path":"/repos/example/service/issues","right":"issues:read"});
    assert_eq!(
        b.api_post_json(&s.key, CREATE, &intent(b, 10, other, body))
            .await
            .status,
        403
    );
    let get_body = br#"{"query":[],"body_b64":"e30="}"#;
    let grant = approve(b, &s.key, &intent(b, 11, action.clone(), get_body)).await;
    assert_eq!(use_once(b, &s.key, &grant, get_body).await.status, 400);
    let invalid = br#"{"query":[["access_token","disallowed"]],"body_b64":""}"#;
    let grant = approve(b, &s.key, &intent(b, 8, action.clone(), invalid)).await;
    assert_eq!(use_once(b, &s.key, &grant, invalid).await.status, 400);
    assert!(s.upstream.received().is_empty());
    let grant = approve(b, &s.key, &intent(b, 9, action, body)).await;
    s.answer(&[("issues", "read"), ("pull_requests", "read")]);
    s.upstream.script_route(
        &format!("{path}?per_page=5"),
        Scripted::with_body(200, "[]"),
    );
    let response = use_once(b, &s.key, &grant, body).await;
    assert_eq!(response.status, 200, "{}", response.body);
    let calls = s.upstream.received();
    let requested: Value = serde_json::from_slice(&calls[0].body).unwrap();
    assert_eq!(
        requested["permissions"],
        json!({"issues":"read","pull_requests":"read","metadata":"read"})
    );
    assert_eq!(
        calls[1].path_and_query,
        "/repos/example/service/issues/7/timeline?per_page=5"
    );
}

#[tokio::test]
async fn a_launch_can_use_an_explicit_json_route_outside_the_classifier() {
    let s = Setup::new(&[]).await;
    let path = "/repos/example/service/labels";
    let payload = br#"{"name":"urgent","color":"ff0000"}"#;
    let body = json!({"query":[],"body_b64":STANDARD.encode(payload)}).to_string();
    let action = json!({"kind":"github_rest","method":"POST","path":path,"right":"issues:write"});
    let e = intent(&s.b, 12, action.clone(), body.as_bytes());
    let policy = json!([{"project":PROJECT,"repository":REPO,"repository_id":1001,"session":e["session"],"generation":e["generation"],"permission":action}]);
    delegate::configure(
        &s.b.state().pool,
        &s.b.state().audit,
        &DelegateName::try_from("controller".to_owned()).unwrap(),
        &serde_json::to_vec(&policy).unwrap(),
        s.b.clock.now(),
    )
    .await
    .unwrap();
    let grant = approve(&s.b, &s.key, &e).await;
    s.answer(&[("issues", "write")]);
    s.upstream
        .script_route(path, Scripted::with_body(201, "{}"));
    assert_eq!(
        use_once(&s.b, &s.key, &grant, body.as_bytes()).await.status,
        200
    );
    let calls = s.upstream.received();
    assert_eq!(calls[1].method, "POST");
    assert_eq!(calls[1].body, payload);
}

#[tokio::test]
async fn github_mint_is_exact_and_a_renamed_repository_is_not_contacted() {
    let s = Setup::new(&[right("metadata:read")]).await;
    let wire =
        json!({"repository":REPO,"method":"GET","path":"/repos/example/service","query":"page=2"});
    let data = wire.to_string();
    let e = s.approved(1, &wire).await;
    s.answer(&[("metadata", "read")]);
    s.upstream.script_route(
        "/repos/example/service?page=2",
        Scripted::with_body(200, format!("ok {TOKEN}"))
            .header(
                "link",
                "<https://api.github.com/repos/example/service?page=3>; rel=\"next\"",
            )
            .header("set-cookie", "unwanted=1"),
    );
    let response = use_once(&s.b, &s.key, &e, data.as_bytes()).await;
    assert_eq!(response.status, 200, "{}", response.body);
    let result = response.json();
    assert_eq!(result["redactions"], 1);
    assert!(result["headers"].to_string().contains("page=3"));
    assert!(!response.body.contains("unwanted"));
    let sent = s.upstream.received();
    assert_eq!(sent.len(), 2);
    let request: Value = serde_json::from_slice(&sent[0].body).unwrap();
    assert_eq!(request["repository_ids"], json!([1001]));
    assert_eq!(sent[1].headers["authorization"], format!("Bearer {TOKEN}"));
    for (n, repo, rights) in [
        (2, "example/renamed", ("metadata", "read")),
        (3, REPO, ("contents", "write")),
    ] {
        let grant = s.approved(n, &wire).await;
        s.upstream.script_github_token(s.token(repo, &[rights]));
        assert!(
            use_once(&s.b, &s.key, &grant, data.as_bytes())
                .await
                .status
                .is_server_error()
        );
    }
    assert_eq!(s.upstream.received().len(), 4);
    assert!(
        !serde_json::to_string(&s.b.audit_entries().await)
            .unwrap()
            .contains(TOKEN)
    );
}

#[tokio::test]
async fn graph_mutation_requires_the_approved_repository_and_is_never_replayed() {
    let s = Setup::new(&[right("pull_requests:write")]).await;
    let wire = graph(
        "mutation New($input:CreatePullRequestInput!){createPullRequest(input:$input){pullRequest{id url}}}",
        json!({"input":{"repositoryId":"R_test","baseRefName":"main","headRefName":"work","title":"test"}}),
    );
    let data = wire.to_string();
    for (n, repo, id, status) in [
        (1, "example/another", "R_test", 403),
        (2, REPO, "R_another", 403),
        (3, REPO, "R_test", 200),
    ] {
        let grant = s.approved(n, &wire).await;
        s.answer(&[("pull_requests", "write")]);
        s.upstream.script_route(
            "/graphql",
            Scripted::with_body(
                200,
                json!({"data":{"node":{"id":id,"nameWithOwner":repo}}}).to_string(),
            ),
        );
        if status == 200 {
            s.upstream.script_route(
                "/graphql",
                Scripted::with_body(
                    200,
                    r#"{"data":{"createPullRequest":{"pullRequest":{"id":"PR_one"}}}}"#,
                ),
            );
        }
        let resp = use_once(&s.b, &s.key, &grant, data.as_bytes()).await;
        assert_eq!(resp.status, status);
        assert_eq!(
            use_once(&s.b, &s.key, &grant, data.as_bytes()).await.status,
            409
        );
    }
    let sent = s.upstream.received();
    assert_eq!(sent.len(), 7);
    let mutation: Value = serde_json::from_slice(&sent[6].body).unwrap();
    assert_eq!(mutation["variables"]["input"]["headRefName"], "work");
}

#[tokio::test]
async fn account_fields_cannot_leave_the_repository_through_fragments() {
    let s = Setup::new(&[right("issues:read")]).await;
    for query in [
        r#"{repository(owner:"example",name:"service"){owner{...on User{issues(first:1){totalCount}}}}}"#,
        r#"fragment A on User {pullRequests(first:1){totalCount}} query {repository(owner:"example",name:"service"){issue(number:1){author{...A}}}}"#,
        r#"fragment A on User {...B} fragment B on User {...A} query {repository(owner:"example",name:"service"){owner{...A}}}"#,
        r#"{repository(owner:"example",name:"service"){issue(number:1){assignees(first:3){nodes{other:issues(first:1){totalCount}}}}}}"#,
    ] {
        assert!(
            s.classify(&graph(query, Value::Null))
                .await
                .status
                .is_client_error(),
            "{query}"
        );
    }
    assert!(s.upstream.received().is_empty());
}

#[tokio::test]
async fn a_policy_cut_during_mint_stops_the_next_repository_request() {
    use warden_broker::policy::GithubPermissionPolicy;
    use warden_broker_proto::github_permissions::PermissionSet;
    let s = Setup::new(&[right("pull_requests:read")]).await;
    let wire = json!({"repository":REPO,"method":"GET","path":"/repos/example/service/pulls"});
    let e = s.approved(1, &wire).await;
    let gate = Gate::new();
    s.upstream
        .script_github_token(s.token(REPO, &[("pull_requests", "read")]).held_by(&gate));
    let change = async {
        tokio::time::timeout(
            warden_broker::test_wait::HANG,
            s.upstream.wait_for_github_token_calls(1),
        )
        .await
        .unwrap();
        s.b.backend
            .set_github_permissions(Some(GithubPermissionPolicy {
                default: PermissionSet::metadata_only(),
                allowed_extras: Some(PermissionSet::metadata_only()),
            }));
        gate.open();
    };
    let data = wire.to_string();
    let (resp, ()) = tokio::join!(use_once(&s.b, &s.key, &e, data.as_bytes()), change);
    assert_eq!(s.upstream.received().len(), 1);
    assert_eq!(resp.status, 403);
}

#[tokio::test]
async fn revoke_during_github_mint_prevents_the_outgoing_repository_call() {
    let s = Setup::new(&[right("metadata:read")]).await;
    let wire = json!({"repository":REPO,"method":"GET","path":"/repos/example/service"});
    let e = s.approved(1, &wire).await;
    let gate = Gate::new();
    s.upstream
        .script_github_token(s.token(REPO, &[("metadata", "read")]).held_by(&gate));
    let data = wire.to_string();
    let revoke = async {
        tokio::time::timeout(
            warden_broker::test_wait::HANG,
            s.upstream.wait_for_github_token_calls(1),
        )
        .await
        .unwrap();
        assert_eq!(decision(&s.b, &s.key, &e, "revoke").await.status, 200);
        gate.open();
    };
    let (resp, ()) = tokio::join!(use_once(&s.b, &s.key, &e, data.as_bytes()), revoke);
    assert_eq!(resp.status, 410);
    assert_eq!(s.upstream.received().len(), 1);
}
