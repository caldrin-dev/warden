//! warden-47s. Exercise discovery through both authenticated routers.
use super::{PROJECT, REPO, github::Setup};
use serde_json::{Value, json};
use warden_broker::{
    delegate,
    requests::Clock as _,
    testkit::{
        github_app::token_answer,
        upstream::{Gate, Scripted},
    },
};
use warden_broker_proto::DelegateName;

const PATH: &str = "/v1/delegate/github/permissions";
const MATRIX: &str = "/repos/github/docs/contents/src/github-apps/data/fpt-2022-11-28/server-to-server-permissions.json";
const SCHEMA: &str =
    "/repos/github/rest-api-description/contents/descriptions/api.github.com/api.github.com.json";

fn query() -> Value {
    json!({"project":PROJECT,"repository":REPO})
}

async fn setup() -> Setup {
    Setup::new(&[
        json!({"kind":"github","right":"contents:read"}),
        json!({"kind":"github","right":"issues:write"}),
    ])
    .await
}

fn registration(s: &Setup) {
    s.upstream.script_route("/app",Scripted::with_body(200,json!({
        "id":123_456,"client_id":"hidden-client","permissions":{
          "contents":"write","metadata":"read","issues":"write","new_on_github":"write","not_accepted":"read","repository_projects":"admin"
        }
    }).to_string()));
}

fn installation(s: &Setup, access: &str) {
    s.upstream.script_github_installation(Scripted::with_body(200,json!({
        "id":7_654_321,"app_id":123_456,"account":{"login":"EXAMPLE"},"suspended_at":null,
        "permissions":{"contents":"write","metadata":"read","issues":access,"new_on_github":"write","unrecognized":"custom","repository_projects":"admin"}
    }).to_string()));
}

fn public_feeds(s: &Setup) {
    s.upstream.script_route(MATRIX,Scripted::with_body(200,json!({
        "absent":{"displayTitle":"Organization permissions for a test","permissions":[{"access":"read"}]},
        "contents":{"displayTitle":"Repository permissions for a test","permissions":[{"access":"write"}]}
    }).to_string()));
    s.upstream.script_route(
        SCHEMA,
        Scripted::with_body(
            200,
            json!({
                "components":{"schemas":{"app-permissions":{"properties":{
                     "contents":{"enum":["read","write"]},"issues":{"enum":["read","write"]},
                     "schema_only":{"enum":["write"]},"repository_projects":{"enum":["read","write","admin"]}
                }}}}
            })
            .to_string(),
        ),
    );
}

fn row<'a>(json: &'a Value, name: &str) -> &'a Value {
    json["catalogue"]["permissions"]
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["name"] == name)
        .unwrap()
}

#[tokio::test]
async fn live_levels_are_bounded_by_installation_policy_and_exact_delegation() {
    let s = setup().await;
    s.answer(&[("metadata", "read")]);
    registration(&s);
    installation(&s, "write");
    public_feeds(&s);
    let first = s.b.api_post_json(&s.key, PATH, &query()).await;
    assert_eq!(first.status, 200, "{}", first.body);
    for private in [
        "hidden-client",
        "fixture-token",
        "7654321",
        "123456",
        "Authorization",
    ] {
        assert!(!first.body.contains(private));
    }
    let first = first.json();
    assert_eq!(first["catalogue"]["referenceComplete"], true);
    assert_eq!(first["catalogue"]["checkedAt"], s.b.clock.now());
    assert_eq!(row(&first, "contents")["delegated"], json!(["read"]));
    assert_eq!(row(&first, "issues")["delegated"], json!(["write"]));
    assert_eq!(row(&first, "new_on_github")["installed"], "write");
    assert_eq!(row(&first, "new_on_github")["delegated"], json!([]));
    assert_eq!(row(&first, "schema_only")["levels"], json!(["write"]));
    assert_eq!(
        row(&first, "repository_projects")["sensitive"],
        json!(["admin"])
    );
    assert_eq!(row(&first, "absent")["scope"], "organization");
    assert_eq!(row(&first, "not_accepted")["app"], "read");
    assert!(row(&first, "not_accepted")["installed"].is_null());
    assert_eq!(row(&first, "unrecognized")["unrecognized"], true);
    // Public documentation never receives an App credential.
    let public: Vec<_> = s
        .upstream
        .received()
        .into_iter()
        .filter(|r| r.path_and_query.starts_with("/repos/github/"))
        .collect();
    assert_eq!(public.len(), 2);
    assert!(
        public
            .iter()
            .all(|r| !r.headers.contains_key("authorization"))
    );
    for level in ["write", "read"] {
        s.answer(&[("metadata", "read")]);
        registration(&s);
        installation(&s, level);
        let refreshed = s.b.api_post_json(&s.key, PATH, &query()).await.json();
        assert_eq!(refreshed["catalogue"]["referenceComplete"], true);
        assert_eq!(row(&refreshed, "issues")["installed"], level);
        if level == "write" {
            assert_eq!(first["revision"], refreshed["revision"]);
        } else {
            assert_ne!(first["revision"], refreshed["revision"]);
            assert_eq!(row(&refreshed, "issues")["delegated"], json!([]));
        }
    }
}

#[tokio::test]
async fn discovery_is_bound_to_a_live_controller_project_and_repository_id() {
    let s = setup().await;
    let other = s.b.add_delegate("other").await;
    let agent = s.b.add_agent("agent").await;
    for identity in [&other, &agent] {
        assert!(
            !s.b.api_post_json(identity, PATH, &query())
                .await
                .status
                .is_success()
        );
    }
    for body in [
        json!({"project":PROJECT,"repository":"example/elsewhere"}),
        json!({"project":"11111111-1111-4111-8111-111111111111","repository":REPO}),
        json!({"project":PROJECT,"repository":REPO,"owner":"elsewhere"}),
    ] {
        assert!(
            !s.b.api_post_json(&s.key, PATH, &body)
                .await
                .status
                .is_success()
        );
    }
    assert!(s.upstream.received().is_empty());
    s.upstream.script_github_token(token_answer(
        "discarded",
        s.b.clock.now() + 3600,
        &[(1002, REPO)],
        &[("metadata", "read")],
        "selected",
    ));
    assert_eq!(s.b.api_post_json(&s.key, PATH, &query()).await.status, 403);
}

#[tokio::test]
async fn an_in_flight_policy_change_invalidates_the_catalogue() {
    let s = setup().await;
    let gate = Gate::new();
    s.upstream.script_github_token(
        token_answer(
            "discarded",
            s.b.clock.now() + 3600,
            &[(1001, REPO)],
            &[("metadata", "read")],
            "selected",
        )
        .held_by(&gate),
    );
    registration(&s);
    installation(&s, "write");
    public_feeds(&s);
    let change = async {
        tokio::time::timeout(
            warden_broker::test_wait::HANG,
            s.upstream.wait_for_github_token_calls(1),
        )
        .await
        .unwrap();
        delegate::configure(
            &s.b.state().pool,
            &s.b.state().audit,
            &DelegateName::try_from("controller".to_owned()).unwrap(),
            b"[]",
            s.b.clock.now(),
        )
        .await
        .unwrap();
        gate.open();
    };
    let body = query();
    let (response, ()) = tokio::join!(s.b.api_post_json(&s.key, PATH, &body), change);
    assert_eq!(response.status, 403);
    assert!(!response.body.contains("permissions"));
}

#[tokio::test]
async fn owner_discovery_distinguishes_partial_documentation_from_lost_authority() {
    let s = setup().await;
    let endpoint = "/automatic/github-permissions?owner=example";
    registration(&s);
    installation(&s, "write");
    let result = s.b.get(endpoint).await;
    assert_eq!(result.status, 200, "{}", result.body);
    let document = result.json();
    assert_eq!(document["catalogue"]["referenceComplete"], false);
    assert_eq!(row(&document, "new_on_github")["levels"], json!(["write"]));
    assert_eq!(row(&document, "contents")["delegated"], json!([]));
    for invalid in [
        r#"{"id":7654321,"app_id":123456,"account":{"login":"elsewhere"},"permissions":{"metadata":"read"}}"#,
        r#"{"id":7654321,"app_id":123456,"account":{"login":"example"},"permissions":{"metadata":"read","issues":"read","issues":"write"}}"#,
        r#"{"id":7654321,"app_id":123456,"account":{"login":"example"},"suspended_at":"2026-01-01","permissions":{"metadata":"read"}}"#,
        r#"{"id":7654321,"app_id":999,"account":{"login":"example"},"permissions":{"metadata":"read"}}"#,
    ] {
        registration(&s);
        s.upstream
            .script_github_installation(Scripted::with_body(200, invalid));
        let denied = s.b.get(endpoint).await;
        assert!(!denied.status.is_success());
        assert!(!denied.body.contains("elsewhere"));
    }
}
