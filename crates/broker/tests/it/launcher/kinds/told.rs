//! What the owner and the audit log are told of a trusted app's call, and what nobody can do with
//! one.

use axum::http::StatusCode;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};
use ssh_key::Algorithm;
use warden_broker::requests::{Clock as _, RequestLimits, remove_app};
use warden_broker::testkit::{TestBroker, TestLauncher};
use warden_broker_proto::launch::call::CallAction;
use warden_broker_proto::{Id, Window};

use super::super::launches::commits_in;
use super::{RIGHT, ask, status_of};

/// The page at `path`, which must come up.
async fn page(broker: &TestBroker, path: &str) -> String {
    let page = broker.get(path).await;
    assert_eq!(page.status, StatusCode::OK, "{path}: {}", page.body);
    page.body
}

async fn remove(broker: &TestBroker, name: &str) {
    let now = broker.clock.now();
    let removed = remove_app(&broker.state().pool, &name.parse().unwrap(), None, now).await;
    removed.unwrap();
}

/// A removed app leaves its name free for another, so the name alone does not say which one asked.
#[tokio::test]
async fn the_audit_log_tells_two_apps_of_one_name_in_turn_apart() {
    let broker = TestBroker::new().await;
    let project = Id::random().to_string();
    let mut apps = Vec::new();
    for last in ["first", "second"] {
        let launcher = TestLauncher::new(&broker, "desk-app", &commits_in(&[&project])).await;
        let launch = launcher.register(&Id::random()).await;
        ask(&launcher, &launch, last).await;
        apps.push(json!(launcher.id().await));
        if last == "first" {
            remove(&broker, "desk-app").await;
        }
    }
    assert_ne!(apps[0], apps[1]);
    let created = broker.audit_events("request_created").await;
    let (of_apps, of_agents): (Vec<Value>, Vec<Value>) = created
        .into_iter()
        .partition(|event| event["agent"] == "desk-app");
    let named: Vec<_> = of_apps
        .iter()
        .map(|event| event["app_id"].clone())
        .collect();
    assert_eq!(named, apps);
    // Those that asked to trust the apps.
    assert_ne!(of_agents, [] as [Value; 0]);
    for event in of_agents {
        assert!(event.get("app_id").is_none(), "{event}");
    }

    // History has the calls of both under the one name, which two apps never have at once.
    let history = page(&broker, "/history?agent=desk-app").await;
    for last in ["first", "second"] {
        assert!(history.contains(&format!("service/{last}")), "{history}");
    }
    let second = sqlx::query(
        "INSERT INTO trusted_apps (id, name, public_key, key_fingerprint, created_at)
         VALUES ('other', 'desk-app', 'other', 'SHA256:other', 1)",
    );
    let refused = second.execute(&broker.state().pool).await.unwrap_err();
    let refused = refused.into_database_error().unwrap();
    assert_eq!(refused.constraint(), Some("trusted_apps_name"));
}

/// `warden-server agent revoke` would end nothing of an app, so the page says what does.
#[tokio::test]
async fn a_damaged_call_of_an_app_ends_as_the_page_says() {
    for is_removed in [false, true] {
        damaged_call_ends(is_removed).await;
    }
}

async fn damaged_call_ends(is_removed: bool) {
    let broker = TestBroker::new().await;
    let project = Id::random().to_string();
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[&project])).await;
    let launch = launcher.register(&Id::random()).await;
    ask(&launcher, &launch, "waiting").await;
    let approved = ask(&launcher, &launch, "approved").await;
    launcher.approve_call(&approved).await;
    let mut conn = broker.state().pool.acquire().await.unwrap();
    // As damage does, which keeps to no foreign key.
    sqlx::raw_sql(
        "SET session_replication_role = replica;
         UPDATE proxy_operations SET request_id = 'planted-approved';
         UPDATE requests SET id = 'planted-' || status, body = 'planted'
             WHERE launcher_app IS NOT NULL;
         SET session_replication_role = origin",
    )
    .execute(&mut *conn)
    .await
    .unwrap();
    drop(conn);

    for (path, ends) in [
        ("/pending", "It ends by itself when it expires."),
        ("/grants", "warden-server app remove desk-app"),
    ] {
        let page = page(&broker, path).await;
        assert_eq!(page.matches("Unreadable").count(), 1, "{path}: {page}");
        assert!(!page.contains("planted"), "{path}: {page}");
        assert!(!page.contains("agent revoke"), "{path}: {page}");
        assert!(page.contains(ends), "{path}: {page}");
    }
    if is_removed {
        remove(&broker, "desk-app").await;
    } else {
        broker.clock.advance(1_800);
        broker.state().requests.sweep_expired().await.unwrap();
    }
    for path in ["/pending", "/grants"] {
        let page = page(&broker, path).await;
        assert!(!page.contains("Unreadable"), "{path}: {page}");
    }
    let waiting: i64 = sqlx::query_scalar("SELECT count(*) FROM requests WHERE status = 'pending'")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(waiting, 0);
}

/// The owner reads what the app wrote as text.
#[tokio::test]
async fn what_an_app_wrote_is_no_markup_on_the_pages() {
    let broker = TestBroker::new().await;
    let project = Id::random().to_string();
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[&project])).await;
    let launch = launcher.register(&Id::random()).await;
    let mut access = launcher.call(&launch, "POST", "/", RIGHT).await;
    access.project_label = "<i>label</i>".parse().unwrap();
    access.action = CallAction::Github {
        method: "POST".to_owned(),
        path: "/repos/example/service/<u>path</u>".to_owned(),
        right: RIGHT.to_owned(),
    };
    let asked = launcher.ask_because("<b>goal</b>", access).await.unwrap();
    let shows = async |path: &str| {
        let page = page(&broker, path).await;
        for (tag, text) in [("b", "goal"), ("i", "label"), ("u", "path")] {
            let raw = format!("<{tag}>{text}");
            assert!(!page.contains(&raw), "{path}: {page}");
            let escaped = format!("&lt;{tag}&gt;{text}&lt;/{tag}&gt;");
            assert!(page.contains(&escaped), "{path}: {page}");
        }
    };
    shows("/pending").await;
    shows("/history").await;
    launcher.approve_call(&asked).await;
    shows("/grants").await;
}

/// The limits count what an agent asks for.
#[tokio::test]
async fn the_calls_of_an_app_take_no_place_of_an_agent() {
    let broker = TestBroker::with_request_limits(RequestLimits {
        max_pending: 1,
        ..RequestLimits::default()
    })
    .await;
    let project = Id::random().to_string();
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[&project])).await;
    let launch = launcher.register(&Id::random()).await;
    for last in ["first", "second"] {
        ask(&launcher, &launch, last).await;
    }
    let key = broker.add_agent("other-agent").await;
    let mut asked = Vec::new();
    for request in [
        TestBroker::pi_request("nightly run", Window::M15),
        TestBroker::commit_signing_request("nightly run", Window::M15),
    ] {
        let request = serde_json::to_value(request).unwrap();
        let answer = broker.api_post_json(&key, "/v1/requests", &request).await;
        asked.push(answer.status);
    }
    assert_eq!(asked, [StatusCode::CREATED, StatusCode::TOO_MANY_REQUESTS]);
}

/// A rule is of an agent, and the broker has nothing of the call to make one from.
#[tokio::test]
async fn no_rule_is_made_from_the_call_of_an_app() {
    let broker = TestBroker::new().await;
    let project = Id::random().to_string();
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[&project])).await;
    let launch = launcher.register(&Id::random()).await;
    let call = ask(&launcher, &launch, "issues").await;
    let review = broker
        .get(&format!("/approve/{}/automatic", call.link))
        .await;
    assert_eq!(review.status, StatusCode::BAD_REQUEST, "{}", review.body);
    let input = json!({
        "rule": {"installation": null, "scheduled": null, "agent": "desk-app",
                 "repositories": [], "extras": null, "cap": "15m", "expires_at": null,
                 "replace": null},
        "approval": {"token": call.link, "window": "15m"},
    });
    let begin = json!({"input": input, "digest": "0".repeat(64)});
    let begin = broker.post_json("/automatic/begin", &begin).await;
    for refused in [review, begin] {
        let said = &refused.body;
        assert!(refused.status.is_client_error(), "{said}");
        assert!(said.contains("does not hold this call"), "{said}");
    }
    let rules: i64 = sqlx::query_scalar("SELECT count(*) FROM automatic_rules")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(rules, 0);
    assert_eq!(status_of(&broker, &call).await, "pending");
}

/// An agent that has the envelope of the call, whatever it is worth, learns and ends nothing.
#[tokio::test]
async fn no_agent_names_the_operation_of_an_app() {
    let broker = TestBroker::new().await;
    let signer = broker
        .add_signing_agent("other-agent", Algorithm::Ed25519)
        .await;
    let project = Id::random().to_string();
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[&project])).await;
    let launch = launcher.register(&Id::random()).await;
    let waiting = ask(&launcher, &launch, "waiting").await;
    let approved = ask(&launcher, &launch, "approved").await;
    launcher.approve_call(&approved).await;
    for call in [&waiting, &approved] {
        let before = status_of(&broker, call).await;
        let named = STANDARD.encode(launcher.operation(call).encode());
        let body = json!({ "operation_b64": named }).to_string();
        for action in ["status", "cancel", "abandon"] {
            let path = format!("/v1/launch/{action}");
            let answer = broker
                .api_signed(&signer, "other-agent", "POST", &path, body.as_bytes())
                .await;
            assert_eq!(answer.status, StatusCode::FORBIDDEN, "{path}");
        }
        assert_eq!(status_of(&broker, call).await, before);
    }
    let stopped: i64 = sqlx::query_scalar("SELECT count(*) FROM proxy_operations WHERE stopped")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(stopped, 0);
}

/// Access ends an approved call, and History says so, or else what became of it.
#[tokio::test]
async fn the_owner_revokes_an_approved_call_and_reads_what_became_of_it() {
    let broker = TestBroker::new().await;
    let project = Id::random().to_string();
    let launcher = TestLauncher::stored(&broker, "desk-app", &commits_in(&[&project])).await;
    let launch = launcher.register(&Id::random()).await;
    let history = async |last: &str| {
        let history = page(&broker, "/history").await;
        let mut rows = history.split("<tr>");
        let row = rows.find(|row| row.contains(&format!("service/{last}")));
        row.unwrap().to_owned()
    };

    let revoked = ask(&launcher, &launch, "revoked").await;
    launcher.approve_call(&revoked).await;
    let revoke = format!("/requests/{}/revoke", revoked.request);
    let button = format!(r#"data-request="{}""#, revoked.request);
    assert!(page(&broker, "/grants").await.contains(&button));
    let answer = broker.post_json(&revoke, &json!({})).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    assert!(!page(&broker, "/grants").await.contains(&button));
    let row = history("revoked").await;
    for said in ["<span class=\"chip\">Approved</span>", "Revoked "] {
        assert!(row.contains(said), "{row}");
    }

    let sent = ask(&launcher, &launch, "sent").await;
    launcher.approve_call(&sent).await;
    for (change, said) in [
        ("phase = 'consumed'", "Call started, no answer yet"),
        (
            "phase = 'completed', http_status = 403",
            "GitHub refused it (403)",
        ),
        (
            "phase = 'completed', http_status = 502",
            "GitHub answered with an error (502)",
        ),
    ] {
        let sql = format!("UPDATE proxy_operations SET {change} WHERE request_id = $1");
        let changed = sqlx::query(sqlx::AssertSqlSafe(sql))
            .bind(sent.request.as_str())
            .execute(&broker.state().pool)
            .await
            .unwrap();
        assert_eq!(changed.rows_affected(), 1);
        let row = history("sent").await;
        assert!(row.contains(said), "{said}: {row}");
        assert!(row.contains("Can modify: issues"), "{row}");
    }
}
