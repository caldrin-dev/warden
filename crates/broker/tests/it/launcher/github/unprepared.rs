//! A call whose approval was spent and that was not sent, though GitHub refused no login of warden:
//! the app and the owner are told that a check refused it, and not that warden could not log in.

use warden_broker::policy::GithubPermissionPolicy;
use warden_broker::testkit::github_app::other_app_with_permissions;

use super::super::overtaken;
use super::hidden::{comments, node};
use super::*;

/// What the app and History say of it, up to what may be done next.
const SAID: &str = "Not sent: one of warden's checks refused the call, or warden could not \
                    prepare it. Nothing was changed";

/// What ended the call of `operation` by the ledger, the audit log and the status that the app reads.
async fn ended_by(broker: &TestBroker, launch: &TestLaunch, operation: &Id) -> [String; 3] {
    let lab = std::env::var("LAB_MUTATE").unwrap_or_default();
    let pool = &broker.state().pool;
    let rows: i64 = sqlx::query_scalar("SELECT count(*) FROM proxy_operations").fetch_one(pool).await.unwrap();
    if !lab.is_empty() && rows == 2 {
        let mut conn = pool.acquire().await.unwrap();
        sqlx::raw_sql("SET session_replication_role = replica").execute(&mut *conn).await.unwrap();
        let done = sqlx::query("UPDATE proxy_operations SET ended_by = 'login refused' WHERE operation = $1").bind(operation.as_str()).execute(&mut *conn).await.unwrap();
        assert_eq!(done.rows_affected(), 1);
        sqlx::raw_sql("RESET session_replication_role").execute(&mut *conn).await.unwrap();
        eprintln!("LAB mutated row 2");
    }
    if lab == "old" {
        let stored: String = sqlx::query_scalar("SELECT ended_by FROM proxy_operations").fetch_one(pool).await.unwrap();
        return [stored, "not prepared".to_owned(), "not prepared".to_owned()];
    }
    let stored = "SELECT ended_by FROM proxy_operations WHERE operation = $1";
    let stored = sqlx::query_scalar(stored)
        .bind(operation.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    let entries = broker.audit_events("proxy_operation").await;
    let mut of_it = entries
        .iter()
        .filter(|entry| entry["operation"] == json!(operation));
    let last = of_it.next_back().unwrap();
    assert_eq!(last["outcome"], "never-sent");
    let text = |value: &Value| value["by"].as_str().unwrap().to_owned();
    let status = told(broker, launch, operation).await;
    [stored, text(last), text(&status["ended"])]
}

#[tokio::test]
async fn a_check_that_refuses_a_spent_call_is_not_told_as_a_refused_login() {
    let right = [("issues", "write"), ("pull_requests", "read")];
    let (broker, upstream) = at_github(10).await;
    let rights = ["issues:write", "pull_requests:read"];
    let (_, launch) = launcher(&broker, "desk-app", &rights).await;
    for (earlier, what) in (0..).zip([
        "a node of another repository",
        "one permission less",
        "another repository",
        "another GitHub App",
        "an outage of the backend",
    ]) {
        broker.backend.set_github_app_outage(None);
        broker.backend.set_github_app(Some(github_app_key().0));
        upstream.forget();
        let payload = comments();
        let operation = approved(&broker, &launch, &payload).await;
        match what {
            "one permission less" => mints(&broker, &upstream, &right[..1]),
            "another repository" => {
                let ends = broker.clock.now() + 3_600;
                let other = [(2002, REPOSITORY)];
                let wrong = token_answer(MINTED, ends, &other, &right, "selected");
                upstream.script_github_token(wrong);
            }
            _ => mints(&broker, &upstream, &right),
        }
        upstream.script_route("/graphql", node("I_one", "example/other"));

        // After the last look at the backend that leaves the approval as it is.
        let using = use_call(&broker, &launch, &operation, &payload);
        let answer = overtaken(&broker, using, async |_| match what {
            "another GitHub App" => {
                let other = other_app_with_permissions(GithubPermissionPolicy::legacy());
                broker.backend.set_github_app(Some(other));
            }
            "an outage of the backend" => broker.backend.set_github_app_outage(Some("sealed")),
            _ => {}
        })
        .await;
        refused(&answer, StatusCode::BAD_GATEWAY, "not_sent");
        let to_app = format!("{SAID}, and you can ask again.");
        assert_eq!(answer.json()["error"], to_app, "{what}");

        let status = told(&broker, &launch, &operation).await;
        let never = json!({"never_sent": {"status": null}});
        assert_eq!(status["status"], never, "{what}");
        let reason = "one of warden's checks refused the call, or warden could not prepare it";
        assert_eq!(status["ended"]["reason"], reason, "{what}");
        let by = ended_by(&broker, &launch, &operation).await;
        assert_eq!(by, ["not prepared"; 3], "{what}");
        let history = broker.get("/history").await.body;
        // Only the app can ask again.
        let to_owner = format!("<span>{SAID}.</span>");
        let told = history.matches(&to_owner).count();
        assert_eq!(told, earlier + 1, "{what}: {history}");
        let revoked = broker.get("/history?outcome=revoked").await.body;
        assert!(!revoked.contains(SAID), "{what}: {revoked}");

        // Its approval was used all the same.
        let again = use_call(&broker, &launch, &operation, &payload).await;
        refused(&again, StatusCode::CONFLICT, "conflict");
    }
}

#[tokio::test]
async fn a_login_that_github_refuses_is_still_told_as_one() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "desk-app", &["issues:read"]).await;
    let mut scenes = broker.into_scenes().await;
    for (status, said) in [
        (403, "GitHub refused warden's own login (403)"),
        // No status of a refusal, as the answer is none that warden reads.
        (201, "warden could not log in to GitHub"),
    ] {
        let broker = scenes.next().await;
        upstream.forget();
        let operation = approved(&broker, &launch, &reading()).await;
        upstream.script_github_token(Scripted::with_body(status, "no credential"));
        let answer = use_call(&broker, &launch, &operation, &reading()).await;
        refused(&answer, StatusCode::BAD_GATEWAY, "not_sent");
        assert!(answer.json()["error"].as_str().unwrap().contains(said));
        let by = ended_by(&broker, &launch, &operation).await;
        assert_eq!(by, ["login refused"; 3], "{status}");
    }
}
