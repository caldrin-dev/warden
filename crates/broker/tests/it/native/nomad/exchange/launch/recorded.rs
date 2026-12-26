//! A launch and each step of its operations exist together with their audit entries or not
//! at all.

use super::{Fixture, Id, Scripted, TestBroker, TestResponse, Value, json, request, token};
use crate::common::together::{ANY, Flow, attempt, check, refusals, told};

/// The operations that can be sent.
const APPROVED: &str = "(SELECT operation FROM proxy_operations WHERE phase='approved')";

const PATH: &str = "/v1/jobs?namespace=build&region=west";

/// Sign the ceremony that `begin` starts for `choice`, ready to finish it.
pub(super) async fn signed(f: &Fixture, begin: &str, choice: &Value) -> Value {
    let mut passkey = f.broker.enroll_soft_passkey().await;
    let started = f.broker.post_json(begin, choice).await;
    let (ceremony, credential) = TestBroker::sign(&mut passkey, &started);
    let mut finish = choice.clone();
    finish["ceremony"] = json!(ceremony);
    finish["credential"] = json!(credential);
    finish
}

/// Whether the caller of `answer` was told that its operation is approved.
fn approved(answer: &TestResponse) -> Result<(), String> {
    told(answer)?;
    if answer.json()["status"] == "approved" {
        Ok(())
    } else {
        Err(answer.body.clone())
    }
}

#[tokio::test]
async fn a_launch_and_its_operation_exist_with_their_entries_or_not_at_all() {
    Box::pin(launch_and_operation(false)).await;
}

#[tokio::test]
async fn a_launch_of_a_device_and_its_operation_exist_with_their_entries_or_not_at_all() {
    Box::pin(launch_and_operation(true)).await;
}

async fn launch_and_operation(is_device: bool) {
    let f = Fixture::of(is_device).await;
    let project: String = sqlx::query_scalar("SELECT project FROM proxy_launcher_policy")
        .fetch_one(&f.broker.state().pool)
        .await
        .unwrap();
    let registration = json!({"session":Id::random(),"generation":Id::random(),"project":project,
        "repository":"example/service","target":"scheduler","goal":"check status"});
    let mut wrong = Vec::new();
    // The second time renews the lease.
    for name in ["launch", "renewed launch"] {
        f.broker.clock.advance(1);
        let lease = Flow {
            name,
            commit: (ANY, "proxy_launches"),
            stored: &["proxy_launches"],
            entries: &[r#""type":"proxy_launch_registered""#],
        };
        let registered = check(&f.broker, lease, async || {
            Box::pin(async { told(&f.post("register", &registration).await) })
        });
        wrong.extend(registered.await);
    }

    let f = Fixture::of(is_device).await;
    let creation = Flow {
        name: "operation",
        commit: (ANY, "proxy_operations"),
        stored: &["proxy_operations"],
        entries: &[r#""outcome":"pending""#],
    };
    let body = json!({"generation":f.generation,"request":request()});
    let created = check(&f.broker, creation, async || {
        Box::pin(async { told(&f.post("create", &body).await) })
    });
    wrong.extend(created.await);
    drop(f.broker.capture.next().await);

    let (reference, url, digest) = f.propose().await;
    let approval = Flow {
        name: "approval",
        entries: &[r#""outcome":"approved""#],
        ..creation
    };
    let decided = check(&f.broker, approval, async || {
        let finish = signed(&f, &format!("{url}/begin"), &json!({"target":digest})).await;
        let finish = json!({"ceremony":finish["ceremony"],"credential":finish["credential"]});
        let (f, url) = (&f, &url);
        Box::pin(async move { told(&f.broker.post_json(&format!("{url}/finish"), &finish).await) })
    });
    wrong.extend(decided.await);

    let consumption = Flow {
        name: "use",
        entries: &[r#""outcome":"consumed""#],
        ..creation
    };
    let send = json!({"operation_b64":reference["operation_b64"],"request":request()});
    f.upstream.script_route(
        "/v1/acl/login",
        Scripted::with_body(200, token().to_string()),
    );
    f.upstream.script_route(
        PATH,
        Scripted::with_body(200, "[]").header("x-nomad-index", "42"),
    );
    let used = check(&f.broker, consumption, async || {
        assert!(f.upstream.received().is_empty(), "sent without its entry");
        Box::pin(async { told(&f.post("use", &send).await) })
    });
    wrong.extend(used.await);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
async fn a_rule_for_operations_and_its_use_exist_with_their_entries_or_not_at_all() {
    let f = Fixture::new().await;
    let (reference, url, digest) = f.propose().await;
    let rule = Flow {
        name: "rule",
        commit: (ANY, "proxy_rules"),
        stored: &["proxy_rules", "proxy_operations"],
        entries: &[r#""outcome":"authorized rule "#],
    };
    let choice = json!({"target":digest,"advance":false,"uses":1,"duration":900});
    let mut wrong = check(&f.broker, rule, async || {
        let finish = signed(&f, &format!("{url}/automatic/begin"), &choice).await;
        let (f, url) = (&f, &url);
        Box::pin(async move {
            let path = format!("{url}/automatic/finish");
            told(&f.broker.post_json(&path, &finish).await)
        })
    })
    .await;

    let generation = super::automatic::launch(&f, &reference["operation_b64"]).await;
    let body = json!({"generation":generation,"request":request()});
    let automatic = Flow {
        name: "use of a rule",
        commit: (ANY, "proxy_rules"),
        stored: &["proxy_rules", APPROVED],
        entries: &[r#""outcome":"automatic "#],
    };
    let used = check(&f.broker, automatic, async || {
        Box::pin(async { approved(&f.post("create", &body).await) })
    });
    wrong.extend(used.await);
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[tokio::test]
async fn a_step_of_an_approved_deployment_exists_with_its_entry_or_not_at_all() {
    let step = Flow {
        name: "deployment step",
        // The step is added in a commit of its own, still pending.
        commit: ("UPDATE", "proxy_operations"),
        stored: &[APPROVED],
        entries: &[r#""outcome":"deployment-approved/"#],
    };
    let mut wrong = Vec::new();
    for refused in refusals(&step) {
        // A plan allows its registration to be proposed once, even if that fails.
        let f = Fixture::new().await;
        let run = super::deploy::planned(&f).await;
        let body = json!({"generation":f.generation,"request":run});
        let change = async { approved(&f.post("create", &body).await) };
        wrong.extend(attempt(&f.broker, &step, refused, change).await);
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
