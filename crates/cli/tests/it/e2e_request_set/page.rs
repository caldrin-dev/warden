//! `warden request --file` while the owner decides on the page of the set, as its script does.

use serde_json::{Value, json};
use warden_broker::testkit::{CapturingNotifier, TestBroker};

use super::{Asking, EXIT_NO_GRANT, api, list, signing, ssh, statuses, token};
use crate::common::{Cli, broker_and_cli, exited, now};

fn approve(window: &str) -> Value {
    json!({"approve": {"window": window}})
}

/// The answers of `warden check` for the list `file`, which exits with `code`.
fn checked(cli: &Cli, file: &str, code: i32) -> Vec<Value> {
    let (stdout, _) = exited(&cli.run(&["check", "--json", "--file", file]), code);
    let checked: Value = serde_json::from_str(&stdout).unwrap();
    let answers = checked["answers"].as_array().unwrap();
    answers.iter().map(|one| one["answer"].clone()).collect()
}

/// The owner rings once, approves two of three with one passkey, and `warden check` agrees.
#[tokio::test(flavor = "multi_thread")]
async fn two_of_three_are_approved_with_one_passkey() {
    let (broker, cli) = broker_and_cli().await;
    let mut passkey = broker.enroll_soft_passkey().await;
    let file = list(&cli, &json!([ssh(), api(), signing()]));
    let asking = Asking::start(&cli, &file).await;
    let link = CapturingNotifier::token(&broker.capture.next().await);
    let choices = [approve("15m"), json!("leave_out"), approve("30m")];
    let decided = broker.decide_set(&mut passkey, &link, &choices).await;
    assert!(decided.status.is_success(), "{}", decided.body);

    let (results, _) = asking.end(EXIT_NO_GRANT).await;
    assert_eq!(results[0]["result"], "approved", "{results}");
    assert_eq!(results[1]["status"], "denied", "{results}");
    assert_eq!(results[2]["result"], "approved", "{results}");
    for at in [0, 2] {
        assert_eq!(results[at]["covers_request"], true, "{results}");
    }
    assert_eq!(broker.capture.rung().len(), 1);
    assert_eq!(
        checked(&cli, &file, EXIT_NO_GRANT),
        ["allowed", "needs_approval", "allowed"]
    );
}

/// Save a rule that signs commits until `end`, and end the grant approved with it.
async fn rule_until(broker: &TestBroker, cli: &Cli, end: i64) {
    let mut passkey = broker.enroll_soft_passkey().await;
    let asking = Asking::start(cli, &list(cli, &json!([signing()]))).await;
    let token = token(broker, &asking.request("commit signing")).await;
    let path = format!("/approve/{token}/automatic?expires_at={end}");
    let review = broker.get(&path).await;
    let (_, digest) = review.body.split_once("data-digest=\"").unwrap();
    let digest = digest.split_once('"').unwrap().0;
    let input = json!({
        "approval": {"token": token, "window": "15m"},
        "rule": {"agent": "build-agent", "repositories": [], "cap": "15m", "extras": null,
            "expires_at": end, "replace": null}
    });
    let reviewed = json!({"input": input, "digest": digest});
    let begun = broker.post_json("/automatic/begin", &reviewed).await;
    let (ceremony, credential) = TestBroker::sign(&mut passkey, &begun);
    let finish = json!({"input": input, "ceremony": ceremony, "credential": credential});
    let finished = broker.post_json("/automatic/finish", &finish).await;
    assert!(finished.status.is_success(), "{}", finished.body);
    let (results, _) = asking.end(0).await;
    let grant = results[0]["grant"].as_str().unwrap();
    exited(&cli.run(&["revoke", grant]), 0);
}

/// The rule ends before the asked time does, so it approves a request for less than was asked,
/// and the owner is asked for the other permission alone.
#[tokio::test(flavor = "multi_thread")]
async fn a_rule_approves_one_and_the_owner_the_other() {
    let (broker, cli) = broker_and_cli().await;
    rule_until(&broker, &cli, now() + 600).await;
    let file = cli.root.path().join("more.json");
    crate::common::write_private(&file, &json!([api(), signing()]).to_string());
    let file = file.to_str().unwrap();
    let asking = Asking::start(&cli, file).await;
    let by_rule = "approved by a rule of the owner: commit signing";
    assert!(asking.said.contains(by_rule), "{}", asking.said);
    super::approve_id(&broker, &asking.request("api github GET")).await;

    let (results, _) = asking.end(EXIT_NO_GRANT).await;
    for result in results.as_array().unwrap() {
        assert_eq!(result["result"], "approved", "{results}");
    }
    assert_eq!(results[0]["covers_request"], true, "{results}");
    assert_eq!(results[1]["covers_request"], false, "{results}");
    let ended = statuses(&broker).await;
    assert_eq!(ended, ["approved", "approved", "revoked"]);
}
