//! Calls to AWS that an agent asks for ahead: what the owner approves is a rule that the real calls
//! then match, and that no other call does.

use http::StatusCode;
use serde_json::{Value, json};
use warden_broker::testkit::{CapturingNotifier, TestResponse};
use warden_broker_proto::Window;
use warden_broker_proto::permissions::{Answer, CheckResponse};

use super::WHOLE_ROLE;
use super::calls::{Calls, EC2, ec2, instances, request, users};
use crate::common::ahead::{PATH, need};

const HOUR: i64 = 3600;
const TWO_REGIONS: (&str, &str) = ("regions", "eu-west-1 eu-central-1");

/// The words that ask for `operation` of `service` in `region`.
fn wanted(calls: &Calls, service: &str, operation: &str, region: &str) -> Value {
    json!({"kind":"permission","target":"build","project":calls.project,
        "repository":"example/service",
        "action":{"aws":{"service":service,"operation":operation}},
        "provider":{"aws":{"account":"123456789012","role":"warden-build","region":region}}})
}

fn describe(calls: &Calls) -> Value {
    wanted(calls, "ec2", "DescribeInstances", "eu-west-1")
}

async fn post(calls: &Calls, path: &str, body: &Value) -> TestResponse {
    let bytes = body.to_string();
    let broker = &calls.broker;
    broker
        .api_signed(&calls.key, "launcher", "POST", path, bytes.as_bytes())
        .await
}

/// What the check says of `access`, and its note if it has one.
async fn check(calls: &Calls, access: &Value) -> (Answer, Option<String>) {
    let response = post(calls, PATH, &need(access, HOUR)).await;
    assert_eq!(response.status, StatusCode::OK, "{}", response.body);
    let CheckResponse { answers, notes } = serde_json::from_value(response.json()).unwrap();
    let [answer] = <[Answer; 1]>::try_from(answers).unwrap();
    (answer, notes.into_iter().next().map(|note| note.text))
}

async fn ask(calls: &Calls, access: &Value) -> TestResponse {
    let body = json!({"goal":"Watch the instances at night","access":access,"window":"1h"});
    post(calls, "/v1/requests", &body).await
}

/// Ask the owner for `access`, who approves it for an hour. Returns the page that they saw.
async fn approved(calls: &Calls, access: &Value) -> String {
    let asked = ask(calls, access).await;
    assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.body);
    let token = CapturingNotifier::token(&calls.broker.capture.next().await);
    let page = calls.broker.get(&format!("/approve/{token}")).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let done = calls.broker.approve(&token, Window::H1).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    page.body
}

async fn comes_to(calls: &Calls, raw: &Value) -> String {
    calls.asked(raw).await["status"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// The same read as [`instances`], in the other region.
fn elsewhere() -> Value {
    let to = ("POST", "ec2.eu-central-1.amazonaws.com", "/");
    let of = [("content-type", "application/x-www-form-urlencoded")];
    let body = "Action=DescribeInstances&Version=2016-11-15";
    request(to, ("ec2", "eu-central-1"), &of, body)
}

#[tokio::test]
async fn a_real_call_matches_what_was_approved_ahead_and_no_other_does() {
    for fields in [&[TWO_REGIONS][..], &[TWO_REGIONS, WHOLE_ROLE[0]]] {
        let is_whole = fields.len() > 1;
        let calls = Box::pin(Calls::new(fields)).await;
        let access = describe(&calls);
        let (answer, note) = check(&calls, &access).await;
        assert_eq!(answer, Answer::NeedsApproval);
        assert_eq!(note.is_some(), is_whole, "{note:?}");
        approved(&calls, &access).await;
        let (answer, _) = check(&calls, &access).await;
        assert!(matches!(answer, Answer::Allowed { until: Some(_) }));

        // Whatever the call sends.
        for body in [
            "Action=DescribeInstances&Version=2016-11-15",
            "Action=DescribeInstances&Version=2016-11-15&MaxResults=5",
        ] {
            let raw = ec2(body);
            let asked = calls.asked(&raw).await;
            assert_eq!(asked["status"], "approved", "{body}");
            let sent = calls.send(&asked["operation_b64"], &raw).await;
            assert_eq!(sent.status, StatusCode::OK, "{}", sent.body);
        }
        let (logins, services) = calls.seen();
        assert_eq!(services.len(), 2);
        // The credential is the one that the page named.
        assert!(
            logins
                .iter()
                .all(|l| l.form("Policy").is_none() == is_whole)
        );

        let images = ec2("Action=DescribeImages&Version=2016-11-15");
        for other in [elsewhere(), images, users()] {
            assert_eq!(comes_to(&calls, &other).await, "pending", "{other}");
        }
        // The same call with another limit.
        let other = if is_whole {
            &fields[..1]
        } else {
            &[TWO_REGIONS, WHOLE_ROLE[0]]
        };
        calls.change(other);
        assert_eq!(check(&calls, &access).await.0, Answer::NeedsApproval);
        // The broker learns of the change by the first call.
        assert_eq!(comes_to(&calls, &users()).await, "pending");
        assert_eq!(comes_to(&calls, &instances()).await, "pending");
    }
}

#[tokio::test]
async fn a_service_without_regions_is_asked_for_in_any_of_the_target() {
    let calls = Box::pin(Calls::new(&[])).await;
    approved(&calls, &wanted(&calls, "iam", "ListUsers", "eu-west-1")).await;
    assert_eq!(comes_to(&calls, &users()).await, "approved");
}

/// The page of an operation that the agent asks for says what that of a real call says, and that
/// what the call sends does not matter.
#[tokio::test]
async fn the_page_says_of_the_calls_what_the_page_of_one_says() {
    for (operation, fields, said) in [
        (
            "DescribeInstances",
            &[][..],
            "The credential for this call allows only: ec2:DescribeInstances.",
        ),
        (
            "TerminateInstances",
            &[],
            "It deletes something in the account.",
        ),
        (
            "DescribeInstances",
            WHOLE_ROLE,
            "AWS limits this call only by the role warden-build: the target lists this operation \
             in whole_role.",
        ),
    ] {
        let calls = Box::pin(Calls::new(fields)).await;
        let (_, token) = calls
            .propose(&ec2(&format!("Action={operation}&Version=2016-11-15")))
            .await;
        let real = calls.broker.get(&format!("/approve/{token}")).await.body;
        let ahead = approved(&calls, &wanted(&calls, "ec2", operation, "eu-west-1")).await;
        for page in [&real, &ahead] {
            assert!(page.contains(said), "{said}: {page}");
        }
        for said in [
            "The rule covers every such call, whatever else it says",
            "eu-west-1",
        ] {
            assert!(ahead.contains(said), "{said}: {ahead}");
        }
    }
}

/// The owner never approves what they did not read: it is made again from the target.
#[tokio::test]
async fn a_target_that_changed_since_the_page_is_not_approved() {
    let calls = Box::pin(Calls::new(&[])).await;
    let asked = ask(&calls, &describe(&calls)).await;
    assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.body);
    let token = CapturingNotifier::token(&calls.broker.capture.next().await);
    let mut passkey = calls.broker.enroll_soft_passkey().await;
    let begin = calls.broker.begin_approval(&token, Window::H1).await;
    let (ceremony, credential) = warden_broker::testkit::TestBroker::sign(&mut passkey, &begin);
    calls.change(WHOLE_ROLE);
    let done = calls
        .broker
        .finish_approval(&token, &ceremony, &credential)
        .await;
    assert!(!done.status.is_success(), "{}", done.body);
    assert_eq!(comes_to(&calls, &instances()).await, "pending");
}

/// The agent is told that it has to name them in another way, and the owner is not asked.
#[tokio::test]
async fn calls_that_are_named_wrongly_ask_nobody() {
    let calls = Box::pin(Calls::new(&[])).await;
    let mut with_limit = describe(&calls);
    with_limit["action"]["aws"]["limit"] = json!({"actions":["ec2:DescribeTags"]});
    for (access, said) in [
        (
            wanted(&calls, "ec2", "DescribeInstances", "us-west-2"),
            "its regions are eu-west-1",
        ),
        (
            wanted(&calls, "lambda", "MakeCoffee", "eu-west-1"),
            "does not know the operation",
        ),
        (with_limit, "such as ec2:DescribeInstances"),
    ] {
        let (answer, _) = check(&calls, &access).await;
        let Answer::Impossible { reason, misnamed } = answer else {
            panic!("{access}")
        };
        assert!(misnamed && reason.contains(said), "{reason}");
        let refused = ask(&calls, &access).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
    }
    // Who may not launch there learns nothing of the target.
    let mut elsewhere = wanted(&calls, "ec2", "DescribeInstances", "us-west-2");
    elsewhere["repository"] = json!("example/other");
    let (answer, _) = check(&calls, &elsewhere).await;
    let Answer::Impossible { reason, misnamed } = answer else {
        panic!("{elsewhere}")
    };
    assert!(!misnamed && !reason.contains("eu-west-1"), "{reason}");
    assert_eq!(calls.request_ids().await.len(), 0);
    assert!(calls.aws.calls().iter().all(|call| call.host != EC2));
}
