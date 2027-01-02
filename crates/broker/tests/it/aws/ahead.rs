//! Calls to AWS that an agent asks for ahead: what the owner approves is a rule that the real calls
//! then match, and that no other call does.

use http::StatusCode;
use serde_json::{Value, json};
use warden_broker::requests::RequestError;
use warden_broker::testkit::{CapturingNotifier, TestResponse};
use warden_broker_proto::offers::Offers;
use warden_broker_proto::permissions::{Answer, CheckResponse};
use warden_broker_proto::{Window, fingerprint};

use super::WHOLE_ROLE;
use super::calls::{Calls, EC2, ec2, instances, request, users};
use crate::common::ahead::{PATH, need, put_rules_in};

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

/// The token of the next link that the owner got and that still works: not that of a request from
/// before [`start_over`].
async fn next_token(calls: &Calls) -> String {
    loop {
        let token = CapturingNotifier::token(&calls.broker.capture.next().await);
        let requests = &calls.broker.state().requests;
        match requests.pending_for_token(&token).await {
            Ok(_) => return token,
            Err(RequestError::NotFound) => {}
            Err(other) => panic!("{other}"),
        }
    }
}

/// Ask the owner for `access`, who approves it for an hour. Returns the page that they saw.
async fn approved(calls: &Calls, access: &Value) -> String {
    let asked = ask(calls, access).await;
    assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.body);
    let token = next_token(calls).await;
    let page = calls.broker.get(&format!("/approve/{token}")).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let done = calls.broker.approve(&token, Window::H1).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    page.body
}

/// Go on at the same broker as if nothing had been asked for yet, with `fields` of the target.
async fn start_over(calls: &mut Calls, fields: &[(&str, &str)]) {
    put_rules_in(&calls.broker, "deleted").await;
    // Longer than a request waits and than a grant here lasts.
    calls.broker.clock.advance(HOUR);
    let requests = &calls.broker.state().requests;
    requests.sweep_expired().await.unwrap();
    let waiting = "SELECT count(*) FROM requests WHERE status = 'pending'";
    let waiting = sqlx::query_scalar(waiting).fetch_one(&calls.broker.state().pool);
    let waiting: i64 = waiting.await.unwrap();
    assert_eq!(waiting, 0);
    calls.change(fields);
    calls.launch().await;
}

async fn comes_to(calls: &Calls, raw: &Value) -> String {
    calls.asked(raw).await["status"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// The agent names the target alone, which its owner can have hidden: the broker knows the role.
#[tokio::test]
async fn the_name_of_the_target_is_enough() {
    let mut calls = Box::pin(Calls::new(&[])).await;
    for listed in ["full", "name", "hidden"] {
        start_over(&mut calls, &[("list", listed), TWO_REGIONS]).await;
        let offers = calls
            .broker
            .api_signed(&calls.key, "launcher", "GET", "/v1/offers", &[])
            .await;
        let offers: Offers = serde_json::from_value(offers.json()).unwrap();
        // Only who may launch there knows a hidden one, and by its name alone.
        assert_eq!(offers.aws_launches, ["build".parse().unwrap()]);
        assert_eq!(offers.aws.is_empty(), listed == "hidden");
        let shown = offers.aws.iter().any(|one| one.destination.is_some());
        assert_eq!(shown, listed == "full");
        let mut access = describe(&calls);
        access["provider"] = json!({"aws": {}});
        assert_eq!(check(&calls, &access).await.0, Answer::NeedsApproval);

        let asked = ask(&calls, &access).await;
        assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.body);
        // The agent compares it with what it sent.
        let sent = json!({"goal":"Watch the instances at night","access":access,"window":"1h"});
        let sent = serde_json::from_value(sent).unwrap();
        let of = fingerprint(&"launcher".parse().unwrap(), &sent);
        assert_eq!(asked.json()["fingerprint"], of.as_str());

        let token = next_token(&calls).await;
        let page = calls.broker.get(&format!("/approve/{token}")).await.body;
        for said in ["123456789012", "warden-build", "eu-west-1"] {
            assert!(page.contains(said), "{said}: {page}");
        }
        let done = calls.broker.approve(&token, Window::H1).await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.body);
        // However it is named from now on.
        for access in [&access, &describe(&calls)] {
            let (answer, _) = check(&calls, access).await;
            assert!(matches!(answer, Answer::Allowed { .. }), "{access}");
        }
        assert_eq!(comes_to(&calls, &instances()).await, "approved");
        assert_eq!(comes_to(&calls, &elsewhere()).await, "pending");

        let mut other = access.clone();
        other["provider"] = json!({"aws": {"region": "eu-central-1"}});
        let both = json!({"goal":"Watch the instances at night","needs":[
            {"access": access, "secs": 3600}, {"access": other, "secs": 3600}]});
        let asked = post(&calls, "/v1/permissions/request", &both).await;
        assert!(asked.status.is_success(), "{}", asked.body);
        let results = &asked.json()["results"];
        assert_eq!(results.as_array().unwrap().len(), 2, "{results}");
        assert!(results[1].to_string().contains("waiting"), "{results}");

        // Who may not launch there learns nothing of the target.
        access["repository"] = json!("example/other");
        let (answer, _) = check(&calls, &access).await;
        let Answer::Impossible { reason, .. } = answer else {
            panic!("{access}")
        };
        assert!(!reason.contains("warden-build"), "{reason}");
        assert!(!ask(&calls, &access).await.status.is_success());
    }
}

/// The name of a target of AWS can also be that of a cluster, and an agent that may launch at the
/// cluster alone is told what it is told of a name that is nowhere.
#[tokio::test]
async fn a_launch_elsewhere_by_the_same_name_says_nothing_of_the_target_at_aws() {
    let calls = Box::pin(Calls::new(&[("list", "hidden")])).await;
    sqlx::query(
        "INSERT INTO proxy_launcher_policy(agent,fingerprint,project,repository,target,origin)
        SELECT name,key_fingerprint,$1,'example/nomad','build','https://cluster.example:4646'
        FROM agents WHERE name='launcher'",
    )
    .bind(calls.project.as_str())
    .execute(calls.broker.operator())
    .await
    .unwrap();
    let full = json!({"account":"123456789012","role":"warden-build","region":"eu-west-1"});
    for (operation, provider) in [
        ("PUT /2015-03-31/new?acl&b", json!({})),
        ("ListFunctions", json!({"region":"us-west-2"})),
        ("ListFunctions", full),
    ] {
        let asked = async |target: &str| {
            let mut access = wanted(&calls, "lambda", operation, "eu-west-1");
            access["provider"] = json!({"aws": provider});
            access["repository"] = json!("example/nomad");
            access["target"] = json!(target);
            let set = json!({"goal":"Watch the functions at night","needs":[
                {"access": access, "secs": 3600}]});
            let mut said = Vec::new();
            for answer in [
                post(&calls, PATH, &need(&access, HOUR)).await,
                ask(&calls, &access).await,
                post(&calls, "/v1/permissions/request", &set).await,
            ] {
                assert!(answer.body.contains("not enrolled"), "{}", answer.body);
                said.push((answer.status, answer.body));
            }
            said
        };
        assert_eq!(asked("build").await, asked("nowhere").await, "{provider}");
    }
    assert_eq!(calls.request_ids().await.len(), 0);
}

/// `stage-catalog --extend` adds a target while every approval stays in force: none can be there
/// for one that the catalog lacks, although a launcher can be enrolled for it.
#[tokio::test]
async fn nothing_is_approved_or_asked_for_a_target_that_is_not_there_yet() {
    let calls = Box::pin(Calls::new(&[])).await;
    calls.broker.backend.set_aws("build", None);
    let access = describe(&calls);
    let (answer, _) = check(&calls, &access).await;
    assert!(matches!(answer, Answer::Impossible { .. }));
    let asked = ask(&calls, &access).await;
    assert_eq!(asked.status, StatusCode::BAD_REQUEST);
    let launched = calls.create(&instances()).await;
    assert_eq!(launched.status, StatusCode::FORBIDDEN);
    assert_eq!(calls.request_ids().await.len(), 0);

    calls.change(&[]);
    assert_eq!(check(&calls, &access).await.0, Answer::NeedsApproval);
    assert_eq!(comes_to(&calls, &instances()).await, "pending");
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
    let mut calls = Box::pin(Calls::new(&[])).await;
    for fields in [&[TWO_REGIONS][..], &[TWO_REGIONS, WHOLE_ROLE[0]]] {
        let is_whole = fields.len() > 1;
        start_over(&mut calls, fields).await;
        let (logins_before, services_before) = calls.seen();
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
        assert_eq!(services.len() - services_before.len(), 2);
        // The credential is the one that the page named.
        assert!(
            logins
                .iter()
                .skip(logins_before.len())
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
    let mut calls = Box::pin(Calls::new(&[])).await;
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
        start_over(&mut calls, fields).await;
        // The first call tells the broker of the change, which refuses one that it makes another.
        let (_, token) = calls.propose(&users()).await;
        assert_eq!(calls.broker.deny(&token).await.status, StatusCode::OK);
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

/// The notification, the pending list and History say whether anything but the role limits them, and
/// the worst if nobody knows.
#[tokio::test]
async fn every_line_says_what_limits_the_calls() {
    const WHOLE: &str = "with the whole role warden-build";
    const MAYBE: &str = "with up to the whole role warden-build";
    let mut calls = Box::pin(Calls::new(&[])).await;
    for (fields, said) in [
        (&[][..], "DescribeInstances, as role warden-build"),
        (WHOLE_ROLE, WHOLE),
    ] {
        start_over(&mut calls, fields).await;
        let asked = ask(&calls, &describe(&calls)).await;
        assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.body);
        let bell = calls.broker.capture.next().await;
        assert!(bell.title.contains(said), "{}", bell.title);
        let pending = calls.broker.get("/pending").await.body;
        assert!(pending.contains("warden-build"), "{pending}");
        let token = CapturingNotifier::token(&bell);
        let done = calls.broker.approve(&token, Window::H1).await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.body);
        // Also when the target cannot be read any more: this is what was approved.
        calls.broker.backend.set_aws("build", None);
        let history = calls.history().await;
        assert!(history.contains(said), "{history}");
        assert!(!history.contains(MAYBE), "{history}");
    }
    start_over(&mut calls, &[]).await;
    let asked = ask(&calls, &describe(&calls)).await;
    assert_eq!(asked.status, StatusCode::CREATED, "{}", asked.body);
    calls.broker.backend.set_aws("build", None);
    for path in ["/pending", "/history"] {
        let page = calls.broker.get(path).await.body;
        assert!(page.contains(MAYBE), "{path}: {page}");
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
