//! A use that a limit refuses for the moment: nothing was sent, and the approval can still be used.

use warden_broker::testkit::upstream::Gate;

use super::*;

/// What an app is told whose call finds no room, whatever its kind.
pub(in crate::launcher) const NO_ROOM: &str = "as many calls of this launcher, or of all, are being read or sent as there may be: nothing was \
     sent, and the approval can still be used while it lasts. Try again in a moment";

#[tokio::test]
async fn a_use_that_has_to_wait_for_the_backend_keeps_its_approval() {
    let (broker, upstream) = at_github(10).await;
    let (launcher, launch) = launcher(&broker, "desk-app", &["issues:write"]).await;
    let payload = issue("a new one");
    let operation = approved(&broker, &launch, &payload).await;
    let app = launcher.id().await;
    let mut under_way = Vec::new();
    while let Ok(lookup) = broker.api_load().lookups.begin(&app, broker.clock.now()) {
        under_way.push(lookup);
    }

    let answer = use_call(&broker, &launch, &operation, &payload).await;
    refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
    let why = answer.json()["error"].as_str().unwrap().to_owned();
    assert!(
        why.starts_with("nothing was sent, and the approval can still be used"),
        "{why}"
    );
    kept("busy", &broker, &upstream, &launch, &operation).await;

    drop(under_way);
    mints(&broker, &upstream, &[("issues", "write")]);
    upstream.script_route(ISSUES, Scripted::with_body(201, "{}"));
    let answer = use_call(&broker, &launch, &operation, &payload).await;
    assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
}

/// However short they are.
#[tokio::test]
async fn an_app_sends_four_calls_at_once_and_a_fifth_waits() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = launcher(&broker, "desk-app", &["issues:write"]).await;
    let payload = issue("a new one");
    let gate = Gate::new();
    let mut operations = Vec::new();
    for _ in 0..5 {
        operations.push(approved(&broker, &launch, &payload).await);
        let credential = minted(&broker, &[("issues", "write")]);
        upstream.script_github_token(credential.held_by(&gate));
        upstream.script_route(ISSUES, Scripted::with_body(201, "{}"));
    }
    let [a, b, c, d, fifth] = <[Id; 5]>::try_from(operations).unwrap();
    let using = |operation| use_call(&broker, &launch, operation, &payload);
    let meanwhile = async {
        within_hang("the mints", upstream.wait_for_github_token_calls(4)).await;
        let answer = using(&fifth).await;
        refused(&answer, StatusCode::TOO_MANY_REQUESTS, "busy");
        assert_eq!(answer.json()["error"], NO_ROOM);
        assert_eq!(told(&broker, &launch, &fifth).await["status"], "approved");
        gate.open();
    };
    let (a, b, c, d, ()) = tokio::join!(using(&a), using(&b), using(&c), using(&d), meanwhile);
    for answer in [a, b, c, d, using(&fifth).await] {
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
    }
    assert_eq!(calls(&upstream).len(), 5);
}
