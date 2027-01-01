//! What the agent API takes from the state: which device the identity source names, and whether
//! there is an owner for a bearer credential to belong to.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use ssh_key::Algorithm;
use tower::ServiceExt as _;
use warden_broker_proto::AgentName;

use crate::approval::ApprovalState;
use crate::build_routers;
use crate::testkit::{OwnerWithoutDevices, TEST_OWNER, TestBroker};

/// The status of `GET path` on the agent API of `state`, with `headers`.
async fn get(state: ApprovalState, path: &str, headers: &[(&str, &str)]) -> StatusCode {
    let mut request = Request::get(path);
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let request = request.body(Body::empty()).unwrap();
    let (api, _) = build_routers(state);
    api.oneshot(request).await.unwrap().status()
}

/// The status of `GET /pending`, an approval page for the owner only, on `state`, from a
/// caller that Serve names `login`.
async fn pending_page(state: ApprovalState, login: &str) -> StatusCode {
    let request = Request::get("/pending")
        .header("Tailscale-User-Login", login)
        .body(Body::empty())
        .unwrap();
    let (_, approval) = build_routers(state);
    approval.oneshot(request).await.unwrap().status()
}

#[tokio::test]
async fn without_an_owner_nobody_opens_the_approval_pages() {
    let broker = TestBroker::new().await;
    let mut without = broker.state().clone();
    without.app.owner_login = None;

    let hosted = pending_page(broker.state().clone(), TEST_OWNER).await;
    assert_eq!(hosted, StatusCode::OK);
    for login in [TEST_OWNER, ""] {
        let refused = pending_page(without.clone(), login).await;
        assert_eq!(refused, StatusCode::FORBIDDEN, "{login:?}");
    }
}

#[tokio::test]
async fn the_source_alone_says_which_device_calls() {
    let broker = TestBroker::new().await;
    let name: AgentName = "build-agent".parse().unwrap();
    let state = broker.state();
    crate::agents::add_device(&state.pool, &state.audit, &name)
        .await
        .unwrap();
    let headers = [
        ("Authorization", "WardenDevice build-agent"),
        (
            "Tailscale-App-Capabilities",
            r#"{"github.com/pecheriere/warden/device":[{"agent":"build-agent"}]}"#,
        ),
    ];

    let served = get(state.clone(), "/v1/grants", &headers).await;
    assert_eq!(served, StatusCode::OK);

    let mut without = state.clone();
    without.app.identity = Arc::new(OwnerWithoutDevices);
    let refused = get(without, "/v1/grants", &headers).await;
    assert_eq!(refused, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn without_an_owner_no_bearer_credential_is_taken() {
    let broker = TestBroker::new().await;
    let key = format!("Bearer {}", broker.add_agent("build-agent").await);
    let token = format!("Bearer {}", broker.add_delegate("phone-cards").await);
    let calls = [
        ("/v1/grants", key.as_str()),
        ("/v1/delegate/requests", token.as_str()),
    ];
    let mut without = broker.state().clone();
    without.app.owner_login = None;

    for (path, credential) in calls {
        let headers = [
            ("Authorization", credential),
            ("Tailscale-User-Login", TEST_OWNER),
        ];
        let hosted = get(broker.state().clone(), path, &headers).await;
        assert_eq!(hosted, StatusCode::OK, "{path}");
        let refused = get(without.clone(), path, &headers).await;
        assert_eq!(refused, StatusCode::UNAUTHORIZED, "{path}");
    }

    // A signature needs no owner.
    let signer = broker.add_signing_agent("bot", Algorithm::Ed25519).await;
    let call = broker.signed_request(&signer, "bot", "GET", "/v1/grants", Vec::new());
    let (api, _) = build_routers(without);
    let answered = api.oneshot(call).await.unwrap().status();
    assert_eq!(answered, StatusCode::OK);
}
