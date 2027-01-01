//! What the extractor decides by itself: [`signed::verify`] answers first for
//! most of it, so these change something between the two.

use std::sync::Arc;

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use axum::middleware::{self, Next};
use axum::routing::get;
use tower::ServiceExt as _;
use warden_broker_proto::{AppRole, Window};

use super::TrustedApp;
use crate::load::ApiLoad;
use crate::requests::FAR_FUTURE;
use crate::signed;
use crate::testkit::{TestBroker, TrustedAppKey};

/// What happens once the signature is checked, before the extractor runs.
#[derive(Clone, Copy)]
enum Between {
    ClockFails,
    ReadFails,
    AppRemoved,
}

/// The answer to a call that a trusted app signed, with `between` happening on its way.
async fn answer(between: Between) -> (StatusCode, String) {
    let broker = TestBroker::new().await;
    broker.add_agent("build-agent").await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    let ask = app.ask(AppRole::Launcher, Window::D1);
    let (_, token) = broker.create_request("build-agent", ask).await;
    let approved = broker.approve(&token, Window::D1).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);

    let ApiLoad {
        bodies,
        body_shares,
        ..
    } = ApiLoad::default();
    let state = broker.state().app.clone();
    let route = signed::SignedRoute::new(state.clone(), 1024, bodies, body_shares);
    let clock = Arc::clone(&broker.clock);
    let pool = state.pool.clone();
    let meddle = middleware::from_fn(move |req: Request<Body>, next: Next| {
        let (clock, pool) = (Arc::clone(&clock), pool.clone());
        async move {
            let sql = match between {
                Between::ClockFails => {
                    clock.set(FAR_FUTURE);
                    None
                }
                Between::ReadFails => Some("ALTER TABLE trusted_app_roles RENAME TO unreadable"),
                Between::AppRemoved => Some("UPDATE trusted_apps SET removed_at = 1"),
            };
            if let Some(sql) = sql {
                sqlx::query(sql).execute(&pool).await.unwrap();
            }
            next.run(req).await
        }
    });
    // The last layer is the outermost: the signature is checked first.
    let own = get(async |_: TrustedApp| StatusCode::OK)
        .layer(meddle)
        .layer(middleware::from_fn_with_state(route, signed::verify));
    let router = Router::new().route("/v1/apps/self", own).with_state(state);

    let call = broker.signed_request(&app.key, "desk-app", "GET", "/v1/apps/self", Vec::new());
    let response = router.oneshot(call).await.unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 1024).await.unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test]
async fn a_clock_that_fails_after_the_signature_check_is_refused() {
    let (status, body) = answer(Between::ClockFails).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{body}");
}

#[tokio::test]
async fn roles_that_cannot_be_read_give_no_app() {
    let (status, body) = answer(Between::ReadFails).await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body, r#"{"error":"internal error"}"#);
}

#[tokio::test]
async fn an_app_removed_after_the_signature_check_is_refused() {
    let (status, body) = answer(Between::AppRemoved).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body, r#"{"error":"unauthorized"}"#);
}
