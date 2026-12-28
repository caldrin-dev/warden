//! Trusted apps with the role `launcher`.

use axum::http::StatusCode;
use warden_broker::testkit::{TestBroker, TrustedAppKey};
use warden_broker_proto::{AppRole, Window};

mod enrolment;
mod ledger;

/// The agent that asks to trust an app.
const AGENT: &str = "build-agent";

/// A broker with the agent [`AGENT`] and the app `desk-app`, which is a launcher for an hour.
async fn with_launcher() -> (TestBroker, TrustedAppKey) {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    let app = TrustedAppKey::new(&broker, "desk-app");
    trust(&broker, &app, AppRole::Launcher).await;
    (broker, app)
}

/// Trust `app` as `role` for an hour.
async fn trust(broker: &TestBroker, app: &TrustedAppKey, role: AppRole) {
    let (_, token) = broker
        .create_request(AGENT, app.ask(role, Window::H1))
        .await;
    let approved = broker.approve(&token, Window::H1).await;
    assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
}
