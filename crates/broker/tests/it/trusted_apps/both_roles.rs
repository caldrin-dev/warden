//! What the owner is told of an app that gets its second role. With both it can have warden not notify
//! the owner of what its own launches ask for, and the passkey for the second is the only consent to that.

use super::*;
use crate::common::quiet;

/// What the page says of both roles, before anything that the agent wrote.
const BOTH: &str = "With both roles it can stop warden notifying you of its own requests, even ones \
                    it never shows you.";

const ORDERS: [[AppRole; 2]; 2] = [
    [AppRole::ApprovalScreen, AppRole::Launcher],
    [AppRole::Launcher, AppRole::ApprovalScreen],
];

/// Ask for `role` as the agent. Returns the token of the request and whether its page tells the owner
/// of both roles, which the list of what waits must do too, or not. Where it does, it names the role
/// that the app has already.
async fn told(broker: &TestBroker, app: &TrustedAppKey, role: AppRole) -> (String, bool) {
    let (_, token) = broker
        .create_request(AGENT, app.ask(role, Window::D1))
        .await;
    let page = broker.get(&format!("/approve/{token}")).await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    let list = broker.get("/pending").await;
    assert!(list.body.contains("Makes this app "), "{}", list.body);
    let is_told = page.body.contains(BOTH);
    assert_eq!(list.body.contains(BOTH), is_told, "{}", list.body);
    if is_told {
        let held = match role {
            AppRole::ApprovalScreen => "a launcher",
            AppRole::Launcher => "an approval screen",
        };
        let said = format!("It is already {held}. {BOTH}");
        assert!(page.body.contains(&said), "{}", page.body);
        assert!(list.body.contains(&said), "{}", list.body);
    }
    (token, is_told)
}

#[tokio::test]
async fn the_second_role_says_what_both_allow_whichever_it_is() {
    let broker = quiet(TestBroker::new()).await;
    broker.add_agent(AGENT).await;
    for (n, [first, second]) in ORDERS.into_iter().enumerate() {
        let app = TrustedAppKey::new(&broker, &format!("desk-app-{n}"));
        // One role alone, new and renewed, and so with another app that has the other one.
        let other = TrustedAppKey::new(&broker, &format!("other-app-{n}"));
        trust(&broker, &other, second, Window::D1).await;
        for _ in 0..2 {
            let (token, is_told) = told(&broker, &app, first).await;
            assert!(!is_told, "{first:?}");
            let approved = broker.approve(&token, Window::D1).await;
            assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
        }
        // The role that it lacks, and then either of the two again.
        for role in [second, second, first] {
            let (token, is_told) = told(&broker, &app, role).await;
            assert!(is_told, "{role:?} after {first:?}");
            let approved = broker.approve(&token, Window::D1).await;
            assert_eq!(approved.status, StatusCode::OK, "{}", approved.body);
        }
    }
}

#[tokio::test]
async fn a_role_that_is_over_or_removed_does_not_count() {
    let broker = TestBroker::new().await;
    broker.add_agent(AGENT).await;
    for [first, second] in ORDERS {
        for is_removed in [false, true] {
            let name = format!("{}-{is_removed}", first.as_str().replace('_', "-"));
            let app = TrustedAppKey::new(&broker, &name);
            trust(&broker, &app, first, Window::D1).await;
            if is_removed {
                sqlx::query("UPDATE trusted_app_roles SET removed_at = $1")
                    .bind(broker.clock.now())
                    .execute(&broker.state().pool)
                    .await
                    .unwrap();
            } else {
                broker.clock.advance(86_400);
            }
            let (token, is_told) = told(&broker, &app, second).await;
            assert!(!is_told, "{first:?} {is_removed}");
            // The list of what waits tells of the next app alone.
            assert_eq!(broker.deny(&token).await.status, StatusCode::OK);
        }
    }
}

/// The page of one role alone does not say it, so its passkey cannot give the second.
#[tokio::test]
async fn a_page_from_before_the_other_role_gives_nothing() {
    let broker = quiet(TestBroker::new()).await;
    broker.add_agent(AGENT).await;
    for ([first, second], n) in ORDERS.into_iter().zip(1..) {
        let app = TrustedAppKey::new(&broker, &format!("desk-app-{n}"));
        // Known already, so that only the other role is new.
        trust(&broker, &app, second, Window::D1).await;
        let (token, is_told) = told(&broker, &app, second).await;
        assert!(!is_told, "{second:?}");
        let begin = broker.begin_approval(&token, Window::D1).await;
        assert_eq!(begin.status, StatusCode::OK, "{}", begin.body);
        trust(&broker, &app, first, Window::D1).await;

        let (ceremony, credential) = broker.sign_with_default(&begin).await;
        let refusal = broker.finish_approval(&token, &ceremony, &credential).await;
        assert_eq!(refusal.status, StatusCode::CONFLICT, "{}", refusal.body);
        let enabled = broker.audit_events("trusted_app_enabled").await;
        assert_eq!(enabled.len(), 2 * n);
        // Nobody decided it, and the page of the next app shows only what waits for that one.
        assert_eq!(broker.deny(&token).await.status, StatusCode::OK);
    }
}
