//! One test for each ending. A test runs on one thread, and the broker gives each check of a call
//! under way one second: with the brokers of all endings on that thread, a check waited for the
//! work of the others, and on a slow machine the broker stopped the call.
//!
//! Each is written out, as `scripts/macos-tests.json` names some of them: its check finds the
//! names in the source, and sees none that a macro makes.

use super::{Then, assert_all_say_the_same};

#[tokio::test]
async fn nothing() {
    assert_all_say_the_same(Then::Nothing).await;
}

#[tokio::test]
async fn expired() {
    assert_all_say_the_same(Then::Expired).await;
}

#[tokio::test]
async fn expired_then_closed() {
    assert_all_say_the_same(Then::ExpiredThenClosed).await;
}

#[tokio::test]
async fn revoked_by_owner() {
    assert_all_say_the_same(Then::RevokedByOwner).await;
}

#[tokio::test]
async fn cancelled_by_agent() {
    assert_all_say_the_same(Then::CancelledByAgent).await;
}

#[tokio::test]
async fn abandoned() {
    assert_all_say_the_same(Then::Abandoned).await;
}

#[tokio::test]
async fn launch_closed() {
    assert_all_say_the_same(Then::LaunchClosed).await;
}

#[tokio::test]
async fn launch_lapsed() {
    assert_all_say_the_same(Then::LaunchLapsed).await;
}

#[tokio::test]
async fn closed_at_wrong_time_then_restarted() {
    assert_all_say_the_same(Then::ClosedAtWrongTimeThenRestarted).await;
}

#[tokio::test]
async fn agent_revoked() {
    assert_all_say_the_same(Then::AgentRevoked).await;
}

#[tokio::test]
async fn broker_restarted() {
    assert_all_say_the_same(Then::BrokerRestarted).await;
}

#[tokio::test]
async fn rule_removed() {
    assert_all_say_the_same(Then::RuleRemoved).await;
}

#[tokio::test]
async fn rule_removed_at_wrong_time() {
    assert_all_say_the_same(Then::RuleRemovedAtWrongTime).await;
}

#[tokio::test]
async fn lost_then_rule_removed() {
    assert_all_say_the_same(Then::LostThenRuleRemoved).await;
}

#[tokio::test]
async fn plan_then_rule_removed() {
    assert_all_say_the_same(Then::PlanThenRuleRemoved).await;
}

#[tokio::test]
async fn answered_then_closed() {
    assert_all_say_the_same(Then::AnsweredThenClosed).await;
}

#[tokio::test]
async fn closed_in_flight() {
    assert_all_say_the_same(Then::ClosedInFlight).await;
}

#[tokio::test]
async fn lost_then_closed() {
    assert_all_say_the_same(Then::LostThenClosed).await;
}

#[tokio::test]
async fn lost_then_expired_then_closed() {
    assert_all_say_the_same(Then::LostThenExpiredThenClosed).await;
}

#[tokio::test]
async fn lost_then_revoked() {
    assert_all_say_the_same(Then::LostThenRevoked).await;
}

#[tokio::test]
async fn lost_then_restarted() {
    assert_all_say_the_same(Then::LostThenRestarted).await;
}

#[tokio::test]
async fn plan_revoked() {
    assert_all_say_the_same(Then::PlanRevoked).await;
}

#[tokio::test]
async fn unsent_registration_revoked() {
    assert_all_say_the_same(Then::UnsentRegistrationRevoked).await;
}

#[tokio::test]
async fn lost_registration_revoked() {
    assert_all_say_the_same(Then::LostRegistrationRevoked).await;
}

#[tokio::test]
async fn registered_revoked() {
    assert_all_say_the_same(Then::RegisteredRevoked).await;
}

#[tokio::test]
async fn plan_then_closed() {
    assert_all_say_the_same(Then::PlanThenClosed).await;
}

#[tokio::test]
async fn plan_then_closed_then_restarted() {
    assert_all_say_the_same(Then::PlanThenClosedThenRestarted).await;
}

#[tokio::test]
async fn plan_then_agent_revoked() {
    assert_all_say_the_same(Then::PlanThenAgentRevoked).await;
}

#[tokio::test]
async fn plan_then_restarted() {
    assert_all_say_the_same(Then::PlanThenRestarted).await;
}

#[tokio::test]
async fn refused() {
    assert_all_say_the_same(Then::Refused).await;
}

#[tokio::test]
async fn failed() {
    assert_all_say_the_same(Then::Failed).await;
}

#[tokio::test]
async fn plan_refused() {
    assert_all_say_the_same(Then::PlanRefused).await;
}

#[tokio::test]
async fn plan_failed() {
    assert_all_say_the_same(Then::PlanFailed).await;
}

#[tokio::test]
async fn registration_refused() {
    assert_all_say_the_same(Then::RegistrationRefused).await;
}

#[tokio::test]
async fn registration_failed() {
    assert_all_say_the_same(Then::RegistrationFailed).await;
}
