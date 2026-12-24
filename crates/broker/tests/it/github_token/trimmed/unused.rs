//! A grant approved in part that its agent leaves unused ends like any other.

use super::super::unused::{check, days, start_counting};
use super::*;

#[tokio::test]
async fn an_unused_grant_approved_in_part_ends_and_history_says_both() {
    let mut asked = Asked::new().await;
    asked.approve(&choice(&[1], &["contents:write"])).await;
    start_counting(&asked.broker).await;
    assert_eq!(check(&asked.broker, days(13)).await, 0);
    assert_eq!(check(&asked.broker, days(1)).await, 1);
    assert_eq!(asked.status().await["status"], "revoked");

    let page = asked.broker.get("/history").await;
    assert_eq!(page.status, StatusCode::OK, "{}", page.body);
    for told in [
        "Approved in part",
        "Not granted: ",
        &format!("<bdi>{REPO_B}</bdi>"),
        "pull_requests: write",
        "unused for 14 days",
    ] {
        assert!(page.body.contains(told), "{told}: {}", page.body);
    }
}

/// No token can come from such a grant, so its agent did not choose to leave it unused.
#[tokio::test]
async fn a_grant_whose_left_out_cannot_be_read_is_not_counted() {
    let mut asked = Asked::new().await;
    asked.approve(&choice(&[1], &["contents:write"])).await;
    start_counting(&asked.broker).await;
    let store = async |left_out: &str| {
        sqlx::query("UPDATE github_permissions SET left_out = $1")
            .bind(left_out)
            .execute(&asked.broker.state().pool)
            .await
            .unwrap();
    };
    store("planted").await;
    assert_eq!(check(&asked.broker, days(14)).await, 0);
    store("").await;
    // The count starts again with this check.
    assert_eq!(check(&asked.broker, days(14)).await, 0);
    assert_eq!(check(&asked.broker, days(14)).await, 1);
}
