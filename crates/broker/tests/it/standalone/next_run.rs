//! What `prepare-database` and `start-over` say about the next run when they are refused. Here it
//! is done as it is said, and it never accepts a stored administrator that another role changed.

use warden_broker::standalone::administrator::Administrator;
use warden_broker::store::fixture;
use warden_broker::store::standalone::RoleName;
use warden_broker::store::standalone::prepare::prepare;
use warden_broker::store::standalone::start_over::start_over;

use super::administrator::{prepared_with_a_helper, stored};
use super::others::{closed, log_in, run};
use super::update::NEXT;
use crate::common::own_database::OwnDatabase;

const LAYOUT: &str = "warden_standalone.layout";

/// What `said` tells to give as `--administrator` in the next run of `prepare-database`, where
/// the owner of the database chose `chosen`.
fn advised(said: &str, chosen: &Administrator) -> Option<Administrator> {
    if let Some((_, rest)) = said.split_once("`--administrator ") {
        let (named, _) = rest.split_once('`').unwrap();
        return Some(named.parse().unwrap());
    }
    said.contains("`--administrator` and the administrator that you chose")
        .then(|| chosen.clone())
}

async fn store_root(database: &OwnDatabase, role: &RoleName) {
    let mut conn = log_in(database, role).await;
    run(
        &mut conn,
        format!("UPDATE {LAYOUT} SET administrator = 'root'"),
    )
    .await;
    closed(database, role, conn).await;
}

/// The last look gives up while a transaction is open, so it does not get to compare the choice.
#[tokio::test]
async fn the_run_after_a_last_look_that_gave_up_refuses_a_changed_choice() {
    let (database, role, _, helper) = prepared_with_a_helper().await;
    let key = helper.administrator();
    database
        .change(format!("GRANT UPDATE ON {LAYOUT} TO {role}"))
        .await;
    let mut changes = log_in(&database, &role).await;
    run(
        &mut changes,
        format!("BEGIN; UPDATE {LAYOUT} SET administrator = 'root'"),
    )
    .await;
    let said = {
        let _at_once = fixture::wait_for_no_session();
        format!("{:#}", prepare(&role, None).await.unwrap_err())
    };
    assert!(said.contains("the grants are set"), "{said}");
    assert!(said.contains("End the session"), "{said}");
    run(&mut changes, "COMMIT").await;
    closed(&database, &role, changes).await;
    assert_eq!(stored(&database).await, "root");

    let next = advised(&said, &key);
    let refused = prepare(&role, next.as_ref()).await.unwrap_err();
    assert!(
        format!("{refused:#}").contains("another administrator"),
        "{refused:#}"
    );
}

/// The role had the right before the run, so what the run read first may be changed already.
#[tokio::test]
async fn the_run_after_a_right_of_a_third_role_was_taken_back_refuses_a_changed_choice() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, deployment, helper) = prepared_with_a_helper().await;
    let key = helper.administrator();
    let third = database.service_role().await;
    database
        .change(format!(
            "GRANT UPDATE ON {LAYOUT} TO {third} WITH GRANT OPTION; \
             GRANT USAGE ON SCHEMA warden_standalone TO {third}; SET ROLE {third}; \
             GRANT UPDATE ON {LAYOUT} TO {role}; RESET ROLE"
        ))
        .await;
    store_root(&database, &role).await;

    let mut texts = Vec::new();
    for error in [
        prepare(&role, None).await.unwrap_err(),
        fixture::prepare_with_next(&role, None, NEXT)
            .await
            .unwrap_err(),
        start_over(deployment.id(), &role, None, None)
            .await
            .unwrap_err(),
    ] {
        let said = format!("{error:#}");
        assert!(said.contains("nothing was changed"), "{said}");
        assert!(said.contains("Take that back"), "{said}");
        texts.push(said);
    }
    database
        .change(format!("REVOKE ALL ON {LAYOUT} FROM {third} CASCADE"))
        .await;
    for said in texts {
        let next = advised(&said, &key);
        let refused = prepare(&role, next.as_ref()).await.expect_err(&said);
        assert!(
            format!("{refused:#}").contains("another administrator"),
            "{refused:#}"
        );
    }
}

/// Then the run cannot name the stored one, and says why.
#[tokio::test]
async fn a_run_that_ends_before_it_reads_the_choice_says_so() {
    let (database, role, deployment, helper) = prepared_with_a_helper().await;
    let key = helper.administrator();
    database.change(format!("ALTER ROLE {role} CREATEDB")).await;
    for error in [
        prepare(&role, None).await.unwrap_err(),
        start_over(deployment.id(), &role, None, None)
            .await
            .unwrap_err(),
    ] {
        let said = format!("{error:#}");
        assert!(said.contains("it may create databases"), "{said}");
        assert!(
            said.contains("before it read who the administrator is"),
            "{said}"
        );
        assert_eq!(advised(&said, &key), Some(key.clone()), "{said}");
    }
}
