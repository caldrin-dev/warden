//! `standalone start-over`, where the database does not confirm a commit: what is said then does
//! not claim to know what became of it.

use sqlx::{ConnectOptions as _, Connection as _};
use warden_broker::store::fixture;
use warden_broker::store::standalone::{Found, look};

use super::others::log_in;
use super::start_over::{fails, when_dropped};
use super::update::prepared;
use crate::common::own_database::OwnDatabase;

/// A row in `public.late` makes the transaction that adds it fail in its commit.
async fn fail_the_commit_of_who_adds_late(database: &OwnDatabase) {
    database
        .change(
            "CREATE TABLE public.late (x INTEGER); \
             CREATE FUNCTION public.fail_late() RETURNS trigger LANGUAGE plpgsql AS \
                 $$ BEGIN RAISE EXCEPTION 'fails in the commit'; END $$; \
             CREATE CONSTRAINT TRIGGER late AFTER INSERT ON public.late \
                 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.fail_late()",
        )
        .await;
}

#[tokio::test]
async fn a_first_step_that_is_not_confirmed_says_that_the_role_may_be_kept_out() {
    let (database, role, deployment) = prepared().await;
    fail_the_commit_of_who_adds_late(&database).await;
    database
        .change(
            "CREATE FUNCTION public.at_revoke() RETURNS event_trigger LANGUAGE plpgsql AS \
                 $$ BEGIN INSERT INTO public.late VALUES (1); END $$; \
             CREATE EVENT TRIGGER at_revoke ON ddl_command_end WHEN TAG IN ('REVOKE') \
                 EXECUTE FUNCTION public.at_revoke()",
        )
        .await;
    let said = fails(&role, &deployment).await;
    for part in [
        "fails in the commit",
        "did not confirm that it took the rights",
        "Nothing was deleted, but the role may be kept out",
        "prepare-database",
    ] {
        assert!(said.contains(part), "{said}");
    }
    assert_eq!(look().await.unwrap(), Found::Current(deployment));
    // Here it was not made.
    log_in(&database, &role).await.close().await.unwrap();
}

/// The answer to a commit can be lost, and then the commit can have been made.
#[tokio::test]
async fn a_last_step_that_is_not_confirmed_is_not_called_a_failure() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, deployment) = prepared().await;
    fail_the_commit_of_who_adds_late(&database).await;
    when_dropped(
        &database,
        deployment.schema(),
        "INSERT INTO public.late VALUES (1)",
    )
    .await;
    let said = fails(&role, &deployment).await;
    assert!(said.contains("fails in the commit"), "{said}");
    assert!(said.contains("it is not known whether"), "{said}");
    assert!(said.contains("without `--confirm`"), "{said}");
    assert!(!said.contains("is kept out"), "{said}");
    // What is to be done where the commit was made after all.
    for part in [
        "If it shows another one, warden was started over",
        "start the service now",
        "revoke the 1Password token",
    ] {
        assert!(said.contains(part), "{said}");
    }
    assert_eq!(look().await.unwrap(), Found::Current(deployment));
}
