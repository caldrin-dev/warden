//! A database without 0026, which has what the approval screen of a launcher is told of its calls.

use serde_json::json;
use warden_broker::testkit::{TestBroker, TestLauncher};
use warden_broker_proto::Id;

use super::{
    BrokerLease, GIVING, KEY_INDEX, LAUNCH_ASKS, NOT_FIRST, REMOVE_PASSKEY, Server, UNDO_CHILDREN,
    UNDO_DEVICES, with_database,
};

const UNDO_LAUNCH_ASKS: &str = "DROP INDEX requests_dedupe_key; DROP TABLE launch_asks; \
     ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
     UPDATE broker_identity SET version = 16; \
     ALTER TABLE broker_identity \
         ADD CONSTRAINT broker_identity_version_check CHECK (version = 16)";

#[test]
fn without_0026_a_change_that_gives_access_names_it_and_the_others_work() {
    let server = Server::new(&[UNDO_LAUNCH_ASKS]);
    for args in GIVING {
        server.names(args, "0026_launch_asks.sql");
    }
    server.succeeds(&["audit", "verify"]);
    server.succeeds(&["app", "list"]);
    server.succeeds(&["approver-device", "list"]);
    server.succeeds(REMOVE_PASSKEY);
    server.succeeds(&["agent", "revoke", "bot"]);
    server.change(LAUNCH_ASKS);
    server.succeeds(&["agent", "add", "other"]);
}

#[test]
fn the_database_refuses_0026_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    Server::new(&[]).refuses(LAUNCH_ASKS, "already applied");
    for (undo, left) in [(UNDO_DEVICES, 7), (UNDO_CHILDREN, 6)] {
        let earlier = Server::new(&[undo]);
        earlier.refuses(LAUNCH_ASKS, "lacks migration 0025");
        assert_eq!(earlier.count(version), left);
    }

    let server = Server::new(&[UNDO_LAUNCH_ASKS]);
    // An earlier broker would serve on beside it until it loses its connections.
    with_database(&server.db(), async |pool| {
        let running = BrokerLease::claim(pool, || ()).await.unwrap();
        server.refuses(LAUNCH_ASKS, "a broker");
        drop(running);
    });
    for path in NOT_FIRST {
        server.refuses_after(path, LAUNCH_ASKS, "put the state schema");
    }
    assert_eq!(server.count(version), 16);
    let added = "SELECT count(*) FROM pg_class
                 WHERE relnamespace = current_schema()::regnamespace AND relname = 'launch_asks'";
    assert_eq!(server.count(added), 0);
}

/// A database that 0026 is applied to and one made with it have the same.
#[test]
fn applying_0026_leaves_what_a_new_database_has() {
    let new = Server::new(&[]).schema();
    let earlier = Server::new(&[UNDO_LAUNCH_ASKS]);
    assert_ne!(earlier.schema(), new);
    earlier.change(LAUNCH_ASKS);
    assert_eq!(earlier.schema(), new);
    for line in [
        "launch_asks ring_at bigint NO",
        "launch_asks acknowledged_at bigint YES",
        "launch_asks rung_at bigint YES",
        "launch_asks end_acknowledged_at bigint YES",
        "CREATE INDEX launch_asks_open ",
    ] {
        assert!(new.iter().any(|has| has.starts_with(line)), "{new:#?}");
    }
}

/// A call that waited before the migration has no row there. The start cancels it, as any other.
#[tokio::test]
async fn waiting_requests_of_version_16_do_not_break_the_start() {
    let broker = TestBroker::new().await;
    let entries = json!([{"project": Id::random(), "repository": "example/service",
                          "permission": {"kind": "commit"}}]);
    let launcher = TestLauncher::new(&broker, "desk-app", &entries).await;
    let launch = launcher.register(&Id::random()).await;
    let waiting = launcher.ask_call(&launch, "GET", "/user", "metadata:read");
    let waiting = waiting.await.unwrap().request;
    let pool = broker.operator();
    sqlx::raw_sql(UNDO_LAUNCH_ASKS).execute(pool).await.unwrap();
    sqlx::raw_sql(LAUNCH_ASKS).execute(pool).await.unwrap();
    sqlx::raw_sql(KEY_INDEX).execute(pool).await.unwrap();

    let broker = broker.restart().await;
    let ended: (String, String) =
        sqlx::query_as("SELECT status, ended_by FROM requests WHERE id = $1")
            .bind(waiting.as_str())
            .fetch_one(&broker.state().pool)
            .await
            .unwrap();
    assert_eq!(
        ended,
        ("cancelled".to_owned(), "broker restarted".to_owned())
    );
    let asks: i64 = sqlx::query_scalar("SELECT count(*) FROM launch_asks")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(asks, 0);
}
