//! The request limits belong to one deployment. Older brokers must not ignore the owner's changes.

use super::{BrokerLease, GIVING, NOT_FIRST, REQUEST_LIMITS, Server, UNDO_CHILDREN, with_database};

const UNDO: &str = "DROP TABLE request_limits;
    ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check;
    UPDATE broker_identity SET version = 19;
    ALTER TABLE broker_identity ADD CONSTRAINT broker_identity_version_check CHECK (version = 19)";

#[test]
fn a_database_without_limits_allows_revocation_and_upgrades_to_the_new_schema() {
    let server = Server::new(&[UNDO]);
    for args in GIVING {
        server.names(args, "0029_request_limits.sql");
    }
    server.succeeds(&["agent", "revoke", "bot"]);
    server.succeeds(&["audit", "verify"]);
    server.change(REQUEST_LIMITS);
    assert_eq!(server.schema(), Server::new(&[]).schema());
    server.succeeds(&["agent", "add", "other"]);
    server.change("UPDATE request_limits SET max_new = 256, max_pending = 256");
    server.refuses(REQUEST_LIMITS, "already applied");
    assert_eq!(
        server.count("SELECT max_pending::bigint FROM request_limits"),
        256
    );
}

#[test]
fn migration_0029_requires_a_stopped_broker_and_the_right_schema_and_version() {
    Server::new(&[UNDO_CHILDREN]).refuses(REQUEST_LIMITS, "lacks migration 0028");
    let server = Server::new(&[UNDO]);
    with_database(&server.db(), async |pool| {
        let running = BrokerLease::claim(pool, || ()).await.unwrap();
        server.refuses(REQUEST_LIMITS, "a broker");
        drop(running);
    });
    for path in NOT_FIRST {
        server.refuses_after(path, REQUEST_LIMITS, "put the state schema");
    }
    assert_eq!(server.count("SELECT version FROM broker_identity"), 19);
}

#[test]
fn limits_cannot_be_ambiguous_or_outside_the_supported_range() {
    let server = Server::new(&[]);
    with_database(&server.db(), async |pool| {
        for statement in [
            "INSERT INTO request_limits DEFAULT VALUES",
            "INSERT INTO request_limits (singleton) VALUES (false)",
            "UPDATE request_limits SET max_pending = 0",
            "UPDATE request_limits SET max_pending = 257, max_new = 257",
            "UPDATE request_limits SET max_pending = 3, max_new = 2",
            "UPDATE request_limits SET max_new = 1025",
            "UPDATE request_limits SET window_secs = 59",
            "UPDATE request_limits SET window_secs = 3601",
            "UPDATE request_limits SET mint_max_new = 0",
            "UPDATE request_limits SET mint_max_new = 1025",
            "UPDATE request_limits SET mint_window_secs = 59",
            "UPDATE request_limits SET mint_window_secs = 3601",
        ] {
            let error = sqlx::query(statement).execute(pool).await.unwrap_err();
            let error = error.as_database_error().unwrap();
            assert!(
                error.is_check_violation() || error.is_unique_violation(),
                "{statement}: {error}"
            );
        }
    });
}
