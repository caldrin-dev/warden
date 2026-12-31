//! A database without 0027, which has the index on the slot of every request.

use super::{
    BrokerLease, GIVING, KEY_INDEX, NOT_FIRST, REMOVE_PASSKEY, Server, UNDO_CHILDREN, UNDO_DEVICES,
    with_database,
};

const UNDO_KEY_INDEX: &str = concat!(
    undo_agent_credentials!(),
    "DROP INDEX requests_dedupe_key; \
     ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
     UPDATE broker_identity SET version = 17; \
     ALTER TABLE broker_identity \
         ADD CONSTRAINT broker_identity_version_check CHECK (version = 17)"
);

#[test]
fn without_0027_a_change_that_gives_access_names_it_and_the_others_work() {
    let server = Server::new(&[UNDO_KEY_INDEX]);
    for args in GIVING {
        server.names(args, "0027_dedupe_key_index.sql");
    }
    server.succeeds(&["audit", "verify"]);
    server.succeeds(&["app", "list"]);
    server.succeeds(&["approver-device", "list"]);
    server.succeeds(REMOVE_PASSKEY);
    server.succeeds(&["agent", "revoke", "bot"]);
    server.change(KEY_INDEX);
    server.succeeds(&["agent", "add", "other"]);
}

#[test]
fn the_database_refuses_0027_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    Server::new(&[]).refuses(KEY_INDEX, "already applied");
    for (undo, left) in [(UNDO_DEVICES, 7), (UNDO_CHILDREN, 6)] {
        let earlier = Server::new(&[undo]);
        earlier.refuses(KEY_INDEX, "lacks migration 0026");
        assert_eq!(earlier.count(version), left);
    }

    let server = Server::new(&[UNDO_KEY_INDEX]);
    // An earlier broker would serve on beside it until it loses its connections.
    with_database(&server.db(), async |pool| {
        let running = BrokerLease::claim(pool, || ()).await.unwrap();
        server.refuses(KEY_INDEX, "a broker");
        drop(running);
    });
    for path in NOT_FIRST {
        server.refuses_after(path, KEY_INDEX, "put the state schema");
    }
    assert_eq!(server.count(version), 17);
    let added = "SELECT count(*) FROM pg_class
                 WHERE relnamespace = current_schema()::regnamespace
                     AND relname = 'requests_dedupe_key'";
    assert_eq!(server.count(added), 0);
}

/// A database that 0027 is applied to and one made with it have the same.
#[test]
fn applying_0027_leaves_what_a_new_database_has() {
    let new = Server::new(&[]).schema();
    let earlier = Server::new(&[UNDO_KEY_INDEX]);
    assert_ne!(earlier.schema(), new);
    earlier.change(KEY_INDEX);
    assert_eq!(earlier.schema(), new);
    let index = "CREATE INDEX requests_dedupe_key ";
    assert!(new.iter().any(|has| has.starts_with(index)), "{new:#?}");
}
