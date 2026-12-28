//! A database without 0014, which has the tables of the trusted apps, or without 0015, which has
//! the table of the approver devices.

use warden_broker::lease::BrokerLease;
use warden_broker::testkit::with_database;

use super::{
    APPROVERS, DEVICES, GIVING, NOT_FIRST, REMOVE_PASSKEY, Server, UNDO_APPROVERS, UNDO_UNSENT,
};

const UNDO_DEVICES: &str = "DROP TABLE approver_devices; \
     ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
     UPDATE broker_identity SET version = 6; \
     ALTER TABLE broker_identity \
         ADD CONSTRAINT broker_identity_version_check CHECK (version = 6)";

/// The commands that read the table of 0015.
const APPROVER_DEVICES: [&[&str]; 2] = [
    &["approver-device", "list"],
    &[
        "approver-device",
        "remove",
        "00112233445566778899aabbccddeeff",
    ],
];

#[test]
fn without_0014_a_change_that_gives_access_names_it_and_the_others_work() {
    let server = Server::new(&[UNDO_APPROVERS]);
    for args in GIVING {
        server.names(args, "0014_approvers.sql");
    }
    for args in APPROVER_DEVICES {
        server.names(args, "0014_approvers.sql");
    }
    server.succeeds(&["audit", "verify"]);
    server.succeeds(REMOVE_PASSKEY);
    server.succeeds(&["agent", "revoke", "bot"]);
    server.change(APPROVERS);
    server.change(DEVICES);
    server.succeeds(&["agent", "add", "other"]);
}

#[test]
fn the_database_refuses_0014_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    Server::new(&[]).refuses(APPROVERS, "already applied");
    let earlier = Server::new(&[UNDO_APPROVERS, UNDO_UNSENT]);
    earlier.refuses(APPROVERS, "lacks migration 0012");
    assert_eq!(earlier.count(version), 4);

    let server = Server::new(&[UNDO_APPROVERS]);
    // An earlier broker would serve on beside it until it loses its connections.
    with_database(&server.db(), async |pool| {
        let running = BrokerLease::claim(pool, || ()).await.unwrap();
        server.refuses(APPROVERS, "a broker");
        drop(running);
    });
    for path in NOT_FIRST {
        server.refuses_after(path, APPROVERS, "put the state schema");
    }
    assert_eq!(server.count(version), 5);
    let added = "SELECT count(*) FROM pg_tables WHERE schemaname = current_schema()
                 AND tablename LIKE 'trusted_app%'";
    assert_eq!(server.count(added), 0);
}

#[test]
fn without_0015_a_change_that_gives_access_names_it_and_the_others_work() {
    let server = Server::new(&[UNDO_DEVICES]);
    for args in GIVING {
        server.names(args, "0015_approver_devices.sql");
    }
    server.succeeds(&["audit", "verify"]);
    server.succeeds(&["app", "list"]);
    // There is no approver device to list or remove, and no table that says so.
    for args in APPROVER_DEVICES {
        server.names(args, "0015_approver_devices.sql");
    }
    server.succeeds(REMOVE_PASSKEY);
    server.succeeds(&["agent", "revoke", "bot"]);
    server.change(DEVICES);
    server.succeeds(&["agent", "add", "other"]);
}

#[test]
fn the_database_refuses_0015_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    Server::new(&[]).refuses(DEVICES, "already applied");
    for (undo, left) in [
        (&[UNDO_APPROVERS][..], 5),
        (&[UNDO_APPROVERS, UNDO_UNSENT], 4),
    ] {
        let earlier = Server::new(undo);
        earlier.refuses(DEVICES, "lacks migration 0014");
        assert_eq!(earlier.count(version), left);
    }

    let server = Server::new(&[UNDO_DEVICES]);
    // An earlier broker would serve on beside it until it loses its connections.
    with_database(&server.db(), async |pool| {
        let running = BrokerLease::claim(pool, || ()).await.unwrap();
        server.refuses(DEVICES, "a broker");
        drop(running);
    });
    for path in NOT_FIRST {
        server.refuses_after(path, DEVICES, "put the state schema");
    }
    assert_eq!(server.count(version), 6);
    let added = "SELECT count(*) FROM pg_tables WHERE schemaname = current_schema()
                 AND tablename = 'approver_devices'";
    assert_eq!(server.count(added), 0);
}

/// A database made by 0001 to 0014 and one made with 0015 have the same.
#[test]
fn applying_0015_leaves_what_a_new_database_has() {
    let new = Server::new(&[]).schema();
    let earlier = Server::new(&[UNDO_DEVICES]);
    assert_ne!(earlier.schema(), new);
    earlier.change(DEVICES);
    assert_eq!(earlier.schema(), new);
    for start in [
        "approver_devices_public_key_key UNIQUE",
        "approver_devices_public_key_check CHECK",
        "approver_devices_app_id_fkey FOREIGN KEY",
    ] {
        assert!(new.iter().any(|line| line.starts_with(start)), "{new:#?}");
    }
}
