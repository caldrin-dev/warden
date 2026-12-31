//! A database without 0016, which has the table of the approver devices.

use super::{
    APP_LAUNCHES, BY_DEVICE, BrokerLease, DEVICES, ENROLMENT, GIVING, LAUNCH_CALL_USES,
    LAUNCH_CALLS, LAUNCHER_RULES, LEFT_CALLS, NOT_FIRST, REMOVE_PASSKEY, Server, UNDO_APPROVERS,
    UNDO_CHILDREN, UNDO_DEVICES, with_database,
};

/// The commands that read the table of 0016.
const APPROVER_DEVICES: [&[&str]; 2] = [
    &["approver-device", "list"],
    &[
        "approver-device",
        "remove",
        "00112233445566778899aabbccddeeff",
    ],
];

#[test]
fn without_0016_a_change_that_gives_access_names_it_and_the_others_work() {
    let server = Server::new(&[UNDO_DEVICES]);
    for args in GIVING {
        server.names(args, "0016_approver_devices.sql");
    }
    server.succeeds(&["audit", "verify"]);
    server.succeeds(&["app", "list"]);
    // There is no approver device to list or remove, and no table that says so.
    for args in APPROVER_DEVICES {
        server.names(args, "0016_approver_devices.sql");
    }
    server.succeeds(REMOVE_PASSKEY);
    server.succeeds(&["agent", "revoke", "bot"]);
    server.change(DEVICES);
    server.change(BY_DEVICE);
    server.change(ENROLMENT);
    server.change(APP_LAUNCHES);
    server.change(LAUNCH_CALLS);
    server.change(LAUNCH_CALL_USES);
    server.change(LAUNCHER_RULES);
    server.change(LEFT_CALLS);
    server.succeeds(&["agent", "add", "other"]);
}

/// The first one that is missing, which has to be applied before.
#[test]
fn without_an_earlier_migration_the_commands_for_approver_devices_name_that_one() {
    for (undo, file) in [
        (&[UNDO_CHILDREN][..], "0015_tailscale_children.sql"),
        (&[UNDO_CHILDREN, UNDO_APPROVERS], "0014_approvers.sql"),
    ] {
        let server = Server::new(undo);
        for args in APPROVER_DEVICES {
            server.names(args, file);
        }
    }
}

#[test]
fn the_database_refuses_0016_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    Server::new(&[]).refuses(DEVICES, "already applied");
    for (undo, left) in [
        (&[UNDO_CHILDREN][..], 6),
        (&[UNDO_CHILDREN, UNDO_APPROVERS], 5),
    ] {
        let earlier = Server::new(undo);
        earlier.refuses(DEVICES, "lacks migration 0015");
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
    assert_eq!(server.count(version), 7);
    let added = "SELECT count(*) FROM pg_tables WHERE schemaname = current_schema()
                 AND tablename = 'approver_devices'";
    assert_eq!(server.count(added), 0);
}

/// A database made by 0001 to 0015 and one made with 0016 have the same.
#[test]
fn applying_0016_leaves_what_a_new_database_has() {
    let new = Server::new(&[]).schema();
    let earlier = Server::new(&[UNDO_DEVICES]);
    assert_ne!(earlier.schema(), new);
    earlier.change(DEVICES);
    earlier.change(BY_DEVICE);
    earlier.change(ENROLMENT);
    earlier.change(APP_LAUNCHES);
    earlier.change(LAUNCH_CALLS);
    earlier.change(LAUNCH_CALL_USES);
    earlier.change(LAUNCHER_RULES);
    earlier.change(LEFT_CALLS);
    assert_eq!(earlier.schema(), new);
    for start in [
        "approver_devices_public_key_key UNIQUE",
        "approver_devices_public_key_check CHECK",
        "approver_devices_app_id_fkey FOREIGN KEY",
    ] {
        assert!(new.iter().any(|line| line.starts_with(start)), "{new:#?}");
    }
}
