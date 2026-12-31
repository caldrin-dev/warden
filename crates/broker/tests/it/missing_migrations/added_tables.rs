//! 0014 and 0015, which only add tables.

use super::{
    APP_LAUNCHES, APPROVERS, BY_DEVICE, BrokerLease, CHILDREN, DEVICES, ENROLMENT, GIVING,
    LAUNCH_CALL_USES, LAUNCH_CALLS, LAUNCHER_RULES, LEFT_CALLS, NOT_FIRST, REMOVE_PASSKEY, Server,
    UNDO_APPROVERS, UNDO_CHILDREN, UNDO_UNSENT, with_database,
};

#[test]
fn without_0014_a_change_that_gives_access_names_it_and_the_others_work() {
    let server = Server::new(&[UNDO_CHILDREN, UNDO_APPROVERS]);
    for args in GIVING {
        server.names(args, "0014_approvers.sql");
    }
    server.succeeds(&["audit", "verify"]);
    server.succeeds(REMOVE_PASSKEY);
    server.succeeds(&["agent", "revoke", "bot"]);
    server.change(APPROVERS);
    server.change(CHILDREN);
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

#[test]
fn the_database_refuses_0014_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    Server::new(&[]).refuses(APPROVERS, "already applied");
    let earlier = Server::new(&[UNDO_CHILDREN, UNDO_APPROVERS, UNDO_UNSENT]);
    earlier.refuses(APPROVERS, "lacks migration 0012");
    assert_eq!(earlier.count(version), 4);

    let server = Server::new(&[UNDO_CHILDREN, UNDO_APPROVERS]);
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
    let server = Server::new(&[UNDO_CHILDREN]);
    for args in GIVING {
        server.names(args, "0015_tailscale_children.sql");
    }
    server.succeeds(&["audit", "verify"]);
    server.succeeds(REMOVE_PASSKEY);
    server.succeeds(&["agent", "revoke", "bot"]);
    server.change(CHILDREN);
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

#[test]
fn the_database_refuses_0015_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    Server::new(&[]).refuses(CHILDREN, "already applied");
    let earlier = Server::new(&[UNDO_CHILDREN, UNDO_APPROVERS]);
    earlier.refuses(CHILDREN, "lacks migration 0014");
    assert_eq!(earlier.count(version), 5);

    let server = Server::new(&[UNDO_CHILDREN]);
    // An earlier broker would serve on beside it until it loses its connections.
    with_database(&server.db(), async |pool| {
        let running = BrokerLease::claim(pool, || ()).await.unwrap();
        server.refuses(CHILDREN, "a broker");
        drop(running);
    });
    for path in NOT_FIRST {
        server.refuses_after(path, CHILDREN, "put the state schema");
    }
    assert_eq!(server.count(version), 6);
    let added = "SELECT count(*) FROM pg_tables WHERE schemaname = current_schema()
                 AND tablename = 'tailscale_children'";
    assert_eq!(server.count(added), 0);
}

/// A database made by 0001 to 0014 and one made with 0015 have the same.
#[test]
fn applying_0015_leaves_what_a_new_database_has() {
    let new = Server::new(&[]).schema();
    let earlier = Server::new(&[UNDO_CHILDREN]);
    assert_ne!(earlier.schema(), new);
    earlier.change(CHILDREN);
    earlier.change(DEVICES);
    earlier.change(BY_DEVICE);
    earlier.change(ENROLMENT);
    earlier.change(APP_LAUNCHES);
    earlier.change(LAUNCH_CALLS);
    earlier.change(LAUNCH_CALL_USES);
    earlier.change(LAUNCHER_RULES);
    earlier.change(LEFT_CALLS);
    assert_eq!(earlier.schema(), new);
    let of_requests = "tailscale_children_request_id_fkey FOREIGN KEY";
    assert!(
        new.iter().any(|line| line.starts_with(of_requests)),
        "{new:#?}"
    );
}

/// The same for 0014, on one made by 0001 to 0013.
#[test]
fn applying_0014_leaves_what_a_new_database_has() {
    let new = Server::new(&[]).schema();
    let earlier = Server::new(&[UNDO_CHILDREN, UNDO_APPROVERS]);
    assert_ne!(earlier.schema(), new);
    earlier.change(APPROVERS);
    earlier.change(CHILDREN);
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
        "trusted_apps_key_fingerprint_key UNIQUE",
        "trusted_app_roles_role_check CHECK",
        "CREATE UNIQUE INDEX trusted_app_roles_live",
    ] {
        assert!(new.iter().any(|line| line.starts_with(start)), "{new:#?}");
    }
}
