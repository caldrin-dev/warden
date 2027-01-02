//! 0014 and 0015, which only add tables.

use super::{
    APPROVERS, BrokerLease, CHILDREN, GIVING, NOT_FIRST, REMOVE_PASSKEY, Server, UNDO_APPROVERS,
    UNDO_CHILDREN, UNDO_UNSENT,
};

#[test]
fn without_0014_a_change_that_gives_access_names_it_and_the_others_work() {
    let server = Server::new(&[UNDO_CHILDREN, UNDO_APPROVERS]);
    server.all_name(&GIVING, "0014_approvers.sql");
    server.succeeds(&["audit", "verify"]);
    server.all_succeed(&[REMOVE_PASSKEY, &["agent", "revoke", "bot"]]);
    server.upgrade(APPROVERS);
    server.succeeds(&["agent", "add", "other"]);
}

#[test]
fn the_database_refuses_0014_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    let server = Server::new(&[]);
    server.refuses(APPROVERS, "already applied");
    server.changes([UNDO_CHILDREN, UNDO_APPROVERS]);
    // An earlier broker would serve on beside it until it loses its connections.
    server.on(async |pool| {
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

    server.change(UNDO_UNSENT);
    server.refuses(APPROVERS, "lacks migration 0012");
    assert_eq!(server.count(version), 4);
}

#[test]
fn without_0015_a_change_that_gives_access_names_it_and_the_others_work() {
    let server = Server::new(&[UNDO_CHILDREN]);
    server.all_name(&GIVING, "0015_tailscale_children.sql");
    server.succeeds(&["audit", "verify"]);
    server.all_succeed(&[REMOVE_PASSKEY, &["agent", "revoke", "bot"]]);
    server.upgrade(CHILDREN);
    server.succeeds(&["agent", "add", "other"]);
}

#[test]
fn the_database_refuses_0015_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    let server = Server::new(&[]);
    server.refuses(CHILDREN, "already applied");
    server.change(UNDO_CHILDREN);
    // An earlier broker would serve on beside it until it loses its connections.
    server.on(async |pool| {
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

    server.change(UNDO_APPROVERS);
    server.refuses(CHILDREN, "lacks migration 0014");
    assert_eq!(server.count(version), 5);
}

/// A database made by 0001 to 0014 and one made with 0015 have the same.
#[test]
fn applying_0015_leaves_what_a_new_database_has() {
    let (new, earlier) = Server::downgraded(&[UNDO_CHILDREN]);
    assert_ne!(earlier.schema(), new);
    earlier.upgrade(CHILDREN);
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
    let (new, earlier) = Server::downgraded(&[UNDO_CHILDREN, UNDO_APPROVERS]);
    assert_ne!(earlier.schema(), new);
    earlier.upgrade(APPROVERS);
    assert_eq!(earlier.schema(), new);
    for start in [
        "trusted_apps_key_fingerprint_key UNIQUE",
        "trusted_app_roles_role_check CHECK",
        "CREATE UNIQUE INDEX trusted_app_roles_live",
    ] {
        assert!(new.iter().any(|line| line.starts_with(start)), "{new:#?}");
    }
}
