//! A database without 0011, which lets several requests be asked for at once, or without 0012,
//! which tells a call that was never sent.

use super::{
    BrokerLease, GIVING, NOT_FIRST, PROXY_RULES, PUBLIC_KEY, REMOVE_PASSKEY, SETS, Server,
    UNDO_APPROVERS, UNDO_CHILDREN, UNDO_ONE_PATH, UNDO_SETS, UNDO_UNSENT, UNSENT,
};
use crate::common::own_database::at_once;

#[test]
fn without_0011_a_change_that_gives_access_names_it_and_the_others_work() {
    let server = Server::new(&[UNDO_CHILDREN, UNDO_APPROVERS, UNDO_UNSENT, UNDO_SETS]);
    server.all_name(&GIVING, "0011_request_sets.sql");
    server.succeeds(&["audit", "verify"]);
    server.all_succeed(&[REMOVE_PASSKEY, &["agent", "revoke", "bot"]]);
    server.upgrade(SETS);
    server.succeeds(&["agent", "add", "other"]);
}

#[test]
fn the_database_refuses_0011_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    let server = Server::new(&[]);
    server.refuses(SETS, "already applied");
    server.changes([UNDO_CHILDREN, UNDO_APPROVERS, UNDO_UNSENT, UNDO_SETS]);
    // 0.37.0 would serve on beside it until it loses its connections.
    server.on(async |pool| {
        let running = BrokerLease::claim(pool, || ()).await.unwrap();
        server.refuses(SETS, "a broker");
        drop(running);
    });
    for path in NOT_FIRST {
        server.refuses_after(path, SETS, "put the state schema");
    }
    assert_eq!(server.count(version), 3);
    let added = "SELECT count(*) FROM pg_attribute WHERE attrelid = 'requests'::regclass
                 AND attname = 'set_id' AND NOT attisdropped";
    assert_eq!(server.count(added), 0);

    server.changes([UNDO_ONE_PATH, PROXY_RULES]);
    server.refuses(SETS, "lacks migration 0010");
    assert_eq!(server.count(version), 2);
}

#[test]
fn without_0012_a_change_that_gives_access_names_it_and_the_others_work() {
    let server = Server::new(&[UNDO_CHILDREN, UNDO_APPROVERS, UNDO_UNSENT]);
    server.all_name(&GIVING, "0012_operation_not_sent.sql");
    server.succeeds(&["audit", "verify"]);
    server.all_succeed(&[REMOVE_PASSKEY, &["agent", "revoke", "bot"]]);
    server.upgrade(UNSENT);
    server.succeeds(&["agent", "add", "other"]);
}

#[test]
fn the_database_refuses_0012_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    let server = Server::new(&[]);
    server.refuses(UNSENT, "already applied");
    server.changes([UNDO_CHILDREN, UNDO_APPROVERS, UNDO_UNSENT]);
    server.on(async |pool| {
        let running = BrokerLease::claim(pool, || ()).await.unwrap();
        server.refuses(UNSENT, "a broker");
        drop(running);
    });
    for path in NOT_FIRST {
        server.refuses_after(path, UNSENT, "put the state schema");
    }
    assert_eq!(server.count(version), 4);

    server.change(UNDO_SETS);
    server.refuses(UNSENT, "lacks migration 0011");
    assert_eq!(server.count(version), 3);
}

/// A new key ends the grant of a rule whose decision lost it, which only the request still names.
#[test]
fn after_0011_a_new_key_ends_a_grant_that_its_decision_lost() {
    at_once([false, true].map(|is_upgraded| {
        move || {
            let server = Server::new(&[]);
            if is_upgraded {
                server.changes([UNDO_CHILDREN, UNDO_APPROVERS, UNDO_UNSENT, UNDO_SETS]);
                server.upgrade(SETS);
            }
            a_new_key_ends_a_grant_that_its_decision_lost(&server);
        }
    }));
}

fn a_new_key_ends_a_grant_that_its_decision_lost(server: &Server) {
    server.change(
        "INSERT INTO automatic_rules (id, agent, repository, extras, revision, state, generation)
                 VALUES (repeat('1', 32), 'bot', 'nas', '', 1, 'enabled', 1);
         INSERT INTO automatic_rule_versions (rule_id, revision, scope, passkey_id, created_at)
                 VALUES (repeat('1', 32), 1, '{}', 'passkey-1', 1);
         INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, approval_token_hash,
                                   status, created_at, expires_at, decided_at)
                 VALUES (repeat('2', 32), 'bot', '', '', '{}', 'automatic:1', 'approved', 1, 2, 1);
         INSERT INTO grants (id, request_id, agent, window_secs, not_before, not_after, view)
                 VALUES (repeat('3', 32), repeat('2', 32), 'bot', 60, 1, 99999999999, '{}');
         INSERT INTO automatic_decisions (request_id, rule_id, revision, reused)
                 VALUES (repeat('2', 32), repeat('1', 32), 1, 0)",
    );
    server.succeeds(&["agent", "set-key", "bot", PUBLIC_KEY]);
    let ended = "SELECT count(*) FROM grants g JOIN requests r ON r.id = g.request_id
                     WHERE g.revoked_by = 'agent key changed' AND r.status = 'revoked'";
    assert_eq!(server.count(ended), 1);
    assert_eq!(server.logged("grant_revoked"), 1);
    assert_eq!(server.waiting(), 0);
}

/// A database made by 0001 to 0010 and one made with 0011 have the same.
#[test]
fn applying_0011_leaves_what_a_new_database_has() {
    let (new, earlier) =
        Server::downgraded(&[UNDO_CHILDREN, UNDO_APPROVERS, UNDO_UNSENT, UNDO_SETS]);
    assert_ne!(earlier.schema(), new);
    earlier.upgrade(SETS);
    assert_eq!(earlier.schema(), new);
    let counted = "requests counted_by_set boolean NO false";
    assert!(new.iter().any(|line| line == counted), "{new:#?}");
    // Replacing a function drops its path, and then the session decides which tables it changes.
    let keys = "CREATE OR REPLACE FUNCTION state.invalidate_agent_rules()";
    let of_keys = new.iter().find(|line| line.starts_with(keys)).unwrap();
    let path = "SET search_path TO 'pg_catalog', 'state', 'pg_temp'";
    assert!(of_keys.contains(path), "{of_keys}");
    let named = |line: &&String| line.starts_with("automatic_decisions_for_one ");
    let limits: Vec<_> = new.iter().filter(named).collect();
    assert_eq!(
        limits,
        ["automatic_decisions_for_one CHECK (((grant_id IS NULL) OR (operation IS NULL)))"]
    );
}
