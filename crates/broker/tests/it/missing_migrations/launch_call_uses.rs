//! A database without 0021, which counts the uses of the calls of trusted apps.

use sqlx::{PgPool, postgres::PgDatabaseError};

use super::{
    BrokerLease, GIVING, LAUNCH_CALL_USES, LAUNCHER_RULES, LEFT_CALLS, NOT_FIRST, REMOVE_PASSKEY,
    Server, UNDO_CHILDREN, UNDO_DEVICES, undo_launch_call_uses, undo_launcher_rules,
    undo_left_calls, with_database,
};

const UNDO_LAUNCH_CALL_USES: &str = concat!(
    undo_launch_call_uses!(),
    "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
     UPDATE broker_identity SET version = 12; \
     ALTER TABLE broker_identity \
         ADD CONSTRAINT broker_identity_version_check CHECK (version = 12)"
);

#[test]
fn without_0021_a_change_that_gives_access_names_it_and_the_others_work() {
    let server = Server::new(&[UNDO_LAUNCH_CALL_USES]);
    for args in GIVING {
        server.names(args, "0021_launch_call_uses.sql");
    }
    server.succeeds(&["audit", "verify"]);
    server.succeeds(&["app", "list"]);
    server.succeeds(&["approver-device", "list"]);
    server.succeeds(REMOVE_PASSKEY);
    server.succeeds(&["agent", "revoke", "bot"]);
    server.change(LAUNCH_CALL_USES);
    server.change(LAUNCHER_RULES);
    server.change(LEFT_CALLS);
    server.succeeds(&["agent", "add", "other"]);
}

#[test]
fn the_database_refuses_0021_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    Server::new(&[]).refuses(LAUNCH_CALL_USES, "already applied");
    for (undo, left) in [(UNDO_DEVICES, 7), (UNDO_CHILDREN, 6)] {
        let earlier = Server::new(&[undo]);
        earlier.refuses(LAUNCH_CALL_USES, "lacks migration 0020");
        assert_eq!(earlier.count(version), left);
    }

    let server = Server::new(&[UNDO_LAUNCH_CALL_USES]);
    // An earlier broker would serve on beside it until it loses its connections.
    with_database(&server.db(), async |pool| {
        let running = BrokerLease::claim(pool, || ()).await.unwrap();
        server.refuses(LAUNCH_CALL_USES, "a broker");
        drop(running);
    });
    for path in NOT_FIRST {
        server.refuses_after(path, LAUNCH_CALL_USES, "put the state schema");
    }
    assert_eq!(server.count(version), 12);
    let added = "SELECT count(*) FROM pg_attribute WHERE attname IN ('budget', 'used_at')
                 AND attrelid = 'proxy_operations'::regclass AND NOT attisdropped";
    assert_eq!(server.count(added), 0);
}

/// A database made by 0001 to 0020 and one made with 0021 have the same.
#[test]
fn applying_0021_leaves_what_a_new_database_has() {
    let new = Server::new(&[]).schema();
    let earlier = Server::new(&[UNDO_LAUNCH_CALL_USES]);
    assert_ne!(earlier.schema(), new);
    earlier.change(LAUNCH_CALL_USES);
    earlier.change(LAUNCHER_RULES);
    earlier.change(LEFT_CALLS);
    assert_eq!(earlier.schema(), new);
    for line in [
        "proxy_operations budget text YES",
        "proxy_operations used_at bigint YES",
        "proxy_operations exit_status bigint YES",
        "proxy_operations_budget_check CHECK",
        "CREATE INDEX proxy_operations_budget ",
    ] {
        assert!(new.iter().any(|has| has.starts_with(line)), "{new:#?}");
    }
}

/// Operations of an agent, a delegate and an app as state 12 has them, in each phase.
const OPERATIONS: &str = "
    INSERT INTO proxy_operations (operation, nonce, principal, generation, revision, envelope,
                                  digest, phase, changed, live_until, parent, deployment,
                                  passkey_id, stopped, ended_by, http_status)
    SELECT principal || phase, principal || phase, principal, 'launch', 7, 'bytes',
           repeat('a', 64), phase, 1, 99999999999, principal || phase, false, 'passkey-1', phase = 'revoked',
           CASE phase WHEN 'revoked' THEN 'owner' END, CASE phase WHEN 'completed' THEN 200 END
    FROM unnest(ARRAY['agent:bot', 'delegate:controller',
                      'launcher:0123456789abcdef0123456789abcdef']) AS principal,
         unnest(ARRAY['approved', 'consumed', 'completed', 'revoked']) AS phase";

/// Every operation, without the columns that 0021 adds.
async fn operations(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT (to_jsonb(o) - ARRAY['budget', 'used_at', 'exit_status'])::text
         FROM proxy_operations o ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// No use is counted for a call that was sent before.
#[test]
fn migration_0021_keeps_every_operation_and_counts_none() {
    let server = Server::new(&[UNDO_LAUNCH_CALL_USES, OPERATIONS]);
    let read = || with_database(&server.db(), async |pool| operations(pool).await);
    let before = read();
    assert_eq!(before.len(), 12, "{before:#?}");
    server.change(LAUNCH_CALL_USES);
    server.change(LAUNCHER_RULES);
    server.change(LEFT_CALLS);
    assert_eq!(read(), before);
    let counted = "SELECT count(*) FROM proxy_operations
                   WHERE num_nonnulls(budget, used_at, exit_status) > 0";
    assert_eq!(server.count(counted), 0);
}

#[test]
fn a_use_counts_for_a_limit_that_there_is() {
    let server = Server::new(&[OPERATIONS]);
    with_database(&server.db(), async |pool| {
        for (budget, refused_by) in [
            ("github", None),
            ("api", None),
            ("ssh", None),
            ("commit", None),
            ("other", Some("proxy_operations_budget_check")),
        ] {
            let used = sqlx::query("UPDATE proxy_operations SET budget = $1, used_at = 1")
                .bind(budget)
                .execute(pool)
                .await;
            let refused = used.err().map(|e| e.into_database_error().unwrap());
            let refused = refused
                .as_ref()
                .and_then(|e| e.downcast_ref::<PgDatabaseError>().constraint());
            assert_eq!(refused, refused_by, "{budget}");
        }
    });
}
