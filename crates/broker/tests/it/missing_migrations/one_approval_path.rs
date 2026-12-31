//! A database without 0010, which has one way to approve everything.

use super::{
    APP_LAUNCHES, APPROVERS, BY_DEVICE, BrokerLease, CHILDREN, DEVICES, ENROLMENT, GIVING,
    LAUNCH_CALL_USES, LAUNCH_CALLS, LAUNCHER_RULES, LEFT_CALLS, NOT_FIRST, ONE_PATH, PROXY_RULES,
    REMOVE_PASSKEY, SETS, Server, UNDO_APPROVERS, UNDO_CHILDREN, UNDO_CUTOVER, UNDO_ONE_PATH,
    UNDO_SETS, UNDO_UNSENT, UNSENT, with_database,
};

#[test]
fn without_0010_a_change_that_gives_access_names_it_and_the_others_work() {
    let server = Server::new(&[
        UNDO_CHILDREN,
        UNDO_APPROVERS,
        UNDO_UNSENT,
        UNDO_SETS,
        UNDO_ONE_PATH,
        PROXY_RULES,
    ]);
    for args in GIVING {
        server.names(args, "0010_one_approval_path.sql");
    }
    server.succeeds(&["audit", "verify"]);
    server.succeeds(REMOVE_PASSKEY);
    server.succeeds(&["agent", "revoke", "bot"]);
    assert_eq!(server.logged("agent_revoked"), 1);
    server.change(ONE_PATH);
    server.change(SETS);
    server.change(UNSENT);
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

/// Each time in an operator's words, and nothing has changed after it.
#[test]
fn the_database_refuses_0010_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    // What 0010 would make of this request again is `agent`.
    let request = "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body,
             approval_token_hash, status, created_at, expires_at, decided_at, ended_by)
         VALUES ('ended', 'bot', '', 'd', '{}', 't', 'cancelled', 1, 3, 2, 'caller timeout')";
    let kept = "SELECT count(*) FROM requests WHERE ended_by = 'caller timeout'";

    let server = Server::new(&[request]);
    server.refuses(ONE_PATH, "already applied");
    assert_eq!((server.count(version), server.count(kept)), (17, 1));

    let server = Server::new(&[
        UNDO_CHILDREN,
        UNDO_APPROVERS,
        UNDO_UNSENT,
        UNDO_SETS,
        UNDO_ONE_PATH,
        PROXY_RULES,
        UNDO_CUTOVER,
    ]);
    server.refuses(ONE_PATH, "lacks migration 0009");
    assert_eq!(server.count(version), 1);

    let server = Server::new(&[
        UNDO_CHILDREN,
        UNDO_APPROVERS,
        UNDO_UNSENT,
        UNDO_SETS,
        UNDO_ONE_PATH,
        PROXY_RULES,
    ]);
    with_database(&server.db(), async |pool| {
        let running = BrokerLease::claim(pool, || ()).await.unwrap();
        server.refuses(ONE_PATH, "a broker");
        drop(running);
    });
    for path in NOT_FIRST {
        server.refuses_after(path, ONE_PATH, "put the state schema");
    }
    assert_eq!(server.count(version), 2);
    let added = "SELECT count(*) FROM pg_attribute WHERE attrelid = 'requests'::regclass
                 AND attname = 'listened' AND NOT attisdropped";
    assert_eq!(server.count(added), 0);
}

/// A role or a database can have limits that are shorter than what 0010 waits for.
#[test]
fn a_limit_on_statements_or_locks_does_not_stop_0010() {
    let server = Server::new(&[
        UNDO_CHILDREN,
        UNDO_APPROVERS,
        UNDO_UNSENT,
        UNDO_SETS,
        UNDO_ONE_PATH,
        PROXY_RULES,
    ]);
    let lock = with_database(&server.db(), async |pool| {
        let mut tx = pool.begin().await.unwrap();
        sqlx::raw_sql("SET LOCAL statement_timeout TO '2s'; SET LOCAL lock_timeout TO '1ms'")
            .execute(&mut *tx)
            .await
            .unwrap();
        sqlx::raw_sql(ONE_PATH).execute(&mut *tx).await.unwrap();
        let lock: String = sqlx::query_scalar("SELECT current_setting('lock_timeout')")
            .fetch_one(&mut *tx)
            .await
            .unwrap();
        tx.commit().await.unwrap();
        lock
    });
    assert_eq!(lock, "30s");
    assert_eq!(server.count("SELECT version FROM broker_identity"), 3);
}

/// What ended the requests of an earlier version is read from what it stored of them.
#[test]
fn applying_0010_says_what_ended_the_earlier_requests() {
    let server = Server::new(&[
        UNDO_CHILDREN,
        UNDO_APPROVERS,
        UNDO_UNSENT,
        UNDO_SETS,
        UNDO_ONE_PATH,
        PROXY_RULES,
    ]);
    // The id of each is the cause it should get, after a number.
    server.change(
        "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, approval_token_hash,
                               status, error, created_at, expires_at, decided_at)
         SELECT id, 'bot', '', id, body, id, status, error, 1, 3, decided_at FROM (VALUES
            ('1:owner', 'denied', '{}', NULL, 2),
            ('2:agent', 'cancelled', '{}', NULL, 2),
            ('3:no answer', 'expired', '{\"access\":{\"kind\":\"ssh\"}}', NULL, 3),
            ('4:no answer', 'expired',
             '{\"access\":{\"kind\":\"github_token\",\"repositories\":[\"example/service\"]}}', NULL, 3),
            ('5:no repositories named', 'expired', '{\"access\":{\"kind\":\"github_token\"}}', NULL, 2),
            ('6:agent revoked', 'revoked', '{}', NULL, 2),
            ('7:', 'revoked', '{}', NULL, 2),
            ('8:not notified', 'error', '{}', 'could not notify the owner: offline', 2),
            ('9:', 'error', '{}', 'another failure', 2),
            ('10:', 'approved', '{}', NULL, 2),
            ('11:', 'pending', '{}', NULL, NULL),
            -- Its time ran out before a broker that needs a repository started.
            ('12:no answer', 'expired', '{\"access\":{\"kind\":\"github_token\"}}', NULL, 3),
            ('13:no answer', 'expired', '{\"access\":{\"kind\":\"github_token\"}}', NULL, 4)
            ) AS old (id, status, body, error, decided_at);
         INSERT INTO grants (id, request_id, agent, window_secs, not_before, not_after, view)
         VALUES ('grant', '7:', 'bot', 1, 1, 2, '{}')",
    );
    server.change(ONE_PATH);
    server.change(SETS);
    server.change(UNSENT);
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
    let wrong = "SELECT count(*) FROM requests
                 WHERE COALESCE(ended_by, '') <> split_part(id, ':', 2)";
    assert_eq!(server.count(wrong), 0);
    assert_eq!(server.count("SELECT count(*) FROM requests"), 13);
}
