//! A database without 0020, which lets a request be a call of a trusted app.

use sqlx::{PgPool, postgres::PgDatabaseError};

use super::{
    BrokerLease, GIVING, LAUNCH_CALL_USES, LAUNCH_CALLS, LAUNCHER_RULES, LEFT_CALLS, NOT_FIRST,
    REMOVE_PASSKEY, Server, UNDO_CHILDREN, UNDO_DEVICES, undo_launch_call_uses, undo_launch_calls,
    undo_launcher_rules, undo_left_calls, with_database,
};

const UNDO_LAUNCH_CALLS: &str = concat!(
    undo_launch_calls!(),
    "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
     UPDATE broker_identity SET version = 11; \
     ALTER TABLE broker_identity \
         ADD CONSTRAINT broker_identity_version_check CHECK (version = 11)"
);

/// Two apps of one name, of which the first was removed.
const APPS: &str = "INSERT INTO trusted_apps (id, name, public_key, key_fingerprint, created_at,
                                              removed_at)
                    VALUES ('old', 'desk-app', 'key', 'SHA256:one', 1, 2),
                           ('new', 'desk-app', 'key', 'SHA256:two', 1, NULL)";

#[test]
fn without_0020_a_change_that_gives_access_names_it_and_the_others_work() {
    let server = Server::new(&[UNDO_LAUNCH_CALLS]);
    for args in GIVING {
        server.names(args, "0020_launch_calls.sql");
    }
    server.succeeds(&["audit", "verify"]);
    server.succeeds(&["app", "list"]);
    server.succeeds(&["approver-device", "list"]);
    server.succeeds(REMOVE_PASSKEY);
    server.succeeds(&["agent", "revoke", "bot"]);
    server.change(LAUNCH_CALLS);
    server.change(LAUNCH_CALL_USES);
    server.change(LAUNCHER_RULES);
    server.change(LEFT_CALLS);
    server.succeeds(&["agent", "add", "other"]);
}

/// Removing an app cancels its waiting calls, and needs nothing that 0020 adds.
#[test]
fn without_0020_an_app_with_an_open_launch_is_removed() {
    let launched = "INSERT INTO trusted_apps (id, name, public_key, key_fingerprint, created_at)
                    VALUES ('0123456789abcdef0123456789abcdef', 'desk-app', 'key', 'SHA256:one', 1);
                    INSERT INTO proxy_launches (launcher_app, provider, project_label,
                        session_label, credential_hash, generation, session_id, project, started,
                        end_before, confirmed_before, is_open)
                    VALUES ('0123456789abcdef0123456789abcdef', 'claude', 'service', 'fix',
                        repeat('a', 64), repeat('1', 32), repeat('2', 32), repeat('3', 32), 1,
                        99999999999, 99999999999, true)";
    let server = Server::new(&[launched, UNDO_LAUNCH_CALLS]);
    server.succeeds(&["app", "remove", "desk-app"]);
    let closed = "SELECT count(*) FROM proxy_closed c JOIN proxy_launches l
                      USING (principal, generation) WHERE NOT l.is_open";
    assert_eq!(server.count(closed), 1);
}

#[test]
fn the_database_refuses_0020_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    Server::new(&[]).refuses(LAUNCH_CALLS, "already applied");
    for (undo, left) in [(UNDO_DEVICES, 7), (UNDO_CHILDREN, 6)] {
        let earlier = Server::new(&[undo]);
        earlier.refuses(LAUNCH_CALLS, "lacks migration 0019");
        assert_eq!(earlier.count(version), left);
    }

    let server = Server::new(&[UNDO_LAUNCH_CALLS]);
    // An earlier broker would serve on beside it until it loses its connections.
    with_database(&server.db(), async |pool| {
        let running = BrokerLease::claim(pool, || ()).await.unwrap();
        server.refuses(LAUNCH_CALLS, "a broker");
        drop(running);
    });
    for path in NOT_FIRST {
        server.refuses_after(path, LAUNCH_CALLS, "put the state schema");
    }
    assert_eq!(server.count(version), 11);
    let added = "SELECT count(*) FROM pg_attribute WHERE attname = 'launcher_app'
                 AND attrelid = 'requests'::regclass AND NOT attisdropped";
    assert_eq!(server.count(added), 0);
}

/// A database made by 0001 to 0019 and one made with 0020 have the same.
#[test]
fn applying_0020_leaves_what_a_new_database_has() {
    let new = Server::new(&[]).schema();
    let earlier = Server::new(&[UNDO_LAUNCH_CALLS]);
    assert_ne!(earlier.schema(), new);
    earlier.change(LAUNCH_CALLS);
    earlier.change(LAUNCH_CALL_USES);
    earlier.change(LAUNCHER_RULES);
    earlier.change(LEFT_CALLS);
    assert_eq!(earlier.schema(), new);
    for line in [
        "requests_launcher_app_fkey FOREIGN KEY",
        "requests_agent_ref_fkey FOREIGN KEY (agent_ref) REFERENCES agents(name)",
        "requests_call CHECK",
        "requests_of_launcher CHECK",
        "requests_call_kind CHECK",
        "CREATE UNIQUE INDEX requests_call_nonce ",
        "CREATE INDEX requests_of_app ",
        "requests agent text NO",
        "requests agent_ref text YES",
    ] {
        assert!(new.iter().any(|has| has.starts_with(line)), "{new:#?}");
    }
    assert!(!new.iter().any(|has| has.starts_with("requests_agent_fkey")));
}

/// Requests as state 11 has them: each kind in each status, of a set, decided by a rule, by an
/// approver device and in an app, for a device read, and of an agent that was revoked.
const REQUESTS: &str = r"
    INSERT INTO agents (name, key_hash, created_at, revoked_at) VALUES ('gone', 'k', 1, 5);
    INSERT INTO trusted_apps (id, name, public_key, key_fingerprint, created_at)
    VALUES ('screen', 'phone-app', 'key', 'SHA256:screen', 1);
    INSERT INTO approver_devices (id, kind, label, public_key, receipt_key, app_id, passkey_id,
                                  created_at)
    VALUES ('phone', 'phone', 'phone', decode(repeat('04', 65), 'hex'), 'none', 'screen', 'none',
            1);
    INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, approval_token_hash, status,
                          created_at, expires_at, ended_by)
    SELECT 'r-' || kind || '-' || status, 'bot', 'fp', 'bot|' || kind || '|' || status,
           json_build_object('goal', 'goal', 'access', json_build_object('kind', kind,
               'repository', 'example/' || kind, 'repositories', json_build_array('example/token'))),
           'hash-' || kind || '-' || status, status, 10, 20,
           CASE status WHEN 'denied' THEN 'owner' WHEN 'expired' THEN 'no answer'
               WHEN 'cancelled' THEN 'agent' END
    FROM unnest(ARRAY['ssh', 'api', 'commit_signing', 'github_token', 'release', 'operation',
                      'permission', 'trusted_app']) AS kind,
         unnest(ARRAY['pending', 'approved', 'denied', 'expired', 'revoked', 'error',
                      'cancelled']) AS status;
    INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, approval_token_hash, status,
                          created_at, expires_at, decided_at, ended_by, listened, set_id,
                          set_position, set_token_hash, counted_by_set, approver_device_id,
                          denied_app_id, accepts_partial, device_read, error)
    VALUES ('set-1', 'bot', 'fp', 's1', '{}', 's1', 'pending', 1, 2, NULL, NULL, true, 'set', 0,
            'set-hash', false, NULL, NULL, 1, 0, NULL),
           ('set-2', 'bot', 'fp', 's2', '{}', 's2', 'approved', 1, 2, 3, NULL, false, 'set', 1,
            'set-hash', true, NULL, NULL, 0, 0, NULL),
           ('device', 'bot', 'fp', 'd1', '{}', 'd1', 'approved', 1, 2, 3, NULL, false, NULL, NULL,
            NULL, false, 'phone', NULL, 0, 0, NULL),
           ('in-app', 'bot', 'fp', 'd2', '{}', 'd2', 'denied', 1, 2, 3, 'owner', false, NULL, NULL,
            NULL, false, NULL, 'screen', 0, 0, NULL),
           ('read', 'bot', 'fp', 'd3', '{}', 'd3', 'error', 1, 2, 3, 'not notified', false, NULL,
            NULL, NULL, false, NULL, NULL, 0, 1, 'failed'),
           ('rule', 'bot', 'fp', 'bot|operation|1', '{}', 'automatic:rule', 'approved', 1, 2, 3,
            NULL, false, NULL, NULL, NULL, false, NULL, NULL, 0, 0, NULL),
           ('revoked', 'gone', 'fp', 'd4', '{}', 'd4', 'revoked', 1, 2, 3, 'agent revoked',
            false, NULL, NULL, NULL, false, NULL, NULL, 0, 0, NULL)";

/// Every request, without the columns that 0020 adds, and what else reads the table.
async fn requests(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(
        "SELECT (to_jsonb(r) - ARRAY['launcher_app', 'agent_ref', 'call_nonce',
                                     'call_description'])::text AS line FROM requests r
         UNION ALL SELECT concat_ws(' ', 'names', request_id, repository) FROM request_repository_names
         UNION ALL SELECT concat_ws(' ', 'history', request_id, repository) FROM history_repositories
         ORDER BY 1",
    )
    .fetch_all(pool)
    .await
    .unwrap()
}

/// The constraint that refused `stored`, if one did.
fn refused_by(stored: Result<sqlx::postgres::PgQueryResult, sqlx::Error>) -> Option<String> {
    let refused = stored.err()?.into_database_error().unwrap();
    let refused = refused.downcast_ref::<PgDatabaseError>();
    Some(refused.constraint().unwrap().to_owned())
}

#[test]
fn migration_0020_keeps_every_request() {
    let server = Server::new(&[UNDO_LAUNCH_CALLS, REQUESTS]);
    let read = || with_database(&server.db(), async |pool| requests(pool).await);
    let before = read();
    // Seven of each of eight kinds and seven others, and the repositories of four kinds, twice.
    assert_eq!(before.len(), 63 + 2 * 28, "{before:#?}");
    server.change(LAUNCH_CALLS);
    server.change(LAUNCH_CALL_USES);
    server.change(LAUNCHER_RULES);
    assert_eq!(read(), before);
    server.change(LEFT_CALLS);
    let of_agents = "SELECT count(*) FROM requests WHERE agent_ref = agent
                     AND num_nonnulls(launcher_app, call_nonce, call_description) = 0";
    assert_eq!(server.count(of_agents), 63);
    with_database(&server.db(), async |pool| {
        let unknown = "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body,
                           approval_token_hash, status, created_at, expires_at)
                       VALUES ('x', 'nobody', 'fp', 'x', '{}', 'x', 'pending', 1, 2)";
        let refused = refused_by(sqlx::query(unknown).execute(pool).await);
        assert_eq!(refused.as_deref(), Some("requests_agent_ref_fkey"));
        let renamed = "UPDATE requests SET agent = 'nobody' WHERE id = 'device'";
        let refused = refused_by(sqlx::query(renamed).execute(pool).await);
        assert_eq!(refused.as_deref(), Some("requests_agent_ref_fkey"));
    });
}

/// A row is of an agent that exists, or of an app that exists, which `agent` names by its ID.
#[test]
fn a_request_is_of_an_agent_or_a_call_of_an_app() {
    let server = Server::new(&[APPS]);
    with_database(&server.db(), async |pool| {
        let stored = async |id: &str, agent: &str, app: Option<&str>, call: [Option<&str>; 2]| {
            let row = sqlx::query(
                "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body,
                     approval_token_hash, status, created_at, expires_at, launcher_app, call_nonce,
                     call_description)
                 VALUES ($1, $2, 'fp', $1, CASE WHEN $3::text IS NULL THEN '{}'
                             ELSE '{\"access\": {\"kind\": \"call\", \"repository\": \"a/b\"}}' END,
                         $1, 'pending', 1, 2, $3, $4, $5)",
            )
            .bind(id)
            .bind(agent)
            .bind(app)
            .bind(call[0])
            .bind(call[1]);
            refused_by(row.execute(pool).await)
        };
        let whole = [Some("nonce"), Some("description")];
        assert_eq!(stored("1", "bot", None, [None; 2]).await, None);
        // Each app has its nonces.
        assert_eq!(stored("2", "launcher:old", Some("old"), whole).await, None);
        assert_eq!(stored("3", "launcher:new", Some("new"), whole).await, None);
        for (agent, app, call, by) in [
            ("launcher:new", Some("new"), whole, "requests_call_nonce"),
            (
                "launcher:other",
                Some("other"),
                whole,
                "requests_launcher_app_fkey",
            ),
            // Not by its name, nor as another, nor as an agent.
            ("desk-app", Some("new"), whole, "requests_of_launcher"),
            ("launcher:old", Some("new"), whole, "requests_of_launcher"),
            ("bot", Some("new"), whole, "requests_of_launcher"),
            ("launcher:new", None, [None; 2], "requests_agent_ref_fkey"),
            ("bot", None, whole, "requests_call"),
            ("bot", None, [None, whole[1]], "requests_call"),
            ("launcher:new", Some("new"), [None; 2], "requests_call"),
            (
                "launcher:new",
                Some("new"),
                [whole[0], None],
                "requests_call",
            ),
            (
                "launcher:new",
                Some("new"),
                [None, whole[1]],
                "requests_call",
            ),
        ] {
            let refused = stored("4", agent, app, call).await;
            assert_eq!(refused.as_deref(), Some(by), "{agent} {app:?} {call:?}");
        }
    });
}

/// Only an app asks for a call, and it asks for nothing else. A body that cannot be read says
/// neither, and its request can still end.
#[test]
fn a_request_for_a_call_is_of_an_app_and_no_other_is() {
    let of_both = "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body,
                       approval_token_hash, status, created_at, expires_at, launcher_app,
                       call_nonce, call_description)
                   VALUES ('agent', 'bot', 'fp', 'a', '{\"access\": {\"kind\": \"ssh\"}}', 'a',
                           'pending', 1, 2, NULL, NULL, NULL),
                          ('app', 'launcher:new', 'fp', 'b',
                           '{\"access\": {\"kind\": \"call\", \"repository\": \"a/b\"}}', 'b',
                           'pending', 1, 2, 'new', 'nonce', 'description')";
    let server = Server::new(&[APPS, of_both]);
    with_database(&server.db(), async |pool| {
        let stored = async |id: &str, body: &str| {
            let changed = sqlx::query("UPDATE requests SET body = $2 WHERE id = $1");
            refused_by(changed.bind(id).bind(body).execute(pool).await)
        };
        let mut refused = Vec::new();
        for (id, body) in [
            ("agent", r#"{"access": {"kind": "call"}}"#),
            ("app", r#"{"access": {"kind": "ssh"}}"#),
            ("app", "{}"),
        ] {
            refused.push((id, stored(id, body).await));
        }
        let by = Some("requests_call_kind".to_owned());
        assert_eq!(
            refused,
            [("agent", by.clone()), ("app", by.clone()), ("app", by)]
        );
        // The second is JSON, but not what the database can read as such.
        for body in ["damaged", r#"{"access": {"kind": "\u0000"}}"#] {
            for id in ["agent", "app"] {
                assert_eq!(stored(id, body).await, None, "{id} {body}");
            }
            let ended = "UPDATE requests SET status = 'denied', ended_by = 'owner'";
            assert_eq!(refused_by(sqlx::query(ended).execute(pool).await), None);
        }
    });
}
