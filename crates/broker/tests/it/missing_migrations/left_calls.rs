//! A database without 0025, which has the calls that their command stopped waiting for.

use serde_json::json;
use sqlx::postgres::PgDatabaseError;
use warden_broker::testkit::{TestBroker, TestLauncher};
use warden_broker_proto::Id;

use super::{
    BrokerLease, GIVING, LEFT_CALLS, NOT_FIRST, REMOVE_PASSKEY, Server, UNDO_CHILDREN,
    UNDO_DEVICES, undo_left_calls, with_database,
};

const UNDO_LEFT_CALLS: &str = concat!(
    undo_left_calls!(),
    "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
     UPDATE broker_identity SET version = 15; \
     ALTER TABLE broker_identity \
         ADD CONSTRAINT broker_identity_version_check CHECK (version = 15)"
);

#[test]
fn without_0025_a_change_that_gives_access_names_it_and_the_others_work() {
    let server = Server::new(&[UNDO_LEFT_CALLS]);
    for args in GIVING {
        server.names(args, "0025_left_calls.sql");
    }
    server.succeeds(&["audit", "verify"]);
    server.succeeds(&["app", "list"]);
    server.succeeds(&["approver-device", "list"]);
    server.succeeds(REMOVE_PASSKEY);
    server.succeeds(&["agent", "revoke", "bot"]);
    server.change(LEFT_CALLS);
    server.succeeds(&["agent", "add", "other"]);
}

#[test]
fn the_database_refuses_0025_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    Server::new(&[]).refuses(LEFT_CALLS, "already applied");
    for (undo, left) in [(UNDO_DEVICES, 7), (UNDO_CHILDREN, 6)] {
        let earlier = Server::new(&[undo]);
        earlier.refuses(LEFT_CALLS, "lacks migration 0023");
        assert_eq!(earlier.count(version), left);
    }

    let server = Server::new(&[UNDO_LEFT_CALLS]);
    // An earlier broker would serve on beside it until it loses its connections.
    with_database(&server.db(), async |pool| {
        let running = BrokerLease::claim(pool, || ()).await.unwrap();
        server.refuses(LEFT_CALLS, "a broker");
        drop(running);
    });
    for path in NOT_FIRST {
        server.refuses_after(path, LEFT_CALLS, "put the state schema");
    }
    assert_eq!(server.count(version), 15);
    let added = "SELECT count(*) FROM pg_class c
                 LEFT JOIN pg_attribute a ON a.attrelid = c.oid
                     AND a.attname IN ('left_at', 'pass_kind')
                     AND NOT a.attisdropped
                 WHERE c.relnamespace = current_schema()::regnamespace
                     AND (c.relname = 'launch_passes' OR a.attname IS NOT NULL)";
    assert_eq!(server.count(added), 0);
}

/// A database that 0025 is applied to and one made with it have the same.
#[test]
fn applying_0025_leaves_what_a_new_database_has() {
    let new = Server::new(&[]).schema();
    let earlier = Server::new(&[UNDO_LEFT_CALLS]);
    assert_ne!(earlier.schema(), new);
    earlier.change(LEFT_CALLS);
    assert_eq!(earlier.schema(), new);
    for line in [
        "requests left_at bigint YES",
        "requests pass_kind text YES",
        "launch_passes used_by text YES",
        "launch_passes ends_at bigint NO",
        "launch_passes_approver CHECK",
        "CREATE INDEX launch_passes_open ",
    ] {
        assert!(new.iter().any(|has| has.starts_with(line)), "{new:#?}");
    }
}

/// The calls of apps that wait and those that were approved read as before, and none of them was left.
#[tokio::test]
async fn migration_0025_keeps_the_calls_of_apps() {
    let broker = TestBroker::new().await;
    let entries = json!([{"project": Id::random(), "repository": "example/service",
                          "permission": {"kind": "commit"}}]);
    let launcher = TestLauncher::new(&broker, "desk-app", &entries).await;
    let launch = launcher.register(&Id::random()).await;
    let ask = || launcher.ask_call(&launch, "GET", "/user", "metadata:read");
    let (approved, waiting) = (ask().await.unwrap(), ask().await.unwrap());
    launcher.approve_call(&approved).await;
    let pool = broker.operator();
    sqlx::raw_sql(UNDO_LEFT_CALLS).execute(pool).await.unwrap();
    let rows = async || -> Vec<String> {
        let rows =
            "SELECT (to_jsonb(r) - 'left_at' - 'pass_kind')::text FROM requests r ORDER BY id";
        sqlx::query_scalar(rows).fetch_all(pool).await.unwrap()
    };
    let before = rows().await;
    sqlx::raw_sql(LEFT_CALLS).execute(pool).await.unwrap();
    assert_eq!(rows().await, before);
    let left: i64 = sqlx::query_scalar("SELECT count(left_at) FROM requests")
        .fetch_one(pool)
        .await
        .unwrap();
    assert_eq!(left, 0);
    let history = broker.state().requests.history(10).await.unwrap();
    for asked in [&approved, &waiting] {
        assert!(history.iter().any(|entry| entry.id == asked.request));
    }
}

/// One passkey or one approver device gave a pass, and one call uses it.
#[test]
fn a_pass_names_one_approver_and_one_use() {
    let server = Server::new(&[
        "INSERT INTO trusted_apps (id, name, public_key, key_fingerprint, created_at)
         VALUES ('0123456789abcdef0123456789abcdef', 'desk-app', 'key', 'print', 1)",
        "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, approval_token_hash,
                               status, created_at, expires_at)
         SELECT 'request-' || i, 'bot', 'print', 'slot-' || i, '{}', 'hash-' || i, 'approved', 1, 2
         FROM generate_series(1, 4) i",
    ]);
    with_database(&server.db(), async |pool| {
        let passkey = Some("passkey");
        for (request, kind, passkey, (used_by, revoked_at), refused_by) in [
            (1, "a", passkey, (Some("request-4"), None), None),
            (2, "a", None, (None, None), Some("launch_passes_approver")),
            (
                2,
                "Z",
                passkey,
                (None, None),
                Some("launch_passes_kind_check"),
            ),
            (
                2,
                "a",
                passkey,
                (Some("request-4"), None),
                Some("launch_passes_used_by_key"),
            ),
            (
                2,
                "a",
                passkey,
                (Some("request-3"), Some(500)),
                Some("launch_passes_end"),
            ),
            (
                2,
                "a",
                passkey,
                (Some("request-2"), None),
                Some("launch_passes_later_call"),
            ),
            (2, "a", passkey, (None, Some(500)), None),
            (3, "a", passkey, (None, None), None),
        ] {
            let stored = sqlx::query(
                "INSERT INTO launch_passes (request_id, launcher_app, generation, session_id, kind,
                                            passkey_id, ends_at, used_by, revoked_at)
                 VALUES ('request-' || $1, '0123456789abcdef0123456789abcdef', 'generation',
                         'session', repeat($2, 64), $3, 600, $4, $5::bigint)",
            )
            .bind(request)
            .bind(kind)
            .bind(passkey)
            .bind(used_by)
            .bind(revoked_at)
            .execute(pool)
            .await;
            let refused = stored.err().map(|e| e.into_database_error().unwrap());
            let refused = refused
                .as_ref()
                .and_then(|e| e.downcast_ref::<PgDatabaseError>().constraint());
            assert_eq!(refused, refused_by, "{request} {kind} {passkey:?}");
        }
    });
}
