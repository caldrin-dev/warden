//! Query plans and results of the request lifecycle's constant queries.

use super::grants::{ACTIVE_RELAY_GRANTS, ENDED_GRANTS};
use super::insert::LIVE_SSH_KEYS;
use crate::store;
use sqlx::Row as _;

/// A parser's error can quote the text it read. No log or caller gets that part of it, also
/// not from the causes of the error.
#[test]
fn an_unreadable_stored_view_is_not_quoted() {
    for stored in ["\"planted\"", "{\"planted\":", "planted"] {
        let error = anyhow::Error::from(super::stored_view(stored).unwrap_err());
        for said in [format!("{error:#}"), format!("{error:?}")] {
            assert!(said.starts_with("stored data unreadable"), "{said}");
            assert!(!said.contains("planted"), "{said}");
        }
    }
}

#[tokio::test]
async fn a_waiting_audit_entry_that_cannot_be_read_is_not_quoted() {
    let dir = tempfile::tempdir().unwrap();
    let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
    for stored in [r#"{"type":"planted"}"#, "planted"] {
        sqlx::query("INSERT INTO unwritten_audit (event, took_effect_at) VALUES ($1, 0)")
            .bind(stored)
            .execute(&pool)
            .await
            .unwrap();
    }
    let entries = super::unwritten_entries(&pool).await.unwrap();
    assert_eq!(entries.len(), 2);
    for entry in &entries {
        let said = format!("{entry:?}");
        assert!(said.contains("cannot be read back"), "{said}");
        assert!(said.contains("line 1"), "{said}");
        assert!(!said.contains("planted"), "{said}");
    }
}

/// The query plan of `sql`, one step per line.
async fn plan(pool: &sqlx::PgPool, sql: &str) -> Vec<String> {
    // Test-only: `sql` is one of this module's constant queries.
    let query = sqlx::query(sqlx::AssertSqlSafe(format!("EXPLAIN {sql}"))).bind(0_i64);
    let query = match sql {
        LIVE_SSH_KEYS => query.bind(-60_i64),
        ENDED_GRANTS => query.bind("[\"x\"]"),
        _ => query.bind("x"),
    };
    query
        .fetch_all(pool)
        .await
        .unwrap()
        .iter()
        .map(|row| row.get::<String, _>("QUERY PLAN"))
        .collect()
}

#[tokio::test]
async fn live_access_lookups_never_scan_whole_tables() {
    let dir = tempfile::tempdir().unwrap();
    let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
    seed_history(&pool).await;
    let keys = plan(&pool, LIVE_SSH_KEYS).await;
    assert!(
        keys.iter().any(|s| s.contains("requests_created_at")),
        "{keys:?}"
    );
    let grants = plan(&pool, ACTIVE_RELAY_GRANTS).await;
    for steps in [&keys, &grants] {
        assert!(
            steps.iter().any(|s| s.contains("grants_not_after")),
            "{steps:?}"
        );
        // A bare SCAN reads every row of a table.
        assert!(!steps.iter().any(|s| s.contains("Seq Scan")), "{steps:?}");
    }
    // The relay's check looks grants up by id.
    let ended = plan(&pool, ENDED_GRANTS).await;
    assert!(ended.iter().any(|s| s.contains("grants_pkey")), "{ended:?}");
    assert!(
        !ended.iter().any(|s| s.contains("Seq Scan on grants")),
        "{ended:?}"
    );
}

/// PostgreSQL plans an empty relation differently from a broker with old history.
pub(super) async fn seed_history(pool: &sqlx::PgPool) {
    sqlx::raw_sql("INSERT INTO agents(name,key_hash,created_at) VALUES('past','h',-10000);
    INSERT INTO requests(id,agent,fingerprint,dedupe_key,body,approval_token_hash,status,created_at,expires_at)
        SELECT i::text,'past','f',i::text,'{}',i::text,'approved',i-10000,i-9000 FROM generate_series(1,5000) i;
    INSERT INTO grants(id,request_id,agent,window_secs,not_before,not_after,view)
        SELECT id,id,agent,300,created_at,created_at+300,'{}' FROM requests;
    INSERT INTO automatic_checks(agent,started_at) SELECT agent,created_at FROM requests;
    ANALYZE requests; ANALYZE grants; ANALYZE automatic_checks;").execute(pool).await.unwrap();
}

#[tokio::test]
async fn ended_grants_are_the_listed_revoked_expired_or_missing_ones() {
    let dir = tempfile::tempdir().unwrap();
    let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
    let mut conn = pool.acquire().await.unwrap();
    // Bare grant rows: their requests and agents do not matter here.
    sqlx::query("SET session_replication_role = replica")
        .execute(&mut *conn)
        .await
        .unwrap();
    for (id, not_after, revoked_at) in [
        ("live", 1000, None),
        ("revoked", 1000, Some(500)),
        ("expired", 1000, None),
        ("both", 900, Some(800)),
        ("unlisted", 900, Some(800)),
    ] {
        let not_after = if id == "expired" { 999 } else { not_after };
        sqlx::query(
            "INSERT INTO grants (id, request_id, agent, window_secs, not_before, not_after, revoked_at, view) \
                         VALUES ($1, $2, 'a', 900, 0, $3, $4, '{}')",
        )
        .bind(id)
        .bind(format!("r-{id}"))
        .bind(not_after)
        .bind(revoked_at)
        .execute(&mut *conn)
        .await
        .unwrap();
    }
    let mut ended: Vec<(String, bool)> = sqlx::query(ENDED_GRANTS)
        .bind(999_i64)
        .bind(r#"["live","revoked","expired","both","missing"]"#)
        .fetch_all(&mut *conn)
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get("id"), row.get("revoked")))
        .collect();
    ended.sort();
    assert_eq!(
        ended,
        [
            ("both".to_owned(), true),
            ("expired".to_owned(), false),
            // Nothing says that it is live.
            ("missing".to_owned(), true),
            ("revoked".to_owned(), true),
        ]
    );
}
