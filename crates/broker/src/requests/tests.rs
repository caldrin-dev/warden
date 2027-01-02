//! Query plans and results of the request lifecycle's constant queries.

use super::active_operations::ACTIVE;
use super::automatic::HAD_GRANT;
use super::grants::{ACTIVE_RELAY_GRANTS, ENDED_GRANTS};
use super::insert::LIVE_SSH_KEYS;
use super::launches::{IDLE, LAPSED, TAKEN, WITHOUT_ROLE, launch};
use super::operation::REQUEST_OF_OPERATION;
use crate::operation::principal;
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

/// The time by which [`seed_calls_of_a_rule`] ends, when the sweep looks for launches to end.
const SWEPT: i64 = 4_000;

/// The query plan of `sql`, one step per line.
async fn plan(pool: &sqlx::PgPool, sql: &str) -> Vec<String> {
    // Test-only: `sql` is one of this module's constant queries.
    let query = sqlx::query(sqlx::AssertSqlSafe(format!("EXPLAIN {sql}")));
    let query = match sql {
        LIVE_SSH_KEYS => query.bind(0_i64).bind(-60_i64),
        ENDED_GRANTS => query.bind(0_i64).bind("[\"x\"]"),
        LAPSED | IDLE | WITHOUT_ROLE => query.bind(SWEPT),
        _ => query.bind(0_i64).bind("x"),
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

/// A rule for releases looks up the slot under the write lock, and `one_pending` has only the
/// requests that wait.
#[tokio::test]
async fn the_earlier_grants_of_a_release_are_found_by_its_slot() {
    let dir = tempfile::tempdir().unwrap();
    let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
    seed_history(&pool).await;
    // Test-only: a constant query.
    let explained = sqlx::AssertSqlSafe(format!("EXPLAIN {HAD_GRANT}"));
    let steps: Vec<String> = sqlx::query_scalar(explained)
        .bind("42")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert!(
        steps.iter().any(|s| s.contains("requests_dedupe_key")),
        "{steps:?}"
    );
}

/// PostgreSQL plans an empty relation differently from a broker with old history.
pub(super) async fn seed_history(pool: &sqlx::PgPool) {
    seed_rows(pool, "INSERT INTO agents(name,key_hash,created_at) VALUES('past','h',-10000);
    INSERT INTO requests(id,agent,fingerprint,dedupe_key,body,approval_token_hash,status,created_at,expires_at)
        SELECT i::text,'past','f',i::text,'{}',i::text,'approved',i-10000,i-9000 FROM generate_series(1,5000) i;
    INSERT INTO grants(id,request_id,agent,window_secs,not_before,not_after,view)
        SELECT id,id,agent,300,created_at,created_at+300,'{}' FROM requests;
    INSERT INTO automatic_checks(agent,started_at) SELECT agent,created_at FROM requests;
    ANALYZE requests; ANALYZE grants; ANALYZE automatic_checks;").await;
}

/// Run `sql`, which adds thousands of rows that refer to each other, without a check of each
/// reference and without the trigger of each request: that takes several times as long as the
/// rows. What the trigger would add, `sql` adds itself.
async fn seed_rows(pool: &sqlx::PgPool, sql: &'static str) {
    let sql = format!("BEGIN; SET LOCAL session_replication_role = replica; {sql} COMMIT;");
    // Test-only: a constant statement.
    let seeded = sqlx::raw_sql(sqlx::AssertSqlSafe(sql)).execute(pool);
    seeded.await.unwrap();
}

/// 4000 calls of `bot` that a rule approved, one a second from time 1 on, all sent and answered.
/// Call `i` has the id `call-<i>` and the operation `op-<i>`. The caller adds what is to be found
/// among them, then runs `ANALYZE`, which reads all rows of tables as small as these: the plans
/// do not depend on chance. It names the tables that were filled: without names it locks those of
/// every test on the server at once, which are more than the server has locks for.
pub(super) async fn seed_calls_of_a_rule(pool: &sqlx::PgPool) {
    // At once: no reference is checked, and each half is half of the work.
    let requests = seed_rows(
        pool,
        "INSERT INTO agents(name,key_hash,created_at) VALUES('bot','b',0),('other','o',0);
        INSERT INTO passkeys(id,label,credential,created_at) VALUES('key','key','{}',0);
        INSERT INTO automatic_rules(id,agent,repository,extras,revision,state,generation)
            VALUES(repeat('a',32),'bot','operation:x','',1,'enabled',1);
        INSERT INTO automatic_rule_versions VALUES(repeat('a',32),1,'{}','key',0);
        INSERT INTO requests(id,agent,fingerprint,dedupe_key,body,approval_token_hash,status,
                             created_at,expires_at)
            SELECT 'call-'||i,'bot','f','bot|operation|op-'||i,
                '{\"access\":{\"kind\":\"operation\",\"repository\":\"example/service\"}}',
                'automatic:call-'||i,'approved',i,i+900 FROM generate_series(1,4000) i;
        INSERT INTO history_repositories(repository,request_id)
            SELECT 'example/service',id FROM requests;",
    );
    let operations = seed_rows(
        pool,
        "INSERT INTO proxy_operations(operation,nonce,principal,generation,revision,envelope,digest,
                                     phase,changed,passkey_id,request_id,live_until,deployment,
                                     http_status)
            SELECT 'op-'||i,'n'||i,'agent:bot','g',0,'',repeat('0',64),'completed',i,'key',
                'call-'||i,i+300,false,200 FROM generate_series(1,4000) i;
        INSERT INTO automatic_decisions(request_id,rule_id,revision,operation,reused)
            SELECT 'call-'||i,repeat('a',32),1,'op-'||i,0 FROM generate_series(1,4000) i;",
    );
    tokio::join!(requests, operations);
}

/// How many rows of tables PostgreSQL looks at to run `explained`, which is a statement after
/// `EXPLAIN (ANALYZE, FORMAT JSON)`. The tests bound it, whichever indexes the planner takes.
pub(super) async fn rows_read(
    pool: &sqlx::PgPool,
    explained: sqlx::query::QueryScalar<
        '_,
        sqlx::Postgres,
        sqlx::types::Json<serde_json::Value>,
        sqlx::postgres::PgArguments,
    >,
) -> f64 {
    let plan = explained.fetch_one(pool).await.unwrap();
    let mut steps = vec![&plan[0]["Plan"]];
    let mut read = 0.0;
    while let Some(step) = steps.pop() {
        if step["Relation Name"].is_string() {
            let rows: f64 = [
                "Actual Rows",
                "Rows Removed by Filter",
                "Rows Removed by Index Recheck",
            ]
            .iter()
            .filter_map(|rows| step[rows].as_f64())
            .sum();
            read += rows * step["Actual Loops"].as_f64().unwrap();
        }
        steps.extend(step["Plans"].as_array().into_iter().flatten());
    }
    read
}

/// Access asks for the live calls every few seconds, and a launcher for the state of a call every
/// second.
#[tokio::test]
async fn a_live_call_is_found_without_reading_those_that_are_over() {
    let dir = tempfile::tempdir().unwrap();
    let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
    seed_calls_of_a_rule(&pool).await;
    sqlx::raw_sql(
        "UPDATE proxy_operations SET phase='approved', http_status=NULL, live_until=20001
            WHERE operation='op-10';
        UPDATE proxy_operations SET phase='consumed', http_status=NULL, live_until=20002
            WHERE operation='op-20';
        -- An answered plan whose steps are left, one whose time is over and one that was stopped.
        UPDATE proxy_operations SET deployment=true, live_until=20003 WHERE operation='op-30';
        UPDATE proxy_operations SET deployment=true WHERE operation='op-40';
        UPDATE proxy_operations SET deployment=true, live_until=20004, phase='revoked',
            stopped=true, ended_by='owner' WHERE operation='op-50';
        INSERT INTO requests(id,agent,fingerprint,dedupe_key,body,approval_token_hash,status,
                             created_at,expires_at)
            VALUES('waiting','bot','f','bot|operation|op-waiting','{}','t','pending',4000,20000);
        ANALYZE agents, passkeys, automatic_rules, automatic_rule_versions, requests,
            history_repositories, proxy_operations, automatic_decisions;",
    )
    .execute(&pool)
    .await
    .unwrap();

    // Over half of the answered calls still have time left, and are not read either.
    let live: Vec<String> = sqlx::query(ACTIVE)
        .bind(2_000_i64)
        .bind(None::<i64>)
        .fetch_all(&pool)
        .await
        .unwrap()
        .iter()
        .map(|row| row.get("id"))
        .collect();
    assert_eq!(live, ["call-30", "call-20", "call-10"]);
    // Test-only: the statements are constant queries of this module's siblings.
    let explained = |sql| sqlx::AssertSqlSafe(format!("EXPLAIN (ANALYZE, FORMAT JSON) {sql}"));
    let query = sqlx::query_scalar(explained(ACTIVE))
        .bind(2_000_i64)
        .bind(None::<i64>);
    let read = rows_read(&pool, query).await;
    assert!(read < 20.0, "{read} rows");

    for (operation, expected) in [
        ("op-800", Some("call-800")),
        ("op-waiting", Some("waiting")),
        ("op-none", None),
    ] {
        let slot = format!("bot|operation|{operation}");
        let found: Option<String> = sqlx::query(REQUEST_OF_OPERATION)
            .bind("bot")
            .bind(0_i64)
            .bind(&slot)
            .bind(operation)
            .fetch_optional(&pool)
            .await
            .unwrap()
            .map(|row| row.get("id"));
        assert_eq!(found.as_deref(), expected, "{operation}");
        let query = sqlx::query_scalar(explained(REQUEST_OF_OPERATION))
            .bind("bot")
            .bind(0_i64)
            .bind(&slot)
            .bind(operation);
        let read = rows_read(&pool, query).await;
        assert!(read < 20.0, "{operation}: {read} rows");
    }
}

/// Every sweep asks for the launches to end, among all that there ever were.
#[tokio::test]
async fn the_plan_of_the_lapsed_lookup_uses_the_index() {
    let dir = tempfile::tempdir().unwrap();
    let pool = store::open(&dir.path().join("warden.db")).await.unwrap();
    seed_calls_of_a_rule(&pool).await;
    // 2000 launches each of an agent, of an app that keeps its role and of one that was removed.
    // All are over but the last ones, and two more of the removed app, of which one was closed.
    // Those of the apps that are over were closed too, but for two of the first app, and one more of
    // its last ones is open. One each of the agent and of the first app has a call that can be sent.
    seed_rows(
        &pool,
        "INSERT INTO trusted_apps(id,name,public_key,key_fingerprint,created_at,removed_at)
            VALUES(repeat('b',32),'desk-app','one','SHA256:one',0,NULL),
                  (repeat('c',32),'desk-app','two','SHA256:two',0,1800);
        INSERT INTO trusted_app_roles(request_id,app_id,role,passkey_id,approved_at,ends_at)
            VALUES('call-1',repeat('b',32),'launcher','key',0,90000),
                  ('call-2',repeat('c',32),'launcher','key',0,90000);
        INSERT INTO proxy_launches(agent,generation,session_id,project,repository,target,goal,
                                   revision,origin,started,end_before,confirmed_before)
            SELECT 'bot',lpad(i::text,32,'0'),'s','p','example/service','cluster','goal',1,'o',i,
                i+900,i+900 FROM generate_series(1,2000) i;
        INSERT INTO proxy_launches(launcher_app,generation,session_id,project,provider,
                                   project_label,session_label,credential_hash,started,end_before,
                                   confirmed_before,is_open)
            SELECT CASE WHEN i<=4000 THEN repeat('b',32) ELSE repeat('c',32) END,
                lpad(i::text,32,'0'),'s','p','claude','service','goal',lpad(i::text,64,'0'),
                at,at+900,at+900,i IN (2400,3000,3900,6002)
            FROM generate_series(2001,6002) i, LATERAL (SELECT CASE WHEN i<=4000 THEN i
                WHEN i<=6000 THEN i-4000 ELSE 4000 END AS at) started;
        INSERT INTO proxy_closed SELECT principal,generation FROM proxy_launches WHERE NOT is_open;
        UPDATE proxy_operations SET phase='approved',http_status=NULL,live_until=30000,
            generation=lpad('1000',32,'0') WHERE operation='op-1000';
        UPDATE proxy_operations SET phase='approved',http_status=NULL,live_until=30000,
            principal='launcher:'||repeat('b',32),generation=lpad('3000',32,'0')
            WHERE operation='op-3000';
        ANALYZE agents, requests, proxy_operations, proxy_launches, proxy_closed, trusted_apps,
            trusted_app_roles;",
    )
    .await;

    let agent = "agent:bot".to_owned();
    let app = |digit: &str| format!("launcher:{}", digit.repeat(32));
    for (sql, expected) in [
        (LAPSED, vec![(agent, 1000), (app("b"), 3000)]),
        (IDLE, vec![(app("b"), 2400), (app("b"), 3000)]),
        (WITHOUT_ROLE, vec![(app("c"), 6002)]),
    ] {
        let mut found: Vec<(String, i64)> = sqlx::query(sql)
            .bind(SWEPT)
            .fetch_all(&pool)
            .await
            .unwrap()
            .iter()
            .map(|row| {
                let (who, generation) = launch(row).unwrap();
                (principal(&who), generation.as_str().parse().unwrap())
            })
            .collect();
        found.sort();
        assert_eq!(found, expected);
        let steps = plan(&pool, sql).await;
        // The first looks for launches that it knows, the others for those of apps that are open.
        let index = if sql == LAPSED {
            "proxy_launches_pkey"
        } else {
            "proxy_launches_lease"
        };
        let explained = sqlx::AssertSqlSafe(format!("EXPLAIN (ANALYZE, FORMAT JSON) {sql}"));
        let read = rows_read(&pool, sqlx::query_scalar(explained).bind(SWEPT)).await;
        assert!(read < 20.0, "{read} rows: {steps:#?}");
        assert!(steps.iter().any(|s| s.contains(index)), "{steps:#?}");
    }

    // A registration counts the launches of its app too: 100 of the first app began in the 100 s
    // before, and two that are over and one that goes on are open.
    let (of_app, since) = (app("b"), SWEPT - 100);
    let taken = sqlx::query(TAKEN)
        .bind(&of_app)
        .bind(SWEPT)
        .bind(since)
        .fetch_one(&pool)
        .await
        .unwrap();
    let taken = ["open", "live", "recent"].map(|count| taken.get::<i64, _>(count));
    assert_eq!(taken, [3, 1, 100]);
    let explained = sqlx::AssertSqlSafe(format!("EXPLAIN (ANALYZE, FORMAT JSON) {TAKEN}"));
    let query = sqlx::query_scalar(explained)
        .bind(&of_app)
        .bind(SWEPT)
        .bind(since);
    let read = rows_read(&pool, query).await;
    assert!(read < 120.0, "{read} rows");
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
