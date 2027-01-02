//! Each scene of a test begins with the rows that the prepared broker had.

use serde_json::json;
use warden_broker::testkit::{TestBroker, TestLauncher};
use warden_broker_proto::Id;

use super::services::may_call;

/// Deletes every row, but not what a broker reads as it opens its database.
const DELETE_ALL: &str = "DO $$
    DECLARE
        name text;
    BEGIN
        SET LOCAL session_replication_role = replica;
        FOR name IN SELECT tablename FROM pg_tables WHERE schemaname = current_schema()
            AND tablename NOT IN ('broker_identity', 'request_limits')
        LOOP
            EXECUTE format('DELETE FROM %I', name);
        END LOOP;
    END $$";

/// The rows of every table, each after the name of its table.
async fn every_table(broker: &TestBroker) -> Vec<(String, String)> {
    let pool = &broker.state().pool;
    let rows: String = sqlx::query_scalar(
        "SELECT string_agg(format('SELECT %L, to_jsonb(t)::text FROM %I t', tablename, tablename),
                           ' UNION ALL ')
         FROM pg_tables WHERE schemaname = current_schema()",
    )
    .fetch_one(pool)
    .await
    .unwrap();
    let rows = sqlx::query_as(sqlx::AssertSqlSafe(rows + " ORDER BY 1, 2"));
    rows.fetch_all(pool).await.unwrap()
}

#[tokio::test]
async fn a_scene_finds_every_row_as_it_was_prepared() {
    let broker = TestBroker::new().await;
    let app = TestLauncher::stored(&broker, "desk-app", &may_call(&[("GET", "/v1/status")])).await;
    app.register(&Id::random()).await;
    let prepared = every_table(&broker).await;
    let app = app.kept();
    let mut scenes = broker.into_scenes().await;

    let broker = scenes.next().await;
    assert_eq!(every_table(&broker).await, prepared);
    // Rows that are new, in tables with and without others, and some that change.
    let app = app.on(&broker);
    app.register(&Id::random()).await;
    app.enrol(&json!([])).await;
    TestLauncher::stored(&broker, "other-app", &may_call(&[("GET", "/v1/other")])).await;
    sqlx::query("UPDATE trusted_apps SET created_at = created_at + 1")
        .execute(&broker.state().pool)
        .await
        .unwrap();
    assert_ne!(every_table(&broker).await, prepared);
    drop(broker);

    let broker = scenes.next().await;
    assert_eq!(every_table(&broker).await, prepared);
    sqlx::raw_sql(DELETE_ALL)
        .execute(&broker.state().pool)
        .await
        .unwrap();
    assert_ne!(every_table(&broker).await, prepared);
    drop(broker);

    assert_eq!(every_table(&scenes.next().await).await, prepared);
}
