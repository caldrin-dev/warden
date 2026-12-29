use std::collections::BTreeSet;

use serde_json::json;

use super::{end_access_to, what_names};
use crate::testkit::new_database;

const ENDS: i64 = 1_000;

/// What ends at a time is over at that time, and in force until then.
#[tokio::test]
async fn what_is_over_neither_ends_nor_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let pool = new_database(&dir.path().join("db.sqlite")).await;
    let grant = "a".repeat(32);
    let view = json!({
        "grant_id": grant, "not_before": 1, "not_after": ENDS,
        "access": {
            "kind": "api", "secret": "home-api", "origin": "https://api.example.com",
            "methods": ["GET"], "path_prefix": "/", "header": "Authorization", "digest": "d",
        },
    });
    let approved = format!(
        "INSERT INTO agents(name,key_hash,created_at) VALUES('agent','h',1);
         INSERT INTO requests(id,agent,fingerprint,dedupe_key,body,approval_token_hash,status,
             created_at,expires_at) VALUES('used','agent','f','used','{{}}','used','approved',1,2);
         INSERT INTO grants(id,request_id,agent,window_secs,not_before,not_after,view)
             VALUES('{grant}','used','agent',60,1,{ENDS},'{view}')"
    );
    let mut conn = pool.acquire().await.unwrap();
    sqlx::raw_sql(sqlx::AssertSqlSafe(approved))
        .execute(&mut *conn)
        .await
        .unwrap();
    let names = BTreeSet::from(["home-api"]);
    for (now, live) in [(ENDS, 0), (ENDS - 1, 1)] {
        let found = what_names(&mut conn, &names, now).await.unwrap();
        let Ok(to_end) = found else {
            panic!("nothing refuses the removal");
        };
        let (ended, events) = end_access_to(&mut conn, to_end, now).await.unwrap();
        assert_eq!((ended.len(), events.len()), (live, live), "{now}");
    }

    // Neither can be read, so each refuses for as long as it waits.
    let waiting = format!(
        "INSERT INTO requests(id,agent,fingerprint,dedupe_key,body,approval_token_hash,status,
             created_at,expires_at) VALUES('asked','agent','f','a','{{}}','a','pending',1,{ENDS});
         INSERT INTO delegates(name,digest,created) VALUES('controller','c',1);
         INSERT INTO native_requests(delegate,nonce,generation,revision,envelope,fingerprint,
             destination,created,expires,state,changed)
             VALUES('controller','n','g',1,'{{}}','f','d',1,{ENDS},'pending',1)"
    );
    sqlx::raw_sql(sqlx::AssertSqlSafe(waiting))
        .execute(&mut *conn)
        .await
        .unwrap();
    for (now, refusing) in [(ENDS, 0), (ENDS - 1, 2)] {
        let found = what_names(&mut conn, &names, now).await.unwrap();
        assert_eq!(found.err().map_or(0, |held| held.len()), refusing, "{now}");
    }
}
