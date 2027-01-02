//! Lab only, never merged: the sessions of a broker start, an approval and two uses.
use std::sync::atomic::Ordering;
use std::time::Instant;

use sqlx::{ConnectOptions as _, Connection as _};
use warden_broker::store::{LAB_EAGER, LAB_SESSIONS};
use warden_broker::testkit::TestBroker;

use super::{get, setup_on};

async fn round(cap: u32) -> ([f64; 4], u32) {
    // 9 stands for a pool of 8 with each connection returned at once.
    LAB_EAGER.store(cap == 9, Ordering::Relaxed);
    let cap = cap.min(8);
    LAB_SESSIONS.store(cap, Ordering::Relaxed);
    let ms = |at: Instant| at.elapsed().as_secs_f64() * 1e3;
    let at = Instant::now();
    let broker = TestBroker::new().await;
    let start = ms(at);
    let at = Instant::now();
    let s = setup_on(broker, |_| {}).await;
    let setup = ms(at);
    let at = Instant::now();
    get(&s, "/v1/hello").await;
    let one = ms(at);
    let at = Instant::now();
    get(&s, "/v1/hello").await;
    let two = ms(at);
    ([start, setup, one, two], s.broker.lab_pool().size())
}

#[tokio::test]
async fn measure() {
    let mut out = vec![String::new()];
    let admin = sqlx::postgres::PgConnectOptions::new();
    round(8).await;
    for cap in [8, 9, 1].repeat(12) {
        let done =
            tokio::time::timeout(std::time::Duration::from_secs(3), Box::pin(round(cap))).await;
        out.push(match done {
            Ok((t, n)) => format!(
                "ROUND {cap} {:.1} {:.1} {:.1} {:.1} sessions {n}",
                t[0], t[1], t[2], t[3]
            ),
            Err(_) => format!("ROUND {cap} stuck"),
        });
    }
    let mut conn = admin.connect().await.unwrap();
    for sql in [
        "ALTER SYSTEM SET log_min_duration_statement = 0",
        "ALTER SYSTEM SET log_connections = 'all'",
        "ALTER SYSTEM SET log_line_prefix = '%n %p '",
        "SELECT pg_reload_conf()",
    ] {
        sqlx::raw_sql(sql).execute(&mut conn).await.unwrap();
    }
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let (t, n) = Box::pin(round(9)).await;
    out.push(format!("TRACED {t:.1?} sessions {n}"));
    let root = std::env::var("PGHOST").unwrap();
    let root = root.rsplit_once('/').unwrap().0.to_owned();
    let log: String = sqlx::query_scalar("SELECT pg_read_file($1)")
        .bind(format!("{root}/log"))
        .fetch_one(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
    for line in log
        .lines()
        .filter(|l| l.contains("duration:") || l.contains("connection"))
    {
        out.push(format!(
            "LOG {}",
            line.chars().take(230).collect::<String>()
        ));
    }
    panic!("{}", out.join("\n"));
}
