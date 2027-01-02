//! Lab only.
use warden_broker::testkit::TestBroker;
macro_rules! starts { ($($n:ident)*) => { $(#[tokio::test] async fn $n() { let b = TestBroker::new().await; drop(b); })* } }
starts! { s01 s02 s03 s04 s05 s06 s07 s08 s09 s10 s11 s12 s13 s14 s15 s16 s17 s18 s19 s20 s21 s22 s23 s24 s25 s26 s27 s28 s29 s30 s31 s32 }
#[test]
fn nothing1() {}
#[test]
fn nothing2() {}
#[test]
fn nothing3() {}
#[test]
fn nothing4() {}
async fn copies() {
    use sqlx::{ConnectOptions as _, Connection as _, Executor as _};
    let options = || sqlx::postgres::PgConnectOptions::new().ssl_mode(sqlx::postgres::PgSslMode::Disable);
    let mut c = options().connect().await.unwrap();
    let mut said = String::from("LAB25");
    for round in 0..4 {
        let id = || format!("warden_{}", warden_broker_proto::Id::random().as_str());
        for kind in ["schema", "wal_log", "file_copy"] {
            let n = id();
            let t = std::time::Instant::now();
            let sql = if kind == "schema" { format!("SELECT testkit_snapshot.make_state('{n}')") }
                else { format!("CREATE DATABASE {n} TEMPLATE lab_ready STRATEGY {kind}") };
            c.execute(sqlx::AssertSqlSafe(sql)).await.unwrap();
            let made = t.elapsed();
            let mut first = std::time::Duration::ZERO;
            let mut dropped = std::time::Duration::ZERO;
            if kind != "schema" {
                let t = std::time::Instant::now();
                let d = options().database(&n).connect().await.unwrap();
                first = t.elapsed();
                d.close().await.unwrap();
                let t = std::time::Instant::now();
                c.execute(sqlx::AssertSqlSafe(format!("DROP DATABASE {n} WITH (FORCE)"))).await.unwrap();
                dropped = t.elapsed();
            }
            said += &format!("\nLAB25 {round} {kind} made {:.1} connect {:.1} drop {:.1}", made.as_secs_f64()*1e3, first.as_secs_f64()*1e3, dropped.as_secs_f64()*1e3);
        }
    }
    let sh = std::process::Command::new("sh").arg("-c").arg("df -PTh \"$PGHOST\" /dev/shm /tmp /var/tmp; nproc; grep -m1 'model name' /proc/cpuinfo; id -u; free -g | head -2; postgres --version || ls /usr/lib/postgresql").output().unwrap();
    panic!("{said}\n{}", String::from_utf8_lossy(&sh.stdout));
}
macro_rules! copying { ($($n:ident)*) => { $(#[tokio::test] async fn $n() { copies().await })* } }
copying! { c01 c02 c03 c04 c05 c06 c07 c08 c09 c10 c11 c12 c13 c14 c15 c16 }
