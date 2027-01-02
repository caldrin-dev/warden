//! Temporary measurements.
use std::time::Instant;

use crate::common::own_database::{OwnDatabase, run_server};
use crate::common::pinned_deployment::Deployment;
use warden_broker::store::fixture;
use warden_broker::store::standalone::{look, prepare::prepare};

macro_rules! t {
    ($out:ident, $n:literal, $e:expr) => {{
        let at = Instant::now();
        let v = $e;
        $out.push(format!(
            "{:8.1} ms  {}",
            at.elapsed().as_secs_f64() * 1e3,
            $n
        ));
        v
    }};
}

#[tokio::test(flavor = "multi_thread")]
async fn measure() {
    let mut o: Vec<String> = Vec::new();
    let n = std::fs::read_dir("/etc/ssl/certs")
        .map(|d| d.count())
        .unwrap_or(0);
    let all = std::fs::read_to_string("/etc/ssl/certs/ca-certificates.crt").unwrap_or_default();
    o.push(format!("certs dir {n}, bundle {}", all.len()));
    for _ in 0..3 {
        t!(o, "client", reqwest::Client::builder().build().unwrap());
    }
    for _ in 0..2 {
        t!(o, "--version", run_server(&[], &["--version"], &[]));
    }
    let dep = t!(o, "pinned deployment", Deployment::with(&[]).await);
    for _ in 0..3 {
        t!(
            o,
            "stage verify",
            dep.run(&["stage-catalog", "--verify", &dep.pin])
        );
        t!(
            o,
            "stage verify, all certs",
            dep.run_with(
                &[
                    ("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt"),
                    ("SSL_CERT_DIR", "/etc/ssl/certs")
                ],
                &["stage-catalog", "--verify", &dep.pin]
            )
        );
        t!(o, "extend refused", dep.extend(&[], &["--commit"]));
        t!(o, "agent list", dep.run(&["agent", "list"]));
    }
    for _ in 0..3 {
        t!(o, "broker", warden_broker::testkit::TestBroker::new().await);
    }
    for _ in 0..2 {
        let s = t!(o, "own database", OwnDatabase::new().await);
        let role = t!(o, "role", s.service_role().await);
        fixture::connect_with(s.options(None));
        t!(
            o,
            "prepare",
            prepare(&role, super::standalone::ROOT).await.unwrap()
        );
        t!(o, "look", look().await.unwrap());
        for _ in 0..3 {
            t!(
                o,
                "prepare again",
                prepare(&role, super::standalone::ROOT).await.unwrap()
            );
        }
        for _ in 0..3 {
            t!(o, "snapshot", super::standalone::snapshot(&s.pool).await);
        }
        s.change(format!("CREATE SCHEMA r; CREATE VIEW r.c AS SELECT * FROM warden_standalone.layout; GRANT INSERT ON r.c TO {role}")).await;
        for _ in 0..3 {
            t!(
                o,
                "prepare refused",
                prepare(&role, super::standalone::ROOT).await.unwrap_err()
            );
        }
        s.change("DROP SCHEMA r CASCADE").await;
        for _ in 0..2 {
            let mut service = t!(
                o,
                "service start",
                super::standalone::serve::Service::start(&s, &role.to_string()).await
            );
            t!(o, "service running", service.until("running", None).await);
            t!(o, "service stop", service.stop().await);
        }
    }
    panic!("\n{}", o.join("\n"));
}
