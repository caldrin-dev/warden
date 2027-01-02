//! Temporary measurements.
use std::time::Instant;

use crate::common::own_database::OwnDatabase;
use crate::common::pinned_deployment::Deployment;
use warden_broker::store::fixture;
use warden_broker::store::standalone::{look, prepare::prepare};

macro_rules! t {
    ($out:ident, $n:literal, $e:expr) => {{
        let from = log().len();
        let at = Instant::now();
        let v = $e;
        let took = at.elapsed().as_secs_f64() * 1e3;
        $out.push(format!("{took:8.1} ms  {}", $n));
        $out.push(log()[from..].to_owned());
        v
    }};
}

fn log() -> String {
    let host = std::path::PathBuf::from(std::env::var_os("PGHOST").unwrap());
    std::fs::read_to_string(host.parent().unwrap().join("log")).unwrap_or_default()
}

const LOG: [(&str, &str); 2] = [
    ("log_min_duration_statement", "0"),
    ("log_connections", "on"),
];
const OPTIONS: (&str, &str) = (
    "PGOPTIONS",
    "-c log_min_duration_statement=0 -c log_connections=on",
);

#[tokio::test(flavor = "multi_thread")]
async fn measure() {
    let mut o: Vec<String> = Vec::new();
    let s = OwnDatabase::new().await;
    let role = s.service_role().await;
    fixture::connect_with(s.options(None).options(LOG));
    t!(
        o,
        "prepare",
        prepare(&role, super::standalone::ROOT).await.unwrap()
    );
    t!(o, "look", look().await.unwrap());
    t!(
        o,
        "prepare again",
        prepare(&role, super::standalone::ROOT).await.unwrap()
    );
    t!(
        o,
        "prepare again",
        prepare(&role, super::standalone::ROOT).await.unwrap()
    );
    s.change(format!(
        "ALTER ROLE {role} SET log_min_duration_statement = 0"
    ))
    .await;
    let mut service = t!(o, "service", {
        let service =
            super::standalone::serve::Service::start_with(&s, &role.to_string(), &[]).await;
        service.until("running", None).await;
        service
    });
    service.stop().await;
    let mut service = t!(o, "service", {
        let service =
            super::standalone::serve::Service::start_with(&s, &role.to_string(), &[]).await;
        service.until("running", None).await;
        service
    });
    service.stop().await;
    let dep = Deployment::with(&[]).await;
    t!(
        o,
        "stage verify",
        dep.run_with(&[OPTIONS], &["stage-catalog", "--verify", &dep.pin])
    );
    t!(
        o,
        "agent list",
        dep.run_with(&[OPTIONS], &["agent", "list"])
    );
    panic!("\n{}", o.join("\n"));
}
