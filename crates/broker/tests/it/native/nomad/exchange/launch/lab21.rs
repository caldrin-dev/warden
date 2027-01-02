//! Lab only: what each step costs.
use super::requests::answer;
use super::rules::{always, proposal};
use super::{Fixture, StatusCode, json, request};

fn mark() -> (std::time::Instant, f64) {
    let cpu = std::fs::read_to_string("/proc/self/schedstat").unwrap();
    let ran: f64 = cpu.split(' ').next().unwrap().parse().unwrap();
    (std::time::Instant::now(), ran / 1e6)
}

async fn say(f: &Fixture, name: &str, n: u32, since: (std::time::Instant, f64)) {
    let now = mark();
    let n = f64::from(n);
    println!(
        "LAB {name} wall {:.1} cpu {:.1}",
        since.0.elapsed().as_secs_f64() * 1000. / n,
        (now.1 - since.1) / n
    );
    let text = format!("SELECT 'LABMARK {name}'");
    let pool = &f.broker.state().pool;
    sqlx::query(sqlx::AssertSqlSafe(text))
        .execute(pool)
        .await
        .unwrap();
}

const N: u32 = 30;

async fn launches() -> Vec<Fixture> {
    let m = mark();
    let first = Fixture::new().await;
    say(&first, "first", 1, m).await;
    let m = mark();
    let mut all = Vec::new();
    for n in 0..N {
        let mut one = first.another(&format!("lab-{n}")).await;
        one.passkey = first.passkey.clone();
        all.push(one);
    }
    say(&first, "another", N, m).await;
    drop(first.passkey().await);
    all.push(first);
    all
}

#[tokio::test]
async fn uses() {
    let all = launches().await;
    for _ in 0..3 {
        let m = mark();
        let mut made = Vec::new();
        for f in &all[..30] {
            made.push(f.propose().await);
        }
        say(&all[30], "propose", N, m).await;
        let m = mark();
        for (f, (_, url, _)) in all.iter().zip(&made) {
            f.approve(url).await;
        }
        say(&all[30], "approve", N, m).await;
        let m = mark();
        for (f, (reference, ..)) in all.iter().zip(&made) {
            answer(f);
            let send = json!({"operation_b64":reference["operation_b64"],"request":request()});
            assert_eq!(f.post("use", &send).await.status, StatusCode::OK);
        }
        say(&all[30], "use", N, m).await;
        let m = mark();
        for (f, (reference, ..)) in all.iter().zip(&made) {
            assert_eq!(f.status(reference).await, "completed");
        }
        say(&all[30], "status", N, m).await;
    }
}

#[tokio::test]
async fn always_all() {
    let all = launches().await;
    let m = mark();
    for f in &all[..30] {
        always(f, "create", &proposal(f, &request())).await;
    }
    say(&all[30], "always", N, m).await;
}

#[tokio::test]
async fn asks() {
    let all = launches().await;
    for f in &all[..30] {
        always(f, "create", &proposal(f, &request())).await;
    }
    for _ in 0..3 {
        let m = mark();
        for f in &all[..30] {
            let made = f.post("create", &proposal(f, &request())).await;
            assert_eq!(made.json()["status"], "approved", "{}", made.body);
        }
        say(&all[30], "by rule", N, m).await;
        let m = mark();
        for f in &all[..30] {
            f.broker.get("/grants").await;
        }
        say(&all[30], "grants", N, m).await;
        let m = mark();
        for f in &all[..30] {
            f.renew().await;
        }
        say(&all[30], "renew", N, m).await;
    }
}
