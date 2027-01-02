//! Lab only: what each request of a launcher test costs.
use std::collections::BTreeMap;
use std::time::Instant;

use super::*;
use crate::approver_decisions::begin_shown;

type Said = BTreeMap<&'static str, (f64, f64, f64, u32)>;
type Statements = BTreeMap<(&'static str, String), (i64, f64, f64)>;

fn ran(pid: &str) -> f64 {
    let Ok(tasks) = std::fs::read_dir(format!("/proc/{pid}/task")) else {
        return 0.;
    };
    let mut all = 0.;
    for task in tasks.flatten() {
        let Ok(cpu) = std::fs::read_to_string(task.path().join("schedstat")) else {
            continue;
        };
        let ran: f64 = cpu.split(' ').next().unwrap().parse().unwrap();
        all += ran / 1e6;
    }
    all
}

fn postgres() -> f64 {
    let mut all = 0.;
    for entry in std::fs::read_dir("/proc").unwrap().flatten() {
        let pid = entry.file_name().into_string().unwrap();
        let is = std::fs::read_to_string(format!("/proc/{pid}/comm"));
        if is.is_ok_and(|comm| comm.starts_with("postgres")) {
            all += ran(&pid);
        }
    }
    all
}

struct Meter<'a> {
    broker: &'a TestBroker,
    said: Said,
    statements: Statements,
    sql: bool,
}

impl Meter<'_> {
    async fn step<T>(&mut self, name: &'static str, n: u32, work: impl Future<Output = T>) -> T {
        let pool = &self.broker.state().pool;
        if self.sql {
            sqlx::query("SELECT public.pg_stat_statements_reset()")
                .execute(pool)
                .await
                .unwrap();
        }
        let (before, since) = ((ran("self"), postgres()), Instant::now());
        let done = work.await;
        let wall = since.elapsed().as_secs_f64() * 1000.;
        let to = self.said.entry(name).or_default();
        to.0 += wall;
        to.1 += ran("self") - before.0;
        to.2 += postgres() - before.1;
        to.3 += n;
        if self.sql {
            let rows: Vec<(String, i64, f64, f64)> = sqlx::query_as(
                "SELECT query, calls, total_plan_time, total_exec_time FROM public.pg_stat_statements",
            )
            .fetch_all(pool)
            .await
            .unwrap();
            for (query, calls, plan, exec) in rows {
                let to = self.statements.entry((name, query)).or_default();
                to.0 += calls;
                to.1 += plan;
                to.2 += exec;
            }
        }
        done
    }

    fn say(&self, round: &str) {
        for (name, (wall, own, pg, n)) in &self.said {
            let n = f64::from(*n);
            println!(
                "LAB {round} {name} n {n} wall {:.2} own {:.2} postgres {:.2}",
                wall / n,
                own / n,
                pg / n
            );
        }
        for ((name, query), (calls, plan, exec)) in &self.statements {
            let n = f64::from(self.said[name].3);
            let query = query.split_whitespace().collect::<Vec<_>>().join(" ");
            let per = f64::from(i32::try_from(*calls).unwrap()) / n;
            println!(
                "SQL {round} {name}\t{per:.2}\t{:.3}\t{:.3}\t{query}",
                plan / n,
                exec / n
            );
        }
    }
}

#[tokio::test]
async fn costs() {
    let sql = std::env::var("LAB_SQL").is_ok_and(|on| !on.is_empty());
    let rounds: u32 = std::env::var("LAB_ROUNDS").map_or(3, |n| n.parse().unwrap());
    let (since, before) = (Instant::now(), (ran("self"), postgres()));
    let broker = TestBroker::new().await;
    let app = TestLauncher::stored(&broker, APP, &signs_in(&[(PROJECT, REPOSITORY)])).await;
    let phone = Phone::enrol(&broker, &app.app).await;
    println!(
        "LAB start wall {:.1} own {:.1} postgres {:.1}",
        since.elapsed().as_secs_f64() * 1000.,
        ran("self") - before.0,
        postgres() - before.1
    );
    let mut first = true;
    for at in 0..rounds {
        let mut meter = Meter { broker: &broker, said: Said::new(), statements: Statements::new(), sql };
        for _ in 0..if first { 1 } else { 8 } {
            broker.clock.advance(61);
            let mut launches = Vec::new();
            meter
                .step("register", 4, async {
                    for _ in 0..4 {
                        launches.push(app.register(&Id::random()).await);
                    }
                })
                .await;
            let mut waits = Vec::new();
            meter
                .step("create", 4, async {
                    for launch in &launches {
                        waits.push(waiting(&broker, launch, &a_commit(launch).0).await);
                    }
                })
                .await;
            let mut answers = Vec::new();
            meter
                .step("show", 4, async {
                    for (request, _) in &waits {
                        answers.push(shown(&show(&broker, &app.app, request).await));
                    }
                })
                .await;
            let mut begun = Vec::new();
            meter
                .step("challenge", 4, async {
                    for ((request, _), answer) in waits.iter().zip(&answers) {
                        let what = (request, "none", "once");
                        begun.push(begin_shown(&broker, &app.app, &phone, answer, what).await);
                    }
                })
                .await;
            meter
                .step("decide", 4, async {
                    for begun in &begun {
                        let answer = decide(&broker, &app.app, &phone, begun).await;
                        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
                    }
                })
                .await;
            meter
                .step("status", 4, async {
                    for (launch, (_, operation)) in launches.iter().zip(&waits) {
                        drop(told(&broker, launch, operation).await);
                    }
                })
                .await;
            meter
                .step("always", 1, async {
                    always(&broker, &launches[0], &a_commit(&launches[0]).0, "session").await;
                })
                .await;
            let rule = the_rule(&broker).await;
            meter
                .step("by rule", 1, async {
                    assert!(passes(&broker, &launches[0], &a_commit(&launches[0]).0).await);
                })
                .await;
            meter
                .step("delete", 1, async { stop(&broker, &rule, "delete").await })
                .await;
            meter
                .step("count", 4, async {
                    for _ in 0..4 {
                        saved(&broker).await;
                    }
                })
                .await;
        }
        meter.say(if first { "cold" } else { "warm" });
        println!("LAB sessions {} round {at}", broker.state().pool.size());
        first = false;
    }
}
