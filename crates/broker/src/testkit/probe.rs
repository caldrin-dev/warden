//! PROBE
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;
use tracing::field::{Field, Visit};

type Sums = BTreeMap<String, (u32, f64, f64)>;
static SUMS: Mutex<Sums> = Mutex::new(BTreeMap::new());
static START: OnceLock<Instant> = OnceLock::new();

fn cpu() -> f64 {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let rest = stat.rsplit_once(')').map_or("", |(_, rest)| rest);
    let fields: Vec<&str> = rest.split_whitespace().collect();
    let tick = |n: usize| {
        fields
            .get(n)
            .and_then(|t| t.parse::<f64>().ok())
            .unwrap_or(0.0)
    };
    (tick(11) + tick(12)) * 10.0
}
/// CPU of the server of this slot: the postmaster, its dead and its live children.
fn pg() -> f64 {
    let Ok(host) = std::env::var("PGHOST") else {
        return 0.0;
    };
    let lock = std::fs::read_to_string(format!("{host}/.s.PGSQL.5432.lock")).unwrap_or_default();
    let Some(master) = lock.lines().next().map(str::to_owned) else {
        return 0.0;
    };
    let mut sum = 0.0;
    for entry in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let Ok(stat) = std::fs::read_to_string(format!("/proc/{name}/stat")) else {
            continue;
        };
        let Some((_, rest)) = stat.rsplit_once(')') else {
            continue;
        };
        let fields: Vec<&str> = rest.split_whitespace().collect();
        let tick = |n: usize| {
            fields
                .get(n)
                .and_then(|t| t.parse::<f64>().ok())
                .unwrap_or(0.0)
        };
        if name == master {
            sum += tick(11) + tick(12) + tick(13) + tick(14);
        } else if fields.get(1) == Some(&master.as_str()) {
            sum += tick(11) + tick(12);
        }
    }
    sum * 10.0
}
static PG: OnceLock<f64> = OnceLock::new();
fn add(what: String, ms: f64, db: f64) {
    let mut sums = SUMS.lock().unwrap();
    let sum = sums.entry(what).or_default();
    sum.0 += 1;
    sum.1 += ms;
    sum.2 += db;
}
fn db() -> f64 {
    SUMS.lock()
        .unwrap()
        .iter()
        .filter(|(k, _)| k.starts_with("Q "))
        .map(|(_, v)| v.1)
        .sum()
}
struct Statements;
#[derive(Default)]
struct Read(String, f64);
impl Visit for Read {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "summary" {
            self.0 = format!("{value:?}");
        }
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "summary" || (field.name() == "db.statement" && !value.trim().is_empty())
        {
            self.0 = value.to_owned();
        }
    }
    fn record_f64(&mut self, field: &Field, value: f64) {
        if field.name() == "elapsed_secs" {
            self.1 = value * 1000.0;
        }
    }
}
impl tracing::Subscriber for Statements {
    fn enabled(&self, meta: &tracing::Metadata<'_>) -> bool {
        meta.target() == "sqlx::query"
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut read = Read::default();
        event.record(&mut read);
        let words: Vec<&str> = read.0.split_whitespace().collect();
        let text: String = words.join(" ").chars().take(150).collect();
        let first = !SUMS.lock().unwrap().contains_key(&format!("Q {text}"));
        add(format!("Q {text}"), read.1, 0.0);
        if first {
            add("1 first".to_owned(), read.1, 0.0);
        }
        if read.1 > 8.0 {
            add(format!("X {text}"), read.1, 0.0);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}
/// PROBE
#[allow(missing_debug_implementations)]
pub struct Timed(Instant, String, f64);
/// PROBE
pub fn timed(what: impl Into<String>) -> Timed {
    if START.set(Instant::now()).is_ok() {
        let _ = PG.set(pg());
        let _ = tracing::subscriber::set_global_default(Statements);
    }
    Timed(Instant::now(), what.into(), db())
}
impl Drop for Timed {
    fn drop(&mut self) {
        add(
            format!("T {}", self.1),
            self.0.elapsed().as_secs_f64() * 1000.0,
            db() - self.2,
        );
    }
}
/// PROBE
pub fn said() {
    let wall = START
        .get()
        .map_or(0.0, |at| at.elapsed().as_secs_f64() * 1000.0);
    let sums = SUMS.lock().unwrap();
    let (n, total) = sums
        .iter()
        .filter(|(k, _)| k.starts_with("Q "))
        .fold((0, 0.0), |a, (_, v)| (a.0 + v.0, a.1 + v.1));
    eprintln!(
        "@@W wall {wall:.0} cpu {:.0} pg {:.0} queries {n} db {total:.0}",
        cpu(),
        pg() - PG.get().unwrap_or(&0.0)
    );
    for (what, (count, ms, db)) in sums.iter() {
        eprintln!("@@S {count} {ms:.1} {db:.1} {what}");
    }
}
