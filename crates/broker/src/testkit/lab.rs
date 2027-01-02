//! Lab only, never merged: where the start of a test broker spends its time.
use std::fmt::Write as _;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

static MARKS: Mutex<Vec<(&'static str, u128, u64, u64, u64)>> = Mutex::new(Vec::new());

fn cpu(path: &str) -> u64 {
    std::fs::read_to_string(path).ok().and_then(|s| s.split(' ').next().and_then(|n| n.parse().ok())).unwrap_or(0)
}

fn own() -> u64 {
    std::fs::read_dir("/proc/self/task").map_or(0, |tasks| {
        tasks.flatten().map(|task| cpu(&format!("{}/schedstat", task.path().display()))).sum()
    })
}

/// The CPU of the client backends of this slot's server, and of its other processes.
fn server() -> (u64, u64) {
    static PARENT: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    let parent = PARENT.get_or_init(|| {
        let host = std::env::var("PGHOST").unwrap_or_default();
        let (root, slot) = host.rsplit_once('/').unwrap_or_default();
        let data = if slot == "0" { format!("{root}/data") } else { format!("{root}/data.{slot}") };
        let pid = std::fs::read_to_string(format!("{data}/postmaster.pid")).unwrap_or_default();
        pid.lines().next().unwrap_or_default().to_owned()
    });
    let children = std::fs::read_to_string(format!("/proc/{parent}/task/{parent}/children")).unwrap_or_default();
    let mut sum = (0, 0);
    for child in children.split_whitespace() {
        let line = std::fs::read_to_string(format!("/proc/{child}/cmdline")).unwrap_or_default();
        let used = cpu(&format!("/proc/{child}/schedstat"));
        if line.contains("warden_test") || line.contains(" run_") { sum.0 += used } else { sum.1 += used }
    }
    sum
}

/// Note the time and the CPU used so far.
pub fn mark(name: &'static str) {
    if std::env::var_os("LAB_OUT").is_none() {
        return;
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let (clients, others) = server();
    if let Ok(mut marks) = MARKS.lock() {
        marks.push((name, now, own(), clients, others));
    }
}

/// Write the marks with the size of the pool.
pub fn dump(sessions: u32) {
    let Some(out) = std::env::var_os("LAB_OUT") else { return };
    let marks = MARKS.lock().map(|mut marks| std::mem::take(&mut *marks)).unwrap_or_default();
    let mut text = String::new();
    let case = std::env::args().filter(|a| !a.starts_with('-')).nth(1).unwrap_or_default();
    for (name, now, own, clients, others) in marks {
        let _ = writeln!(text, "{} {case} {name} {now} {own} {clients} {others} {sessions}", std::process::id());
    }
    let path = std::path::Path::new(&out).join(format!("marks-{}", std::process::id()));
    if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
        let _ = std::io::Write::write_all(&mut file, text.as_bytes());
    }
}
