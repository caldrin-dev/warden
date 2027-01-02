//! Lab: where the time goes. Not for merging.
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use warden_broker::relay::{Buffers, RelayLimits};
use warden_broker::testkit::TestBroker;

use super::{
    OpenSsh, Setup, TARGET, approved_agent, await_events, key_target_on, key_target_with, login,
    small_buffers, text,
};

fn cpu() -> (u64, u64) {
    let stat = std::fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let fields: Vec<u64> = stat
        .rsplit(')')
        .next()
        .unwrap()
        .split_whitespace()
        .skip(1)
        .map(|f| f.parse().unwrap_or(0))
        .collect();
    if fields.len() < 14 {
        return (0, 0);
    }
    (
        (fields[10] + fields[11]) * 10,
        (fields[12] + fields[13]) * 10,
    )
}

struct Lap(Instant, (u64, u64));
impl Lap {
    fn new() -> Self {
        Self(Instant::now(), cpu())
    }
    fn lap(&mut self, what: &str) {
        let now = cpu();
        eprintln!(
            "LAB {what}: {} ms wall, own cpu {}, children {}",
            self.0.elapsed().as_millis(),
            now.0 - self.1.0,
            now.1 - self.1.1
        );
        *self = Self::new();
    }
}

fn run(what: &str, program: &str, args: &[&str]) {
    let began = Instant::now();
    let out = std::process::Command::new(program)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output();
    let took = began.elapsed().as_millis();
    let code = out.as_ref().ok().and_then(|o| o.status.code());
    eprintln!("LAB cmd {what}: {took} ms, {code:?}");
}

/// Prints each line of the log that came over 8 ms after the one before, with that one.
fn watch_log(
    path: std::path::PathBuf,
    began: Instant,
    stop: Arc<AtomicBool>,
) -> std::thread::JoinHandle<()> {
    std::thread::spawn(move || {
        let (mut seen, mut last, mut at) = (0, String::new(), began);
        while !stop.load(Ordering::SeqCst) {
            let said = std::fs::read(&path).unwrap_or_default();
            let end = said.iter().rposition(|b| *b == b'\n').map_or(0, |p| p + 1);
            if end > seen {
                let new = String::from_utf8_lossy(&said[seen..end]).into_owned();
                let now = Instant::now();
                let first = new.lines().next().unwrap_or_default();
                if now.duration_since(at) > Duration::from_millis(8) {
                    eprintln!(
                        "LAB log +{} ms (at {}): {last}  ==>  {first}",
                        now.duration_since(at).as_millis(),
                        began.elapsed().as_millis()
                    );
                }
                last = new.lines().last().unwrap_or_default().to_owned();
                at = now;
                seen = end;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    })
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread")]
async fn lab_password() {
    let mut lap = Lap::new();
    let (broker, sshd, relay, _password) = super::password_target().await;
    lap.lap("password target");
    let agent = approved_agent(&broker, "bot").await;
    lap.lap("agent");
    let ssh = OpenSsh::new(&broker, relay, &agent.key);
    for round in 0..2 {
        for (name, extra, remote, input) in [
            ("exec", &[][..], &["echo", "ok"][..], &b""[..]),
            ("exec pty", &["-tt"][..], &["echo", "ok"][..], &b""[..]),
            ("shell", &["-tt"][..], &[][..], &b"echo hi; exit 4\n"[..]),
        ] {
            eprintln!("LAB == password {name} {round}");
            let stop = Arc::new(AtomicBool::new(false));
            let watcher = watch_log(sshd.lab_log(), Instant::now(), Arc::clone(&stop));
            let out = ssh.run_as(TARGET, extra, remote, input).await;
            lap.lap(&format!("password {name}"));
            stop.store(true, Ordering::SeqCst);
            watcher.join().unwrap();
            if round == 0 {
                eprintln!("LAB out {}", text(&out.stdout));
            }
        }
    }
    drop((broker, sshd));
    let s = key_target_with(&RelayLimits::default()).await;
    let agent = approved_agent(&s.broker, "bot").await;
    let ssh = OpenSsh::new(&s.broker, s.relay, &agent.key);
    lap.lap("key target and agent");
    for _ in 0..2 {
        ssh.run(&["echo", "ok"]).await;
        lap.lap("key exec");
        ssh.run_as(TARGET, &["-tt"], &[], b"echo hi; exit 4\n")
            .await;
        lap.lap("key shell");
    }
    for file in ["sshd", "common-auth", "common-account", "common-session"] {
        let said = std::fs::read_to_string(format!("/etc/pam.d/{file}")).unwrap_or_default();
        for line in said
            .lines()
            .filter(|l| !l.starts_with('#') && !l.is_empty())
        {
            eprintln!("LAB pam {file}: {line}");
        }
    }
    for entry in std::fs::read_dir("/etc/update-motd.d")
        .into_iter()
        .flatten()
        .flatten()
    {
        let path = entry.path().display().to_string();
        run(&path, &path, &[]);
    }
    for _ in 0..2 {
        run(
            "run-parts motd",
            "run-parts",
            &["--lsbsysinit", "/etc/update-motd.d"],
        );
        run("bash -c true", "bash", &["-c", "true"]);
        run("bash -lic true", "bash", &["-lic", "true"]);
        run("bash -ic true", "bash", &["-ic", "true"]);
    }
    panic!("to show the output");
}

async fn transfer(name: &str, buffers: Buffers, size: usize) {
    let mut lap = Lap::new();
    let broker = TestBroker::new().await;
    lap.lap("broker");
    let s: Setup = key_target_on(
        broker,
        &RelayLimits {
            max_unauthenticated_per_ip: 10,
            buffers,
            ..RelayLimits::default()
        },
    )
    .await;
    lap.lap("sshd and relay");
    let agents = [
        approved_agent(&s.broker, "bot").await,
        approved_agent(&s.broker, "other").await,
    ];
    lap.lap("two agents");
    let mut payload = vec![0_u8; size];
    getrandom::fill(&mut payload).unwrap();
    lap.lap("one random payload");
    let payload = Arc::new(payload);
    let mut transfers = Vec::new();
    for i in 0..8 {
        let ssh = OpenSsh::new(&s.broker, s.relay, &agents[i % 2].key);
        let payload = Arc::clone(&payload);
        transfers.push(tokio::spawn(async move {
            let out = ssh.run_as(TARGET, &[], &["cat"], &payload).await;
            assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
            assert!(out.stdout == *payload, "other bytes came back");
        }));
    }
    await_events(&s.broker, "relay_session_started", 8).await;
    lap.lap(&format!("{name}: all started"));
    for transfer in transfers {
        transfer.await.unwrap();
    }
    lap.lap(&format!("{name}: all done"));
    await_events(&s.broker, "relay_session_ended", 8).await;
    lap.lap("audited");
    drop(s);
    lap.lap("dropped");
}

#[tokio::test(flavor = "multi_thread")]
async fn lab_transfers() {
    for _ in 0..2 {
        transfer("1k", small_buffers(), 1 << 10).await;
        transfer("1m", small_buffers(), 1 << 20).await;
        transfer("3m", small_buffers(), 3 << 20).await;
        transfer("5.5m", small_buffers(), 11 << 19).await;
    }
    panic!("to show the output");
}

#[tokio::test(flavor = "multi_thread")]
async fn lab_steps() {
    for _ in 0..3 {
        let mut lap = Lap::new();
        let broker = TestBroker::new().await;
        lap.lap("step broker");
        let s = key_target_on(broker, &RelayLimits::default()).await;
        lap.lap("step sshd and relay");
        let agent = approved_agent(&s.broker, "bot").await;
        lap.lap("step agent");
        let ssh = OpenSsh::new(&s.broker, s.relay, &agent.key);
        lap.lap("step ssh files");
        ssh.run(&["true"]).await;
        lap.lap("step openssh true");
        ssh.run(&["true"]).await;
        lap.lap("step openssh true again");
        let c = login(&s.broker, s.relay, TARGET, &agent.key).await;
        lap.lap("step russh login");
        let held = super::hold_session(&s, &agent.key).await;
        lap.lap("step russh login and held command");
        drop((c, held));
        s.broker.stop_relay().await;
        lap.lap("step stop relay");
        drop(s);
        lap.lap("step drop");
    }
    panic!("to show the output");
}
