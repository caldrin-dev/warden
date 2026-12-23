use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use getrandom::{SysRng, rand_core::UnwrapErr};
use ssh_key::{Algorithm, PrivateKey};
use warden_broker::test_keys::nested_certificate;
use warden_broker_proto::Id;

use super::process::is_agent_command;
use super::{
    GrantRecord, Route, add_key, choose_socket_dir, cleanup_expired_in, discard_grant_in, is_gone,
    is_listening, is_safe_host, kill, load_grants, own_socket_dirs, parse_agent_pid, prepare_in,
    record, remove_stale_temps, socket_dir, socket_path, start_in, write_known_hosts,
    write_new_private,
};
use crate::ssh_agent::AgentClient;

fn host_key() -> String {
    PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519)
        .unwrap()
        .public_key()
        .to_openssh()
        .unwrap()
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

/// Short private roots for grants and sockets.
fn roots() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("wdnu")
        .tempdir_in("/tmp")
        .unwrap()
}

#[test]
fn known_hosts_brackets_non_default_port() {
    let dir = tempfile::tempdir().unwrap();
    let key = host_key();
    let path =
        write_known_hosts(dir.path(), "127.0.0.1", 2222, std::slice::from_ref(&key)).unwrap();
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        format!("[127.0.0.1]:2222 {key}\n")
    );

    let other = tempfile::tempdir().unwrap();
    let path = write_known_hosts(other.path(), "pi.lan", 22, std::slice::from_ref(&key)).unwrap();
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        format!("pi.lan {key}\n")
    );
}

/// The CLI's own parsers of keys and certificates from the broker: nested
/// certificates are an error, not a stack overflow.
#[test]
fn nested_certificates_from_the_broker_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    for depth in [2, 3_500] {
        let blob = STANDARD.encode(nested_certificate(depth));
        for key_type in ["ssh-ed25519-cert-v01@openssh.com", "ssh-ed25519"] {
            let line = format!("{key_type} {blob}");
            assert!(write_known_hosts(dir.path(), "h", 22, std::slice::from_ref(&line)).is_err());
            assert!(ssh_key::Certificate::from_openssh(&line).is_err());
        }
    }
}

#[test]
fn known_hosts_drops_comments_and_rejects_injection() {
    let dir = tempfile::tempdir().unwrap();
    let key = host_key();
    let path = write_known_hosts(dir.path(), "h", 22, &[format!("{key} root@box")]).unwrap();
    assert_eq!(std::fs::read_to_string(path).unwrap(), format!("h {key}\n"));

    let dir = tempfile::tempdir().unwrap();
    let injected = format!("{key}\n@cert-authority * {key}");
    assert!(write_known_hosts(dir.path(), "h", 22, &[injected]).is_err());
    assert!(write_known_hosts(dir.path(), "h", 22, &["@revoked x".to_owned()]).is_err());
    assert!(write_known_hosts(dir.path(), "h", 22, &[]).is_err());
    assert!(
        write_known_hosts(
            dir.path(),
            "-oProxyCommand=x",
            22,
            std::slice::from_ref(&key)
        )
        .is_err()
    );
    assert!(write_known_hosts(dir.path(), "a,b", 22, std::slice::from_ref(&key)).is_err());
    assert!(write_known_hosts(dir.path(), "*", 22, &[key]).is_err());
}

/// A relay grant pins the relay's host key at the relay's address, so
/// ssh accepts the relay and nothing else.
#[test]
fn known_hosts_pin_relay_key_at_relay_address() {
    let dir = tempfile::tempdir().unwrap();
    let relay_key = host_key();
    let path = write_known_hosts(
        dir.path(),
        "relay.example.com",
        2222,
        &[format!("{relay_key} warden-relay")],
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        format!("[relay.example.com]:2222 {relay_key}\n")
    );
    assert_eq!(mode(&path), 0o600);
    let other = tempfile::tempdir().unwrap();
    assert!(write_known_hosts(other.path(), "-relay", 2222, &[relay_key]).is_err());
}

#[test]
fn records_without_route_are_direct() {
    let raw = serde_json::json!({
        "grant_id": Id::random(),
        "target": "pi",
        "host": "192.0.2.2",
        "port": 22,
        "user": "alice",
        "not_after": 10,
        "socket": "/tmp/s.sock",
        "pid": 1,
    });
    let rec: GrantRecord = serde_json::from_value(raw.clone()).unwrap();
    assert_eq!(rec.route, Route::Direct);
    let mut relayed = raw;
    relayed["route"] = "relay".into();
    let rec: GrantRecord = serde_json::from_value(relayed).unwrap();
    assert_eq!(rec.route, Route::Relay);
    assert_eq!(serde_json::to_value(&rec).unwrap()["route"], "relay");
}

/// The relay authenticates the bound key itself: the agent holds the
/// plain key, no certificate.
#[tokio::test]
async fn relay_key_is_added_without_certificate() {
    let root = roots();
    let id = Id::random();
    let agent = start_in(
        &root.path().join("grants"),
        &root.path().join("s"),
        &id,
        Duration::from_secs(60),
    )
    .unwrap();
    let _stop = StopOnDrop(agent.socket.clone(), agent.pid);
    let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
    add_key(&agent, &key, Duration::from_secs(60))
        .await
        .unwrap();

    let stream = tokio::net::UnixStream::connect(&agent.socket)
        .await
        .unwrap();
    let ids = crate::ssh_agent::AgentClient::new(stream)
        .identities()
        .await
        .unwrap();
    let mut wanted = Vec::new();
    ssh_encoding::Encode::encode(key.public_key().key_data(), &mut wanted).unwrap();
    assert_eq!(ids, [wanted]);
}

#[tokio::test]
async fn add_key_refuses_ended_grant() {
    let root = roots();
    let agent = start_in(
        &root.path().join("grants"),
        &root.path().join("s"),
        &Id::random(),
        Duration::from_secs(60),
    )
    .unwrap();
    let _stop = StopOnDrop(agent.socket.clone(), agent.pid);
    let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
    let err = add_key(&agent, &key, Duration::ZERO).await.unwrap_err();
    assert_eq!(err.to_string(), "grant has already ended");
}

#[test]
fn safe_hosts() {
    assert!(is_safe_host("192.0.2.2"));
    assert!(is_safe_host("pi.example.ts.net"));
    assert!(is_safe_host("::1"));
    assert!(!is_safe_host(""));
    assert!(!is_safe_host("-p"));
    assert!(!is_safe_host("a b"));
    assert!(!is_safe_host("user@host"));
    assert!(!is_safe_host("h\n"));
}

#[test]
fn agent_pid_is_parsed_from_ssh_agent_output() {
    let out = "SSH_AUTH_SOCK=/tmp/a.sock; export SSH_AUTH_SOCK;\n\
               SSH_AGENT_PID=72517; export SSH_AGENT_PID;\necho Agent pid 72517;\n";
    assert_eq!(parse_agent_pid(out), Some(72517));
    assert_eq!(parse_agent_pid("echo nothing\n"), None);
    assert_eq!(parse_agent_pid("SSH_AGENT_PID=x; export\n"), None);
}

/// The state directory outlives a logout, which removes the runtime directory.
/// That one is only for a state directory whose path is too long.
#[test]
fn sockets_go_in_the_state_dir_unless_its_path_is_too_long() {
    let root = roots();
    let (state, temp) = (root.path().join("state"), root.path().join("temp"));
    let runtime = root.path().join("run");
    std::fs::create_dir(&runtime).unwrap();
    let chmod = |mode| {
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    chmod(0o700);

    // A private temporary directory comes first.
    let uid = rustix::process::getuid().as_raw();
    for runtime in [None, Some(runtime.as_path())] {
        assert_eq!(
            choose_socket_dir(Some(&temp), &state, runtime),
            temp.join(format!("warden-{uid}"))
        );
        assert_eq!(
            choose_socket_dir(None, &state, runtime),
            state.join("sockets")
        );
    }

    // The longest state directory whose sockets fit, and one byte more.
    let fits = Path::new("/").join("x".repeat(103 - "//sockets/0123456789ab.sock".len()));
    let id = Id::random();
    let longest = socket_path(&fits.join("sockets"), &id).unwrap();
    assert_eq!(longest.as_os_str().len(), 103);
    assert_eq!(
        choose_socket_dir(None, &fits, Some(&runtime)),
        fits.join("sockets")
    );
    let state = PathBuf::from(format!("{}x", fits.display()));
    assert!(socket_path(&state.join("sockets"), &id).is_err());
    assert_eq!(
        choose_socket_dir(None, &state, Some(&runtime)),
        runtime.join("warden")
    );
    assert_eq!(choose_socket_dir(None, &state, None), state.join("sockets"));

    // Shared, missing, relative, a file or another user's: not used.
    let file = root.path().join("file");
    std::fs::write(&file, b"").unwrap();
    let missing = root.path().join("missing");
    let theirs = Path::new("/");
    let mut unusable = vec![missing.as_path(), Path::new("run"), &file];
    if !rustix::process::getuid().is_root() {
        unusable.push(theirs);
    }
    for dir in unusable {
        assert_eq!(
            choose_socket_dir(None, &state, Some(dir)),
            state.join("sockets"),
            "{}",
            dir.display()
        );
    }
    for mode in [0o770, 0o707, 0o1777] {
        chmod(mode);
        assert_eq!(
            choose_socket_dir(None, &state, Some(&runtime)),
            state.join("sockets"),
            "{mode:o}"
        );
    }
}

#[test]
fn prepare_refuses_directories_a_grant_could_not_use() {
    let root = roots();
    let (grants, sockets) = (root.path().join("grants"), root.path().join("s"));
    prepare_in(&grants, &sockets).unwrap();
    assert_eq!((mode(&grants), mode(&sockets)), (0o700, 0o700));

    let elsewhere = root.path().join("link");
    std::os::unix::fs::symlink(&sockets, &elsewhere).unwrap();
    assert!(prepare_in(&grants, &elsewhere).is_err());
    assert!(prepare_in(&grants, &root.path().join("x".repeat(100))).is_err());
    assert!(prepare_in(&grants, &root.path().join("${HOME}")).is_err());
    assert!(prepare_in(&root.path().join("a\"b"), &sockets).is_err());
}

#[test]
fn socket_path_fits_sun_path_in_the_default_directory() {
    let id = Id::random();
    let path = socket_path(&socket_dir().unwrap(), &id).unwrap();
    assert!(path.as_os_str().len() <= 103, "{}", path.display());
    assert!(socket_path(&Path::new("/").join("x".repeat(100)), &id).is_err());
}

/// Stops a test agent even if the test panics.
struct StopOnDrop(std::path::PathBuf, u32);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        let _ = kill(&self.0, self.1);
    }
}

#[test]
fn grant_dir_is_0700_and_files_0600() {
    let root = roots();
    let grants = root.path().join("grants");
    let sockets = root.path().join("s");
    let id = Id::random();
    let agent = start_in(&grants, &sockets, &id, Duration::from_secs(60)).unwrap();
    let _stop = StopOnDrop(agent.socket.clone(), agent.pid);
    let rec = GrantRecord {
        grant_id: id.clone(),
        target: "pi".parse().unwrap(),
        route: Route::Direct,
        host: "127.0.0.1".to_owned(),
        port: 22,
        user: "alice".parse().unwrap(),
        not_after: 10,
        socket: agent.socket.clone(),
        pid: agent.pid,
    };
    record(&agent, &rec).unwrap();
    let kh = write_known_hosts(&agent.dir, "127.0.0.1", 22, &[host_key()]).unwrap();

    assert_eq!(agent.dir, grants.join(id.as_str()));
    assert_eq!(mode(&grants), 0o700);
    assert_eq!(mode(&agent.dir), 0o700);
    assert_eq!(mode(&sockets), 0o700);
    assert_eq!(mode(&agent.dir.join("grant.json")), 0o600);
    assert_eq!(mode(&kh), 0o600);
    assert!(agent.socket.exists());

    let loaded = load_grants(&grants);
    assert_eq!(loaded.len(), 1);
    assert_eq!(loaded[0].1.as_ref().unwrap(), &rec);

    // Expired by `now = 10`: the agent is stopped and the directory gone.
    cleanup_expired_in(&grants, 9).unwrap();
    assert!(agent.dir.exists());
    cleanup_expired_in(&grants, 10).unwrap();
    assert!(!agent.dir.exists());
    assert!(!agent.socket.exists());
}

/// A reader never sees a written file partially: the final path appears
/// only once the whole contents are on disk, with mode 0600, and no
/// temporary file is left behind.
#[test]
fn record_write_is_atomic() {
    let dir = tempfile::tempdir().unwrap();
    let contents = vec![b'x'; 8 * 1024 * 1024];
    for round in 0..8 {
        let path = dir.path().join(format!("{round}.json"));
        let reader = {
            let path = path.clone();
            std::thread::spawn(move || {
                loop {
                    if let Ok(seen) = std::fs::read(&path) {
                        return seen.len();
                    }
                    std::thread::yield_now();
                }
            })
        };
        write_new_private(&path, &contents).unwrap();
        assert_eq!(reader.join().unwrap(), contents.len(), "round {round}");
        assert_eq!(mode(&path), 0o600);
    }
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.starts_with('.'))
        .collect();
    assert!(names.is_empty(), "left behind: {names:?}");
}

#[test]
fn new_private_file_never_replaces_other_contents() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("f.json");
    write_new_private(&path, b"one").unwrap();
    // The same contents again are already there: nothing to do.
    write_new_private(&path, b"one").unwrap();
    let err = write_new_private(&path, b"two").unwrap_err();
    assert!(err.to_string().contains("already exists"), "{err:#}");
    assert_eq!(std::fs::read(&path).unwrap(), b"one");
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn kill_ignores_missing_socket() {
    // A pid that is certainly not ours to signal: kill must not try.
    kill(Path::new("/nonexistent/warden.sock"), 1).unwrap();
}

/// An agent that lost its socket still runs, and nothing else would end it.
#[test]
fn kill_stops_an_agent_whose_socket_is_gone() {
    let root = roots();
    let agent = start_in(
        &root.path().join("grants"),
        &root.path().join("my s"),
        &Id::random(),
        Duration::from_secs(60),
    )
    .unwrap();
    let _stop = StopOnDrop(agent.socket.clone(), agent.pid);
    // Under another name, the socket shows whether the agent still answers.
    let kept = root.path().join("kept.sock");
    std::fs::rename(&agent.socket, &kept).unwrap();
    assert!(is_listening(&kept));

    kill(&agent.socket, agent.pid).unwrap();
    while is_listening(&kept) {
        std::thread::yield_now();
    }
}

/// A pid another process has by now is left alone, be it another grant's agent.
#[test]
fn kill_leaves_a_process_that_is_not_the_agent() {
    let root = roots();
    let (grants, sockets) = (root.path().join("grants"), root.path().join("s"));
    let agent = start_in(&grants, &sockets, &Id::random(), Duration::from_secs(60)).unwrap();
    let _stop = StopOnDrop(agent.socket.clone(), agent.pid);
    let gone = socket_path(&sockets, &Id::random()).unwrap();
    kill(&gone, agent.pid).unwrap();
    // The test itself would not outlive a signal.
    kill(&gone, std::process::id()).unwrap();
    kill(&gone, 0).unwrap();
    kill(&gone, u32::MAX).unwrap();

    assert!(is_listening(&agent.socket));
}

#[test]
fn agent_is_known_by_its_whole_command_line() {
    let socket = Path::new("/run/my s/0123456789ab.sock");
    let is_agent = |line: &str| is_agent_command(line, socket);
    assert!(is_agent(
        "ssh-agent -s -a /run/my s/0123456789ab.sock -t 60\n"
    ));
    for other in [
        "",
        "ssh-agent -s",
        "ssh-agent -s -a /run/my s/ba9876543210.sock -t 60",
        "ssh-agent -s -a /run/my s/0123456789ab.sock.old -t 60",
        "vi ssh-agent -s -a /run/my s/0123456789ab.sock -t 60",
        "ssh -o IdentityAgent=/run/my s/0123456789ab.sock -t host",
    ] {
        assert!(!is_agent(other), "{other}");
    }
    assert!(!is_agent_command("ssh-agent -s -a / -t 60", Path::new("/")));
}

/// A socket file nobody listens on, as left by a crashed agent. It is
/// bound but never put in the listening state: a listener closed with
/// `drop` can still be alive through a copy of its descriptor in a
/// process that a parallel test is forking, and `connect` would then
/// succeed.
fn stale_socket(path: &Path) {
    use rustix::net::{AddressFamily, SocketAddrUnix, SocketType, bind, socket};
    let fd = socket(AddressFamily::UNIX, SocketType::STREAM, None).unwrap();
    bind(&fd, &SocketAddrUnix::new(path).unwrap()).unwrap();
}

#[test]
fn an_agent_is_gone_only_when_nothing_listens() {
    let root = roots();
    let stale = root.path().join("stale.sock");
    stale_socket(&stale);
    assert!(is_gone(&stale));
    assert!(is_gone(&root.path().join("missing.sock")));

    // Not allowed to connect, as in a sandbox: that says nothing about the agent.
    std::fs::set_permissions(&stale, std::fs::Permissions::from_mode(0o000)).unwrap();
    assert!(!is_gone(&stale));
}

#[test]
fn kill_removes_stale_socket_without_signalling() {
    let root = roots();
    let stale = root.path().join("stale.sock");
    stale_socket(&stale);
    assert!(stale.exists());
    assert!(!is_listening(&stale));
    // pid 1 would fail to be signalled; kill must not try.
    kill(&stale, 1).unwrap();
    assert!(!stale.exists());
}

fn record_for(id: &Id, agent: &super::GrantAgent, not_after: i64) -> GrantRecord {
    GrantRecord {
        grant_id: id.clone(),
        target: "pi".parse().unwrap(),
        route: Route::Direct,
        host: "127.0.0.1".to_owned(),
        port: 22,
        user: "alice".parse().unwrap(),
        not_after,
        socket: agent.socket.clone(),
        pid: agent.pid,
    }
}

fn set_age(path: &Path, now: i64, age_secs: u64) {
    let mtime = std::time::UNIX_EPOCH + Duration::from_secs(u64::try_from(now).unwrap() - age_secs);
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(mtime)
        .unwrap();
}

/// Cleanup stops the agent of an ended grant and leaves a live grant's
/// agent running with its directory intact.
#[test]
fn cleanup_stops_ended_agents_and_keeps_live_ones() {
    let root = roots();
    let grants = root.path().join("grants");
    let sockets = root.path().join("s");
    let ended_id = Id::random();
    let live_id = Id::random();
    let ended = start_in(&grants, &sockets, &ended_id, Duration::from_secs(60)).unwrap();
    let live = start_in(&grants, &sockets, &live_id, Duration::from_secs(60)).unwrap();
    let _stop_ended = StopOnDrop(ended.socket.clone(), ended.pid);
    let _stop_live = StopOnDrop(live.socket.clone(), live.pid);
    record(&ended, &record_for(&ended_id, &ended, 100)).unwrap();
    record(&live, &record_for(&live_id, &live, 200)).unwrap();
    assert!(is_listening(&ended.socket) && is_listening(&live.socket));

    cleanup_expired_in(&grants, 150).unwrap();

    assert!(!ended.dir.exists());
    assert!(!ended.socket.exists());
    assert!(live.dir.join("grant.json").exists());
    assert!(is_listening(&live.socket));
}

/// Only temporary files abandoned for over ten minutes go; a fresh one
/// may be another CLI's write in progress, and records are never temps.
#[test]
fn stale_temp_files_are_removed_and_fresh_ones_kept() {
    let now = 1_000_000;
    let root = roots();
    let grants = root.path().join("grants");
    let live = grants.join(Id::random().as_str());
    std::fs::create_dir_all(&live).unwrap();
    for dir in [&grants, &live] {
        for (name, age) in [
            (".grant.json.aaa.tmp", 601),
            (".grant.json.bbb.tmp", 599),
            ("grant.json", 100_000),
            (".hidden", 100_000),
        ] {
            let path = dir.join(name);
            std::fs::write(&path, b"x").unwrap();
            set_age(&path, now, age);
        }
    }
    // A symlink named like a stale temp file is not followed or removed.
    let target = root.path().join("target");
    std::fs::write(&target, b"x").unwrap();
    std::os::unix::fs::symlink(&target, live.join(".link.ccc.tmp")).unwrap();

    // The live grant has no record: only the temp files are in scope.
    remove_stale_temps(&live, now).unwrap();
    remove_stale_temps(&grants, now).unwrap();

    for dir in [&grants, &live] {
        assert!(!dir.join(".grant.json.aaa.tmp").exists(), "{dir:?}");
        assert!(dir.join(".grant.json.bbb.tmp").exists(), "{dir:?}");
        assert!(dir.join("grant.json").exists(), "{dir:?}");
        assert!(dir.join(".hidden").exists(), "{dir:?}");
    }
    assert!(live.join(".link.ccc.tmp").exists());
    assert!(target.exists());
}

/// The run-time cleanup applies it to the grants directory and to live
/// grants' directories, and leaves the live grant itself alone.
#[test]
fn cleanup_removes_stale_temps_beside_live_grants() {
    let now = 1_000_000;
    let root = roots();
    let grants = root.path().join("grants");
    let sockets = root.path().join("s");
    let id = Id::random();
    let live = start_in(&grants, &sockets, &id, Duration::from_secs(60)).unwrap();
    let _stop = StopOnDrop(live.socket.clone(), live.pid);
    record(&live, &record_for(&id, &live, now + 60)).unwrap();
    let in_grant = live.dir.join(".known_hosts.aaa.tmp");
    let in_root = grants.join(".stray.bbb.tmp");
    for path in [&in_grant, &in_root] {
        std::fs::write(path, b"x").unwrap();
        set_age(path, now, 601);
    }

    cleanup_expired_in(&grants, now).unwrap();

    assert!(!in_grant.exists());
    assert!(!in_root.exists());
    assert!(live.dir.join("grant.json").exists());
    assert!(is_listening(&live.socket));
}

#[test]
fn foreign_permissions_on_existing_dir_are_tightened() {
    let root = roots();
    let dir = root.path().join("loose");
    std::fs::create_dir(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    super::private_dir(&dir).unwrap();
    assert_eq!(mode(&dir), 0o700);
}

/// Whichever version of the CLI made a grant, and whatever `socket_dir` chose then,
/// its socket is looked for there. A directory others can write to is left out.
#[test]
fn every_directory_a_socket_can_be_in_is_known() {
    let root = roots();
    let [temp, state, runtime] = ["t", "s", "r"].map(|name| root.path().join(name));
    let too_long = root.path().join("x".repeat(100));
    super::private_dir(&runtime).unwrap();
    let uid = rustix::process::getuid().as_raw();
    for (state, chosen) in [
        (&state, choose_socket_dir(Some(&temp), &state, None)),
        (&state, choose_socket_dir(None, &state, Some(&runtime))),
        (
            &too_long,
            choose_socket_dir(None, &too_long, Some(&runtime)),
        ),
        // Where older versions put every socket.
        (&state, temp.join(format!("warden-{uid}"))),
    ] {
        super::private_dir(&chosen).unwrap();
        let known = own_socket_dirs(&temp, state, Some(&runtime));
        assert!(known.contains(&chosen), "{}", chosen.display());
        std::fs::set_permissions(&chosen, std::fs::Permissions::from_mode(0o777)).unwrap();
        let known = own_socket_dirs(&temp, state, Some(&runtime));
        assert!(!known.contains(&chosen), "{}", chosen.display());
    }
}

/// The recorded pid is another process and the socket cannot be tried, which does
/// not prove that the agent has ended.
#[tokio::test]
async fn a_grant_whose_agent_cannot_be_reached_goes_and_the_error_says_so() {
    let root = roots();
    let (grants, sockets) = (root.path().join("g"), root.path().join("s"));
    prepare_in(&grants, &sockets).unwrap();
    let id = Id::random();
    let agent = super::GrantAgent {
        dir: grants.join(id.as_str()),
        socket: socket_path(&sockets, &id).unwrap(),
        // The test itself would not outlive a signal.
        pid: std::process::id(),
    };
    super::private_dir(&agent.dir).unwrap();
    record(&agent, &record_for(&id, &agent, 100)).unwrap();
    stale_socket(&agent.socket);
    std::fs::set_permissions(&agent.socket, std::fs::Permissions::from_mode(0o000)).unwrap();

    let error = discard_grant_in(&grants, &[], &id).await.unwrap_err();
    let message = format!("{error:#}");
    assert!(message.contains("could not be reached"), "{message}");
    assert!(!agent.dir.exists() && !agent.socket.exists());
}

/// Without its record, the agent's process cannot be told from another, so it is
/// left running, with nothing in it and no way to reach it, wherever its socket is.
#[tokio::test]
async fn discards_a_grant_whose_record_is_unreadable() {
    let root = roots();
    let grants = root.path().join("g");
    let dirs = ["state", "temp", "runtime"].map(|name| root.path().join(name));
    for (contents, sockets) in [
        (None, &dirs[0]),
        (Some("{"), &dirs[0]),
        (Some("{"), &dirs[1]),
        (None, &dirs[2]),
    ] {
        let id = Id::random();
        let agent = start_in(&grants, sockets, &id, Duration::from_mins(5)).unwrap();
        let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
        add_key(&agent, &key, Duration::from_mins(5)).await.unwrap();
        if let Some(contents) = contents {
            std::fs::write(agent.dir.join("grant.json"), contents).unwrap();
        }
        let stream = tokio::net::UnixStream::connect(&agent.socket)
            .await
            .unwrap();
        let mut client = AgentClient::new(stream);
        assert_eq!(client.identities().await.unwrap().len(), 1);

        let error = discard_grant_in(&grants, &dirs, &id).await.unwrap_err();
        let held = client.identities().await;
        let pid = rustix::process::Pid::from_raw(agent.pid.try_into().unwrap()).unwrap();
        rustix::process::kill_process(pid, rustix::process::Signal::TERM).unwrap();

        assert_eq!(held.unwrap().len(), 0, "{contents:?}");
        let message = format!("{error:#}");
        assert!(message.contains("grant.json"), "{message}");
        assert!(message.contains("holds no key"), "{message}");
        assert!(!agent.dir.exists(), "{contents:?}");
        assert!(!agent.socket.exists(), "{contents:?}");
        assert!(!discard_grant_in(&grants, &dirs, &id).await.unwrap());
    }
}
