//! End to end: `warden hook check` from the real `warden` binary, fed a Claude
//! Code `PreToolUse` event on standard input, and `warden hook session-start`
//! without a broker. The environment is a throwaway
//! one: `HOME`, the XDG directories and `TMPDIR` all point into a temporary
//! directory, so nothing here reads the configuration of whoever runs it.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use tempfile::TempDir;

const SWITCH_CACHE: &str = r#"{
    "ssh_targets": [
        { "name": "switch-01", "users": ["admin"], "max_window": "30m",
          "mode": "direct",
          "destination": { "host": "switch-01.example.internal", "port": 22 } }
    ],
    "api_secrets": [],
    "github": { "configured": false, "max_window": null },
    "commit_signing": { "available": false },
    "releases": { "available": false },
    "unavailable": []
}"#;

const CONFIG: &str = "server = \"https://warden.example.ts.net/\"\nagent = \"build-agent\"\n";

struct Env {
    root: TempDir,
}

impl Env {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        for sub in ["home", "config/warden", "state/warden", "tmp"] {
            fs::create_dir_all(root.path().join(sub)).unwrap();
        }
        Self { root }
    }

    fn path(&self, sub: &str) -> PathBuf {
        self.root.path().join(sub)
    }

    fn write_config(&self, text: &str) {
        fs::write(self.path("config/warden/config.toml"), text).unwrap();
    }

    fn write_cache(&self, text: &str) {
        fs::write(self.path("state/warden/offers-cache.json"), text).unwrap();
    }

    fn check(&self, stdin: &[u8]) -> Output {
        self.run("check", stdin)
    }

    fn session_start(&self) -> Output {
        self.run("session-start", b"")
    }

    fn run(&self, subcommand: &str, stdin: &[u8]) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_warden"))
            .args(["hook", subcommand])
            .env_clear()
            .env("HOME", self.path("home"))
            .env("XDG_CONFIG_HOME", self.path("config"))
            .env("XDG_STATE_HOME", self.path("state"))
            .env("TMPDIR", self.path("tmp"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // The command may exit before it reads everything: ignore a broken pipe.
        let _ = child.stdin.take().unwrap().write_all(stdin);
        child.wait_with_output().unwrap()
    }
}

fn bash_event(command: &str, mode: Option<&str>) -> Vec<u8> {
    let mut event = json!({
        "session_id": "s",
        "cwd": "/work",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": command },
    });
    if let Some(mode) = mode {
        event["permission_mode"] = json!(mode);
    }
    serde_json::to_vec(&event).unwrap()
}

fn answer(out: &Output) -> Value {
    assert!(out.status.success(), "exit {:?}", out.status);
    assert!(out.stderr.is_empty(), "stderr is not empty");
    let text = std::str::from_utf8(&out.stdout).unwrap();
    assert_eq!(text.matches('\n').count(), 1, "one line");
    serde_json::from_str(text).unwrap()
}

fn decision(value: &Value) -> &str {
    value["hookSpecificOutput"]["permissionDecision"]
        .as_str()
        .unwrap()
}

fn reason(value: &Value) -> &str {
    value["hookSpecificOutput"]["permissionDecisionReason"]
        .as_str()
        .unwrap()
}

fn assert_silent(out: &Output) {
    assert!(out.status.success(), "exit {:?}", out.status);
    assert!(out.stdout.is_empty(), "stdout is not empty");
    assert!(out.stderr.is_empty(), "stderr is not empty");
}

#[test]
fn secret_store_without_config_asks() {
    let env = Env::new();
    let out = env.check(&bash_event("op read x", None));
    assert_eq!(decision(&answer(&out)), "ask");
}

#[test]
fn bypass_permissions_denies_instead_of_asking() {
    let env = Env::new();
    let out = env.check(&bash_event("op read x", Some("bypassPermissions")));
    assert_eq!(decision(&answer(&out)), "deny");
}

#[test]
fn covered_host_without_cache_is_silent() {
    let env = Env::new();
    let out = env.check(&bash_event("ssh switch-01.example.internal", None));
    assert_silent(&out);
}

#[test]
fn covered_host_with_cache_is_denied_naming_the_request() {
    let env = Env::new();
    env.write_cache(SWITCH_CACHE);
    let out = env.check(&bash_event("ssh switch-01.example.internal", None));
    let value = answer(&out);
    assert_eq!(decision(&value), "deny");
    assert!(reason(&value).contains("warden request ssh switch-01"));
}

#[test]
fn ssh_alias_reaches_a_covered_host() {
    let env = Env::new();
    env.write_cache(SWITCH_CACHE);
    fs::create_dir_all(env.path("home/.ssh")).unwrap();
    fs::write(env.path("home/.ssh/config"), "Include conf.d/*.conf\n").unwrap();
    fs::create_dir_all(env.path("home/.ssh/conf.d")).unwrap();
    fs::write(
        env.path("home/.ssh/conf.d/lab.conf"),
        "Host lab\n  HostName switch-01.example.internal\n",
    )
    .unwrap();
    let out = env.check(&bash_event("ssh lab", None));
    assert_eq!(decision(&answer(&out)), "deny");
}

#[test]
fn garbage_stdin_is_silent() {
    let env = Env::new();
    assert_silent(&env.check(b"not json at all"));
    assert_silent(&env.check(b""));
}

#[test]
fn event_over_the_cap_is_silent() {
    let env = Env::new();
    let command = format!("op read {}", "x".repeat(70_000));
    assert_silent(&env.check(&bash_event(&command, None)));
}

#[test]
fn read_tool_event_is_silent() {
    let env = Env::new();
    let event = json!({
        "tool_name": "Read",
        "tool_input": { "file_path": "/work/op" },
    });
    assert_silent(&env.check(&serde_json::to_vec(&event).unwrap()));
}

#[test]
fn invalid_hook_table_adds_its_note_to_the_reason() {
    let env = Env::new();
    env.write_config(&format!("{CONFIG}\n[hook]\nsecret-store = \"sometimes\"\n"));
    let out = env.check(&bash_event("op read x", None));
    let value = answer(&out);
    assert_eq!(decision(&value), "ask");
    let table: toml::Table = toml::from_str("secret-store = \"sometimes\"\n").unwrap();
    let (_, note) = warden_agent_hook::settings::Settings::from_table(Some(&table));
    let note = note.expect("the fixture table is invalid");
    let lines: Vec<&str> = reason(&value).lines().collect();
    assert!(lines.len() >= 2, "the note is its own line");
    assert_eq!(*lines.last().unwrap(), note);
}

#[test]
fn hook_table_can_turn_a_signal_off() {
    let env = Env::new();
    env.write_config(&format!("{CONFIG}\n[hook]\nsecret-store = \"off\"\n"));
    assert_silent(&env.check(&bash_event("op read x", None)));
}

/// What `warden ssh-config` renders for a relay grant, with the agent socket
/// at `socket`.
fn rendered_block(socket: &std::path::Path) -> String {
    format!(
        "# warden grant 0123456789ab for switch-01, not_after=1800000000 (2027-01-15T08:00:00Z)\n\
         Host switch-01\n  HostName switch-01.example.internal\n  Port 22\n  User admin\n  \
         IdentityAgent \"{}\"\n  IdentityFile none\n  IdentitiesOnly no\n  \
         UserKnownHostsFile \"/work/known_hosts\"\n  StrictHostKeyChecking yes\n  \
         PasswordAuthentication no\n  KbdInteractiveAuthentication no\n  ForwardAgent no\n",
        socket.display()
    )
}

#[test]
fn warden_ssh_config_is_accepted_under_the_socket_dir_and_its_realpath() {
    let env = Env::new();
    env.write_cache(SWITCH_CACHE);
    let (parent, name) = if cfg!(target_os = "macos") {
        let uid = rustix::process::getuid().as_raw();
        (env.path("tmp"), format!("warden-{uid}"))
    } else {
        (env.path("state/warden"), "sockets".to_owned())
    };
    let sockets = parent.join(&name);
    let real_sockets = fs::canonicalize(&parent).unwrap().join(&name);
    for (i, dir) in [sockets, real_sockets].iter().enumerate() {
        let file = env.path(&format!("home/warden-{i}.conf"));
        fs::write(&file, rendered_block(&dir.join("0123456789ab.sock"))).unwrap();
        let command = format!("ssh -F {} switch-01", file.display());
        assert_silent(&env.check(&bash_event(&command, None)));
    }
}

#[test]
fn ssh_config_with_another_agent_socket_is_denied() {
    let env = Env::new();
    env.write_cache(SWITCH_CACHE);
    let file = env.path("home/other.conf");
    fs::write(
        &file,
        rendered_block(std::path::Path::new("/work/other.sock")),
    )
    .unwrap();
    let command = format!("ssh -F {} switch-01", file.display());
    assert_eq!(
        decision(&answer(&env.check(&bash_event(&command, None)))),
        "deny"
    );
}

/// A grant made before an upgrade, or under other variables, keeps its socket
/// where it was. The hook knows it from the grant's own record, and only it.
#[test]
fn ssh_config_with_the_recorded_socket_of_a_live_grant_is_accepted() {
    let env = Env::new();
    env.write_cache(SWITCH_CACHE);
    let grants = env.path("state/warden/grants");
    fs::DirBuilder::new().mode(0o700).create(&grants).unwrap();
    let elsewhere = env.path("elsewhere");
    let write_grant = |id: &str, not_after: i64| {
        let socket = elsewhere.join(format!("{id}.sock"));
        let record = json!({
            "grant_id": id.repeat(2), "target": "switch-01", "host": "192.0.2.1", "port": 22,
            "user": "admin", "not_after": not_after, "socket": socket, "pid": 1,
        });
        fs::create_dir(grants.join(id)).unwrap();
        fs::write(grants.join(id).join("grant.json"), record.to_string()).unwrap();
        socket
    };
    let live = write_grant("0123456789abcdef", i64::MAX);
    let ended = write_grant("fedcba9876543210", 1);
    let check = |socket: &Path| {
        let file = env.path("home/recorded.conf");
        fs::write(&file, rendered_block(socket)).unwrap();
        let command = format!("ssh -F {} switch-01", file.display());
        env.check(&bash_event(&command, None))
    };

    assert_silent(&check(&live));
    for other in [&ended, &elsewhere.join("other.sock")] {
        assert_eq!(decision(&answer(&check(other))), "deny");
    }
    // Records that others could have written say nothing.
    fs::set_permissions(&grants, fs::Permissions::from_mode(0o777)).unwrap();
    assert_eq!(decision(&answer(&check(&live))), "deny");
}

#[test]
fn reading_the_cache_creates_no_state_directory() {
    let env = Env::new();
    fs::remove_dir(env.path("state/warden")).unwrap();
    assert_silent(&env.check(&bash_event("ssh switch-01.example.internal", None)));
    assert!(!env.path("state/warden").exists());
}

#[test]
fn session_start_without_a_config_prints_the_not_set_up_line_then_the_rules() {
    let env = Env::new();
    fs::write(
        env.path("config/warden/agent-rules.md"),
        "Never use home-api without asking.\n",
    )
    .unwrap();
    let out = env.session_start();
    assert!(out.status.success(), "exit {:?}", out.status);
    assert!(out.stderr.is_empty(), "stderr is not empty");
    let text = std::str::from_utf8(&out.stdout).unwrap();
    let not_set_up = text
        .find("warden is installed here but not set up")
        .expect("the not-set-up line");
    let heading = text
        .find("## The owner's rules for this machine")
        .expect("the rules heading");
    let rules = text
        .find("Never use home-api without asking.")
        .expect("the rules");
    assert!(not_set_up < heading && heading < rules, "{text}");
    assert!(
        !env.path("state/warden/offers-cache.json").exists(),
        "no broker answered, so no cache"
    );
}
