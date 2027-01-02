//! `warden request` that fails once the owner has approved: the real binary against
//! a stub broker, which approves with a grant a real one would not send and records
//! what it is asked. A grant this command's request created is revoked; one it did
//! not create, or that only could not be recorded here, is left live and named.

use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tempfile::TempDir;
use warden_broker_proto::{
    CreateRequest, CreatedResponse, GrantAccess, GrantView, Id, RequestStatus, fingerprint,
};

use crate::common::hasten;

const AGENT: &str = "e2e";

/// How the stub answers a request, and what happens on the machine meanwhile.
struct Approval {
    access: Value,
    /// Seconds from now to the end of the grant.
    lasts: i64,
    /// Whether the broker says the command's request created it, if it says.
    created: Option<bool>,
    /// The status line of the answer to a revoke.
    revoke: &'static str,
    /// Done to the CLI's state directory before the command runs.
    before: fn(&Path),
    /// Done to the CLI's state directory as the owner approves.
    meanwhile: fn(&Path),
}

impl Approval {
    fn of(access: Value) -> Self {
        Self {
            access,
            lasts: 900,
            created: Some(true),
            revoke: "204 No Content",
            before: |_| {},
            meanwhile: |_| {},
        }
    }
}

fn api(secret: &str, methods: &[&str]) -> Value {
    json!({
        "kind": "api",
        "secret": secret,
        "origin": "https://api.example.com",
        "methods": methods,
        "path_prefix": "/",
        "header": "authorization",
        "digest": "",
    })
}

fn signing() -> Value {
    json!({"kind": "commit_signing", "key_fingerprint": "SHA256:abcd", "digest": ""})
}

fn relay() -> Value {
    json!({
        "kind": "relay",
        "target": "switch-01",
        "user": "build-agent",
        "relay_host": "warden.example.ts.net",
        "relay_port": 2222,
        "relay_host_key": "",
        "digest": "",
    })
}

fn now() -> i64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    i64::try_from(since.as_secs()).unwrap()
}

/// The request line and body of the next request on `stream`.
fn read_request(stream: &TcpStream) -> (String, Vec<u8>) {
    let mut reader = BufReader::new(stream);
    let mut first = String::new();
    reader.read_line(&mut first).unwrap();
    let mut length = 0;
    loop {
        let mut header = String::new();
        reader.read_line(&mut header).unwrap();
        if header.trim().is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':')
            && name.eq_ignore_ascii_case("content-length")
        {
            length = value.trim().parse().unwrap();
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body).unwrap();
    (first.trim().to_owned(), body)
}

/// Serve the stub on `listener` until the test process ends, adding each request
/// line to `seen`. `state` is the CLI's state directory.
fn serve(
    listener: &TcpListener,
    approval: &Approval,
    grant: &Id,
    state: &Path,
    seen: &Mutex<Vec<String>>,
) {
    let request = Id::random();
    let access: GrantAccess = serde_json::from_value(approval.access.clone()).unwrap();
    let view = GrantView {
        grant_id: grant.clone(),
        not_before: now() - 60,
        not_after: now() + approval.lasts,
        // Sent beside the access, where the broker puts it.
        withheld: serde_json::from_value(approval.access["withheld"].clone()).unwrap(),
        access,
    };
    for stream in listener.incoming() {
        let mut stream = stream.unwrap();
        let (line, body) = read_request(&stream);
        seen.lock().unwrap().push(line.clone());
        let (status, answer) = if line.starts_with("GET /v1/info ") {
            let info = json!({
                "protocols": ["warden-request-v1"],
                "audience": "40ad20029e94984d193159667b296d8a",
                "scoped_github_tokens": true,
                "github_token_permissions": true,
            });
            ("200 OK", info.to_string())
        } else if line.starts_with("POST /v1/requests ") || line == GITHUB_REQUEST {
            let req: CreateRequest = serde_json::from_slice(&body).unwrap();
            let created = CreatedResponse {
                id: request.clone(),
                fingerprint: fingerprint(&AGENT.parse().unwrap(), &req),
                created: approval.created,
                automatic: None,
                expires_at: None,
                rule_note: None,
            };
            ("201 Created", serde_json::to_string(&created).unwrap())
        } else if line.starts_with("GET /v1/requests/") {
            (approval.meanwhile)(state);
            let approved = RequestStatus::Approved(view.clone());
            ("200 OK", serde_json::to_string(&approved).unwrap())
        } else if line.starts_with("GET /v1/grants ") {
            ("200 OK", serde_json::to_string(&[&view]).unwrap())
        } else {
            (approval.revoke, String::new())
        };
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
             Connection: close\r\n\r\n{answer}",
            answer.len()
        )
        .unwrap();
    }
}

struct Ran {
    out: Output,
    grant: Id,
    seen: Vec<String>,
    root: TempDir,
}

impl Ran {
    /// What the command said on stderr, after checking that it failed.
    fn failure(&self) -> String {
        let said = String::from_utf8_lossy(&self.out.stderr).into_owned();
        assert_eq!(self.out.status.code(), Some(1), "{said}");
        assert!(self.out.stdout.is_empty(), "{:?}", self.out.stdout);
        said
    }

    /// Check that the command asked for one revoke, of the grant.
    fn assert_one_revoke(&self) {
        let revokes: Vec<_> = self
            .seen
            .iter()
            .filter(|l| l.contains("/revoke "))
            .collect();
        assert_eq!(
            revokes,
            [&format!("POST /v1/grants/{}/revoke HTTP/1.1", self.grant)]
        );
    }

    fn assert_revoked(&self, why: &str) {
        let said = self.failure();
        let gone = format!(
            "grant {} could not be used here and was revoked",
            self.grant
        );
        assert!(said.contains(why) && said.contains(&gone), "{said}");
        self.assert_one_revoke();
    }

    /// Check that the grant was not revoked, and that the message says `why` and
    /// gives the command that revokes it.
    fn assert_left(&self, why: &str) {
        let said = self.failure();
        let command = format!("`warden revoke {}`", self.grant);
        assert!(said.contains(why) && said.contains(&command), "{said}");
        assert!(
            !self.seen.iter().any(|line| line.contains("/revoke ")),
            "{:?}",
            self.seen
        );
    }
}

/// `warden` on the machine whose directories are under `root`.
fn warden(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_warden"));
    command
        .env_clear()
        // For ssh-agent.
        .env("PATH", std::env::var_os("PATH").unwrap())
        .env("HOME", root)
        .env("TMPDIR", root)
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("XDG_STATE_HOME", root.join("state"))
        .env("WARDEN_AGENT_KEY", format!("wdn_{}", "S".repeat(43)))
        .stdin(Stdio::null());
    hasten(&mut command, root);
    command
}

/// Run `warden request <args>` against a stub that answers with `approval`.
fn request(args: &[&str], approval: Approval) -> Ran {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let root = tempfile::Builder::new()
        .prefix("wdl")
        .tempdir_in("/tmp")
        .unwrap();
    fs::create_dir_all(root.path().join("config/warden")).unwrap();
    fs::write(
        root.path().join("config/warden/config.toml"),
        format!("server = \"http://{address}/\"\nagent = \"{AGENT}\"\n"),
    )
    .unwrap();
    let state = root.path().join("state/warden");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&state)
        .unwrap();
    (approval.before)(&state);

    let grant = Id::random();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (id, log) = (grant.clone(), seen.clone());
    std::thread::spawn(move || serve(&listener, &approval, &id, &state, &log));
    let out = warden(root.path())
        .arg("request")
        .args(args)
        .args(["--goal", "call the e2e api"])
        .output()
        .unwrap();
    let seen = seen.lock().unwrap().clone();
    Ran {
        out,
        grant,
        seen,
        root,
    }
}

const API: &[&str] = &["api", "svc"];
const SSH: &[&str] = &["ssh", "switch-01", "--user", "build-agent"];
const RELEASE: &[&str] = &[
    "release",
    "example-owner/example-repo",
    "v1.2.3",
    "--commit",
    "0123456789abcdef0123456789abcdef01234567",
];

/// Put a file where the directory of the API grants' records goes.
fn block_records(state: &Path) {
    let records = state.join("api-grants");
    if records.exists() {
        fs::remove_dir(&records).unwrap();
    }
    fs::write(records, "").unwrap();
}

#[test]
fn another_kind_of_grant_is_revoked() {
    for (args, access, why) in [
        (API, signing(), "non-api grant"),
        (SSH, signing(), "non-ssh grant"),
        (
            &["signing"][..],
            api("svc", &["GET"]),
            "another kind of grant for a commit signing request",
        ),
        (
            RELEASE,
            signing(),
            "another kind of grant for a release request",
        ),
    ] {
        request(args, Approval::of(access)).assert_revoked(why);
    }
}

#[test]
fn a_grant_for_another_secret_is_revoked() {
    request(API, Approval::of(api("other", &["GET"])))
        .assert_revoked("the grant is for secret other, not svc");
}

#[test]
fn a_wider_grant_is_revoked() {
    let ran = request(API, Approval::of(api("svc", &["GET", "POST"])));
    ran.assert_revoked("wider scope than requested (methods POST)");
    let records = fs::read_dir(ran.root.path().join("state/warden/api-grants"))
        .unwrap()
        .count();
    assert_eq!(records, 0, "nothing was recorded");
}

#[test]
fn a_grant_that_could_not_be_revoked_is_named_as_possibly_live() {
    let ran = request(
        API,
        Approval {
            revoke: "500 Internal Server Error",
            ..Approval::of(api("other", &["GET"]))
        },
    );
    let said = ran.failure();
    assert!(
        said.contains("the grant is for secret other, not svc")
            && said.contains("may still be live, as revoking it failed")
            && said.contains(&format!("`warden revoke {}`", ran.grant)),
        "{said}"
    );
    assert!(!said.contains("was revoked"), "{said}");
    ran.assert_one_revoke();
}

/// The owner is not asked for a grant that this machine could not record.
#[test]
fn an_unusable_records_directory_is_found_before_the_owner_is_asked() {
    let ran = request(
        API,
        Approval {
            before: block_records,
            ..Approval::of(api("svc", &["GET"]))
        },
    );
    let said = ran.failure();
    assert!(
        said.contains("api-grants") && said.contains("the owner was not asked"),
        "{said}"
    );
    assert_eq!(ran.seen, [""; 0]);
}

/// The grant is what was asked for, and another session that waited on the same
/// request may be using it. The command in the message then gets it here.
#[test]
fn a_grant_that_cannot_be_recorded_is_left_live_and_can_be_collected() {
    let ran = request(
        API,
        Approval {
            meanwhile: block_records,
            ..Approval::of(api("svc", &["GET"]))
        },
    );
    let id = ran.grant.to_string();
    ran.assert_left(&format!("`warden request collect {id}`"));

    let records = ran.root.path().join("state/warden/api-grants");
    fs::remove_file(&records).unwrap();
    let collected = warden(ran.root.path())
        .args(["request", "collect", &id])
        .output()
        .unwrap();
    assert!(collected.status.success(), "{collected:?}");
    assert!(records.join(format!("{id}.json")).exists());
}

/// A grant that has ended by this machine's clock is live on the broker if that clock
/// is fast, so the clock decides nothing: a revoke of an ended grant is harmless.
#[test]
fn a_fast_clock_does_not_leave_a_grant_live() {
    for (args, access) in [(API, api("svc", &["GET"])), (SSH, relay())] {
        let ended = Approval {
            lasts: -60,
            ..Approval::of(access)
        };
        request(args, ended).assert_revoked("already ended by this machine's clock");
    }
}

#[test]
fn a_grant_not_created_here_that_seems_ended_is_named() {
    let ended = Approval {
        lasts: -60,
        created: Some(false),
        ..Approval::of(api("svc", &["GET"]))
    };
    request(API, ended).assert_left("has ended by this machine's clock");
}

/// A grant the broker does not say it made for this command may be in use elsewhere.
#[test]
fn a_grant_this_request_is_not_known_to_have_created_is_left_live() {
    for created in [Some(false), None] {
        for (args, access) in [
            (API, api("svc", &["GET", "POST"])),
            (SSH, api("svc", &["GET"])),
            (&["signing"][..], api("svc", &["GET"])),
            (RELEASE, signing()),
        ] {
            let handed = Approval {
                created,
                ..Approval::of(access)
            };
            request(args, handed).assert_left("was left live");
        }
    }
}

/// The request line of a GitHub request: only those can lose a repository, and only
/// they say that the CLI accepts it.
const GITHUB_REQUEST: &str = "POST /v1/requests?partial=1 HTTP/1.1";

const GITHUB: &[&str] = &[
    "github",
    "example-owner/repo-a",
    "example-owner/repo-b",
    "--extra-permissions",
    "workflows:write",
];

/// A GitHub grant for `repositories` with `extras`, and what the broker says the owner
/// left out of the request.
fn github(repositories: &[&str], extras: Option<&str>, withheld: &Value) -> Value {
    let named: Vec<Value> = repositories
        .iter()
        .zip(1001..)
        .map(|(name, id)| json!({"name": name, "id": id}))
        .collect();
    let mut access = json!({
        "kind": "github_token",
        "app_id": "1",
        "installation_id": 2,
        "digest": "",
        "repositories": named,
        "permissions": "contents:write,metadata:read",
        "withheld": withheld,
    });
    if let Some(extras) = extras {
        access["permissions"] = json!(format!("contents:write,metadata:read,{extras}"));
        access["extra_permissions"] = json!(extras);
    }
    access
}

/// The owner left a repository and a permission out: the grant is usable, so it is
/// kept, and the agent is told what it does not hold.
#[test]
fn a_grant_that_says_what_the_owner_left_out_is_used() {
    let left_out =
        json!({"repositories": ["example-owner/repo-b"], "permissions": "workflows:write"});
    let ran = request(
        GITHUB,
        Approval::of(github(&["example-owner/repo-a"], None, &left_out)),
    );
    let said = String::from_utf8_lossy(&ran.out.stdout).into_owned();
    assert_eq!(ran.out.status.code(), Some(0), "{:?}", ran.out);
    assert!(
        said.starts_with(&format!("approved in part: grant {} until ", ran.grant))
            && said.contains("\nnot granted: example-owner/repo-b; workflows:write\n"),
        "{said}"
    );
    assert!(ran.seen.iter().any(|line| line == GITHUB_REQUEST));
    assert!(!ran.seen.iter().any(|line| line.contains("/revoke ")));
}

/// A broker older than `withheld` grants all that was asked and says no more.
#[test]
fn a_full_grant_from_an_older_broker_is_used() {
    let both = ["example-owner/repo-a", "example-owner/repo-b"];
    let access = github(&both, Some("workflows:write"), &Value::Null);
    let ran = request(GITHUB, Approval::of(access));
    let said = String::from_utf8_lossy(&ran.out.stdout).into_owned();
    assert_eq!(ran.out.status.code(), Some(0), "{:?}", ran.out);
    assert!(said.starts_with("approved: grant "), "{said}");
    assert!(!said.contains("not granted"), "{said}");
}

#[test]
fn a_grant_with_an_unexplained_gap_or_an_unasked_item_is_revoked() {
    let (a, b) = ("example-owner/repo-a", "example-owner/repo-b");
    let extra = Some("workflows:write");
    let without_b = json!({"repositories": [b]});
    for (access, why) in [
        (github(&[a], extra, &Value::Null), "does not cover"),
        (
            github(&[a], extra, &json!({"permissions": "issues:write"})),
            "does not cover",
        ),
        (github(&[a, b], None, &Value::Null), "does not hold"),
        (
            github(&[a, "example-owner/repo-c"], extra, &without_b),
            "example-owner/repo-c, which was not asked for",
        ),
        (
            github(&[a], Some("workflows:write,checks:write"), &without_b),
            "checks:write, which was not asked for",
        ),
    ] {
        request(GITHUB, Approval::of(access)).assert_revoked(why);
    }
}

/// Such a grant is for the key of the command that asked, whatever the broker says
/// of who created it.
#[test]
fn an_ssh_grant_that_cannot_be_installed_is_always_revoked() {
    for created in [Some(false), None] {
        let mut access = relay();
        access["user"] = json!("root");
        let handed = Approval {
            created,
            ..Approval::of(access)
        };
        request(SSH, handed).assert_revoked("the grant is for user root, not build-agent");
    }
}
