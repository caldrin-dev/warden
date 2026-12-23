//! `warden request` that fails once the owner has approved: the real binary against
//! a stub broker, which approves with a grant a real one would not send and records
//! what it is asked. A grant this command's request created is revoked; one it did
//! not create is left live and named.

use std::fs;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use tempfile::TempDir;
use warden_broker_proto::{
    CreateRequest, CreatedResponse, GrantAccess, GrantView, Id, RequestStatus, fingerprint,
};

const AGENT: &str = "e2e";

/// What the stub approves a request with.
struct Approval {
    access: Value,
    /// Seconds from now to the end of the grant.
    lasts: i64,
    /// Whether the broker says the command's request created it.
    created: bool,
}

impl Approval {
    fn of(access: Value) -> Self {
        Self {
            access,
            lasts: 900,
            created: true,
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
/// line to `seen`.
fn serve(listener: &TcpListener, approval: &Approval, grant: &Id, seen: &Mutex<Vec<String>>) {
    let request = Id::random();
    for stream in listener.incoming() {
        let mut stream = stream.unwrap();
        let (line, body) = read_request(&stream);
        seen.lock().unwrap().push(line.clone());
        let (status, answer) = if line.starts_with("POST /v1/requests ") {
            let req: CreateRequest = serde_json::from_slice(&body).unwrap();
            let created = CreatedResponse {
                id: request.clone(),
                fingerprint: fingerprint(&AGENT.parse().unwrap(), &req),
                created: Some(approval.created),
                automatic: None,
            };
            ("201 Created", serde_json::to_string(&created).unwrap())
        } else if line.starts_with("GET /v1/requests/") {
            let access: GrantAccess = serde_json::from_value(approval.access.clone()).unwrap();
            let approved = RequestStatus::Approved(GrantView {
                grant_id: grant.clone(),
                not_before: now() - 60,
                not_after: now() + approval.lasts,
                access,
            });
            ("200 OK", serde_json::to_string(&approved).unwrap())
        } else {
            ("204 No Content", String::new())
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

    fn revokes(&self) -> Vec<&str> {
        self.seen
            .iter()
            .filter(|line| line.contains("/revoke "))
            .map(String::as_str)
            .collect()
    }

    fn assert_revoked(&self, why: &str) {
        let said = self.failure();
        let grant = &self.grant;
        assert!(said.contains(why), "{said}");
        assert!(
            said.contains(&format!(
                "grant {grant} could not be used here and was revoked"
            )),
            "{said}"
        );
        assert_eq!(
            self.revokes(),
            [format!("POST /v1/grants/{grant}/revoke HTTP/1.1")]
        );
    }
}

/// Run `warden request <args>` against a stub that answers with `approval`, on a
/// machine where `prepare` has been at the CLI's state directory.
fn request(args: &[&str], approval: Approval, prepare: impl FnOnce(&std::path::Path)) -> Ran {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let grant = Id::random();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (id, log) = (grant.clone(), seen.clone());
    std::thread::spawn(move || serve(&listener, &approval, &id, &log));

    let root = tempfile::Builder::new()
        .prefix("wdl")
        .tempdir_in("/tmp")
        .unwrap();
    fs::create_dir_all(root.path().join("config/warden")).unwrap();
    fs::create_dir_all(root.path().join("state")).unwrap();
    fs::write(
        root.path().join("config/warden/config.toml"),
        format!("server = \"http://{address}/\"\nagent = \"{AGENT}\"\n"),
    )
    .unwrap();
    prepare(&root.path().join("state"));
    let out = Command::new(env!("CARGO_BIN_EXE_warden"))
        .arg("request")
        .args(args)
        .args(["--goal", "call the e2e api"])
        .env_clear()
        .env("HOME", root.path())
        .env("XDG_CONFIG_HOME", root.path().join("config"))
        .env("XDG_STATE_HOME", root.path().join("state"))
        .env("WARDEN_AGENT_KEY", format!("wdn_{}", "S".repeat(43)))
        .stdin(Stdio::null())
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
const RELEASE: &[&str] = &[
    "release",
    "example-owner/example-repo",
    "v1.2.3",
    "--commit",
    "0123456789abcdef0123456789abcdef01234567",
];

fn nothing(_: &std::path::Path) {}

#[test]
fn another_kind_of_grant_is_revoked() {
    for (args, access, why) in [
        (API, signing(), "non-api grant"),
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
        request(args, Approval::of(access), nothing).assert_revoked(why);
    }
}

#[test]
fn a_grant_for_another_secret_is_revoked() {
    request(API, Approval::of(api("other", &["GET"])), nothing)
        .assert_revoked("the grant is for secret other, not svc");
}

#[test]
fn a_wider_grant_is_revoked() {
    let ran = request(API, Approval::of(api("svc", &["GET", "POST"])), nothing);
    ran.assert_revoked("wider scope than requested (methods POST)");
    let records = fs::read_dir(ran.root.path().join("state/warden/api-grants"))
        .map(Iterator::count)
        .unwrap_or_default();
    assert_eq!(records, 0, "nothing was recorded");
}

#[test]
fn a_grant_that_cannot_be_recorded_is_revoked() {
    // A file where the records' directory goes.
    let block = |state: &std::path::Path| {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(state.join("warden"))
            .unwrap();
        fs::write(state.join("warden/api-grants"), "").unwrap();
    };
    request(API, Approval::of(api("svc", &["GET"])), block).assert_revoked("api-grants");
}

#[test]
fn an_ended_grant_is_named_and_needs_no_revoke() {
    let ended = Approval {
        lasts: -1,
        ..Approval::of(api("svc", &["GET"]))
    };
    let ran = request(API, ended, nothing);
    let said = ran.failure();
    assert!(
        said.contains("already ended") && said.contains(&ran.grant.to_string()),
        "{said}"
    );
    assert_eq!(ran.revokes(), [""; 0]);
}

/// A grant the broker did not make for this command may be in use elsewhere.
#[test]
fn a_grant_this_request_did_not_create_is_left_live() {
    for (args, access) in [
        (API, api("svc", &["GET", "POST"])),
        (&["signing"][..], api("svc", &["GET"])),
        (RELEASE, signing()),
    ] {
        let handed = Approval {
            created: false,
            ..Approval::of(access)
        };
        let ran = request(args, handed, nothing);
        let said = ran.failure();
        assert!(
            said.contains("was left live")
                && said.contains(&format!("`warden revoke {}`", ran.grant)),
            "{said}"
        );
        assert_eq!(ran.revokes(), [""; 0]);
    }
}
