//! What the service says of the setup, and `standalone status`, which prints it.

use std::io::{ErrorKind, Read as _, Write as _};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Command, Stdio};

use serde_json::{Value, json};
use sqlx::ConnectOptions as _;
use tempfile::TempDir;
use warden_broker::standalone::setup::{Facts, SetupState};
use warden_broker::store::standalone::start_over::start_over;
use warden_broker::store::{self, Deployment, fixture};
use warden_broker::test_wait::within_hang;
use warden_broker::testkit::{break_audit_log, repair_audit_log};

use super::keys::opened;
use super::others::run;
use super::restore::link;
use super::serve::Service;
use super::start_over::fill;
use super::update::prepared;
use crate::common::own_database::OwnDatabase;

/// The fingerprint of the receipt key of `deployment`.
async fn receipt_of(database: &OwnDatabase, deployment: &Deployment) -> String {
    sqlx::query_scalar(
        "SELECT receipt_key FROM warden_standalone.service_keys WHERE deployment = $1",
    )
    .bind(deployment.id().as_str())
    .fetch_one(&database.pool)
    .await
    .unwrap()
}

/// The state of the setup that `service` reports now, and its next step.
async fn setup(service: &Service) -> (String, String) {
    let status = service.status().await;
    let text = |value: &Value| {
        value
            .as_str()
            .unwrap_or_else(|| panic!("{status}"))
            .to_owned()
    };
    (
        text(&status["setup"]["state"]),
        text(&status["setup"]["next"]["step"]),
    )
}

fn is(state: &str, step: &str) -> (String, String) {
    (state.to_owned(), step.to_owned())
}

#[tokio::test]
async fn after_the_last_phone_no_first_phone_can_be_linked() {
    let _sooner = fixture::wait_for_no_service();
    let (database, role, deployment) = prepared().await;
    let name = role.to_string();
    let devices = format!("{}.approver_devices", deployment.schema());
    let mut service = Service::start(&database, &name).await;
    service.until("running", None).await;
    assert_eq!(setup(&service).await, is("no_owner", "link_phone"));
    let lost = is("owner_lost", "recover_or_start_over");

    // A phone that learned another receipt key would not believe this warden.
    link(&database, &deployment, "SHA256:another").await;
    assert_eq!(setup(&service).await, lost);
    let receipt = receipt_of(&database, &deployment).await;
    let phone = link(&database, &deployment, &receipt).await;
    assert_eq!(
        setup(&service).await,
        is("owner_linked", "link_secret_store")
    );
    database
        .change(format!(
            "UPDATE {devices} SET removed_at = 2 WHERE id = '{phone}'"
        ))
        .await;
    assert_eq!(setup(&service).await, lost);

    fixture::connect_with(database.options(Some(&name)));
    let pool = store::open_existing(&deployment).await.unwrap();
    let error = sqlx::query("DELETE FROM approver_devices")
        .execute(&pool)
        .await
        .unwrap_err();
    let code = error.as_database_error().unwrap().code().unwrap();
    assert_eq!(code, "42501", "{error}");
    pool.close().await;
    assert_eq!(setup(&service).await, lost);

    service.stop().await;
    fixture::connect_with(database.options(None));
    start_over(deployment.id(), &role, None, None)
        .await
        .unwrap();
    let service = Service::start(&database, &name).await;
    service.until("running", None).await;
    assert_eq!(setup(&service).await, is("no_owner", "link_phone"));
}

/// An agent in the database of `deployment`, without a grant.
async fn add_agent(database: &OwnDatabase, deployment: &Deployment) {
    let schema = deployment.schema();
    database
        .change(format!(
            "INSERT INTO {schema}.agents
                     (name, auth_kind, public_key, key_fingerprint, created_at, revoked_at)
                 VALUES ('build-agent', 'ssh-key', 'key', 'SHA256:agent', 1, NULL)"
        ))
        .await;
}

/// A grant of that agent, which is over.
async fn add_grant(database: &OwnDatabase, deployment: &Deployment) {
    let schema = deployment.schema();
    database
        .change(format!(
            "INSERT INTO {schema}.requests (id, agent, fingerprint, dedupe_key, body,
                     approval_token_hash, status, created_at, expires_at)
                 VALUES ('over', 'build-agent', 'f', 'a', '{{}}', 'a', 'approved', 1, 2);
             INSERT INTO {schema}.grants (id, request_id, agent, window_secs, not_before,
                     not_after, view)
                 VALUES ('over', 'over', 'build-agent', 60, 1, 61, '{{}}')"
        ))
        .await;
}

#[tokio::test]
async fn each_later_state_is_reported() {
    let (database, role, deployment) = prepared().await;
    let state = database.state_dir();
    let keys = opened(&database, &role, &deployment, &state).await.unwrap();
    let receipt = keys.receipt_fingerprint();
    link(&database, &deployment, receipt).await;
    let service = Service::start(&database, &role.to_string()).await;
    service.until("running", None).await;
    let pool = store::open_existing(&deployment).await.unwrap();
    let revoke = format!("UPDATE {}.agents SET revoked_at = 2", deployment.schema());

    for (step, with_a_store, agent, granted) in [
        ("none", SetupState::SecretStoreLinked, false, false),
        ("agent", SetupState::FirstAgent, true, false),
        ("grant", SetupState::Ready, true, true),
        ("revoked", SetupState::SecretStoreLinked, false, true),
    ] {
        match step {
            "agent" => add_agent(&database, &deployment).await,
            "grant" => add_grant(&database, &deployment).await,
            "revoked" => database.change(revoke.as_str()).await,
            _ => {}
        }
        // Nothing links a secret store yet, so the status stays there.
        let status = service.status().await;
        assert_eq!(
            status["setup"],
            json!({
                "state": "owner_linked",
                "had_owner": true,
                "owner": true,
                "secret_store": false,
                "agent": agent,
                "granted": granted,
                "next": {"step": "link_secret_store", "needs": "phone"},
            }),
            "{step}"
        );
        let facts = Facts::read(&pool, receipt, true).await.unwrap();
        assert_eq!(facts.state(), with_a_store, "{step}");
    }
    pool.close().await;
}

#[tokio::test]
async fn the_status_follows_a_log_that_breaks_while_running() {
    let (database, role, deployment) = prepared().await;
    let mut service = Service::start(&database, &role.to_string()).await;
    service.until("running", None).await;
    let socket = service.socket().to_owned();
    assert_eq!(asked(&socket, &[]).0, Some(0));
    let pool = store::open_existing(&deployment).await.unwrap();

    break_audit_log(&pool).await;
    until_log(&service, false).await;
    assert!(service.is_alive());
    let (code, said, _) = asked(&socket, &[]);
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("takes no entries"), "{said}");
    service.logged("the audit log takes no entries").await;

    repair_audit_log(&pool).await;
    until_log(&service, true).await;
    assert_eq!(asked(&socket, &[]).0, Some(0));
    service.logged("the audit log takes entries again").await;
    pool.close().await;
}

/// Nothing is recorded while this service runs, so only the service itself can find that out.
#[tokio::test]
async fn the_status_follows_a_log_that_cannot_be_written_while_running() {
    let (database, role, deployment) = prepared().await;
    let entries = format!("{}.audit_entries", deployment.schema());
    let mut service = Service::start(&database, &role.to_string()).await;
    service.until("running", None).await;
    let before = database.rows(&[&entries]).await;

    database
        .change(format!("REVOKE INSERT ON {entries} FROM {role}"))
        .await;
    until_log(&service, false).await;
    assert!(service.is_alive());
    let (code, said, _) = asked(service.socket(), &[]);
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("takes no entries"), "{said}");

    database
        .change(format!("GRANT INSERT ON {entries} TO {role}"))
        .await;
    until_log(&service, true).await;
    assert_eq!(asked(service.socket(), &[]).0, Some(0));
    // To find out leaves no entry.
    assert_eq!(database.rows(&[&entries]).await, before);
}

/// Wait until the running `service` says whether its log takes entries as `wanted`.
async fn until_log(service: &Service, wanted: bool) {
    within_hang("what the status says of the log", async {
        loop {
            let status = service.until("running", None).await;
            if status["audit_log_takes_entries"] == wanted {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
    })
    .await;
}

#[tokio::test]
async fn health_answers_while_setup_cannot() {
    let (database, role, deployment) = prepared().await;
    let service = Service::start(&database, &role.to_string()).await;
    service.until("running", None).await;
    let mut holder = database.options(None).connect().await.unwrap();
    let lock = format!(
        "BEGIN; LOCK TABLE {}.approver_devices IN ACCESS EXCLUSIVE MODE",
        deployment.schema()
    );
    run(&mut holder, lock).await;
    let (status, health) = tokio::join!(service.status(), async {
        database.until_one_waits_for(&mut holder).await;
        service.get("/healthz").await.text().await.unwrap()
    });
    assert_eq!(health, "ok");
    assert_eq!(status["service"]["state"], "running", "{status}");
    assert_eq!(status["setup"], Value::Null, "{status}");
    let (code, said, _) = asked(service.socket(), &[]);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("setup: not known"), "{said}");
    run(&mut holder, "ROLLBACK").await;
    assert_eq!(setup(&service).await, is("no_owner", "link_phone"));
}

#[tokio::test]
async fn the_status_holds_no_secret() {
    let (database, role, deployment) = prepared().await;
    let name = role.to_string();
    fill(&database, &deployment).await;
    let service = Service::start(&database, &name).await;
    service.until("running", None).await;
    let receipt = receipt_of(&database, &deployment).await;
    let phone = link(&database, &deployment, &receipt).await;
    let status = service.status().await;
    assert_eq!(status["setup"]["granted"], true, "{status}");
    let answer = service.get("/v1/status").await.text().await.unwrap();
    let options = database.options(None);
    for hidden in [
        receipt.as_str(),
        "SHA256",
        phone.as_str(),
        "label-of-the-phone",
        "build-agent",
        "desk-app",
        "passkey",
        deployment.id().as_str(),
        &name,
        options.get_database().unwrap(),
        database.state_dir().to_str().unwrap(),
    ] {
        assert!(!answer.contains(hidden), "{hidden}: {answer}");
    }
}

/// The exit code of `standalone status` with `args`, and what it says on standard output and
/// standard error. It has no setting but where the control socket is.
fn asked(socket: &Path, args: &[&str]) -> (Option<i32>, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_warden-server"))
        .args(["standalone", "status"])
        .args(args)
        .env_clear()
        .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|file| ("LLVM_PROFILE_FILE", file)))
        .env("WARDEN_CONTROL_SOCKET", socket)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let text = |bytes| String::from_utf8(bytes).unwrap();
    (
        output.status.code(),
        text(output.stdout),
        text(output.stderr),
    )
}

/// [`asked`], of a service that answers with `body`.
fn answered(code: &str, body: &str, args: &[&str]) -> (Option<i32>, String, String) {
    let dir = TempDir::new().unwrap();
    let socket = dir.path().canonicalize().unwrap().join("control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let (mut stream, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                stream.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            assert!(request.starts_with(b"GET /v1/status HTTP/1.1\r\n"));
            let length = body.len();
            let written = write!(
                stream,
                "HTTP/1.1 {code}\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n{body}"
            );
            // Who asks hangs up once it has read more than an answer of warden has.
            if let Err(error) = written {
                let kind = error.kind();
                let hung_up = [ErrorKind::BrokenPipe, ErrorKind::ConnectionReset];
                assert!(hung_up.contains(&kind), "{error}");
            }
        });
        asked(&socket, args)
    })
}

#[test]
fn status_exits_by_what_it_found() {
    let running = json!({
        "mode": "standalone", "version": "0.1.0",
        "service": {"state": "running"}, "audit_log_takes_entries": true,
        "setup": {
            "state": "no_owner",
            "next": {"step": "link_phone", "needs": "administrator"},
        },
    });
    let (code, said, _) = answered("200 OK", &running.to_string(), &[]);
    assert_eq!(code, Some(0), "{said}");
    for part in ["running", "no_owner", "link_phone", "the administrator"] {
        assert!(said.contains(part), "{part}: {said}");
    }

    let mut ready = running.clone();
    ready["setup"] = json!({"state": "ready", "next": null});
    let (code, said, _) = answered("200 OK", &ready.to_string(), &[]);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains("ready") && !said.contains("next"), "{said}");

    let mut broken = running.clone();
    broken["audit_log_takes_entries"] = json!(false);
    let (code, said, _) = answered("200 OK", &broken.to_string(), &[]);
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("takes no entries"), "{said}");

    for state in ["waiting", "refused"] {
        let kept = json!({
            "version": "0.1.0",
            "service": {"state": state, "reason": "a_code", "says": "It waits for\u{1b}[2J you."},
            "audit_log_takes_entries": false, "setup": null,
        });
        let (code, said, _) = answered("200 OK", &kept.to_string(), &[]);
        assert_eq!(code, Some(1), "{said}");
        for part in [state, "a_code", "It waits for?[2J you."] {
            assert!(said.contains(part), "{part}: {said}");
        }
    }
}

#[test]
fn status_gives_the_json_as_it_came() {
    let answer = "{\"service\": {\"state\":\"running\"},\n \"audit_log_takes_entries\": true}";
    let (code, said, _) = answered("200 OK", answer, &["--json"]);
    assert_eq!(code, Some(0), "{said}");
    assert_eq!(said, format!("{answer}\n"));
    let (code, said, _) = answered("200 OK", "{\"says\":\"\u{9b}2J\"}", &["--json"]);
    assert_eq!(code, Some(1), "{said}");
    assert_eq!(said, "{\"says\":\"\\u009b2J\"}\n");
}

#[test]
fn what_is_not_warden_has_no_status() {
    for args in [&[][..], &["--json"]] {
        for (code, body) in [
            ("200 OK", "ok \u{1b}[2J"),
            ("404 Not Found", "{}"),
            ("302 Found", "{}"),
            // More than the socket holds, so that the other side always sees the end.
            ("200 OK", &"1".repeat(4_000_000)),
        ] {
            let (code, said, error) = answered(code, body, args);
            assert_eq!(code, Some(1), "{said}{error}");
            assert_eq!(said, "");
            assert!(!error.contains('\u{1b}'), "{error}");
        }

        let dir = TempDir::new().unwrap();
        let socket = dir.path().canonicalize().unwrap().join("control.sock");
        let (code, _, error) = asked(&socket, args);
        assert_eq!(code, Some(1), "{error}");
        assert!(error.contains("warden does not answer"), "{error}");
        drop(UnixListener::bind(&socket).unwrap());
        let (code, _, error) = asked(&socket, args);
        assert_eq!(code, Some(1), "{error}");
        assert!(error.contains("warden does not answer"), "{error}");
        let (code, _, error) = asked(Path::new("control.sock"), args);
        assert_eq!(code, Some(1), "{error}");
        assert!(error.contains("WARDEN_CONTROL_SOCKET must"), "{error}");
    }
}

/// The commands of the database's owner still ask for the host of the database.
#[test]
fn only_the_status_needs_no_database() {
    for command in [&["prepare-database"][..], &["start-over"]] {
        let output = Command::new(env!("CARGO_BIN_EXE_warden-server"))
            .arg("standalone")
            .args(command)
            .args(["--service-role", "run_warden"])
            .env_clear()
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let said = String::from_utf8(output.stderr).unwrap();
        assert!(said.contains("PGHOST must be"), "{said}");
    }
}
