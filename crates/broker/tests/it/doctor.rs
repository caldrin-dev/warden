//! The real `warden-server doctor` binary, against a wiremock Connect server
//! and files in a temporary directory.

use std::fs;
use std::net::TcpListener;
use std::os::unix::fs::PermissionsExt as _;

use std::process::{Command, Output, Stdio};

use getrandom::{SysRng, rand_core::UnwrapErr};
use serde_json::json;
use ssh_key::{Algorithm, LineEnding, PrivateKey};
use warden_broker::audit::{AuditEvent, AuditLog};
use warden_broker::store;
use warden_broker::testkit::ready_database;
use warden_broker_proto::Id;
use wiremock::matchers::path;
use wiremock::{Mock, MockServer, ResponseTemplate};

const TOKEN: &str = "connect-token-do-not-leak-0123456789";

mod standby;
const VAULT_ID: &str = "vault0000000000000000000a1";
pub(super) const REVISION: &str =
    "e682e5223ea2742426dea11f6e19522476d2140e19cdcce14c8caaf30dc559da";

/// A deployment in a directory: the server's files, and sockets standing in
/// for its listeners.
pub(super) struct Deployment {
    dir: tempfile::TempDir,
    /// The database role that the server and doctor log in as, with the documented grants.
    role: String,
    api: TcpListener,
    approval: TcpListener,
    connect: MockServer,
}

impl Deployment {
    pub(super) async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let pool = ready_database(&dir.path().join("warden.db")).await;
        let role = warden_broker::testkit::service_role(&pool).await;
        // As docs/postgres.md says for the first start.
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "GRANT UPDATE (catalog) ON broker_identity TO {role}"
        )))
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;

        let connect = MockServer::start().await;
        let pem = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519)
            .unwrap()
            .to_openssh(LineEnding::LF)
            .unwrap()
            .to_string();
        let routes = [
            (
                "/v1/vaults".to_owned(),
                json!([{"id": VAULT_ID, "name": "Warden"}]),
            ),
            (
                format!("/v1/vaults/{VAULT_ID}/items"),
                json!([{"id": "ca1", "title": "warden-ssh-ca", "tags": ["warden:ssh-ca"]}]),
            ),
            (
                format!("/v1/vaults/{VAULT_ID}/items/ca1"),
                json!({"id":"ca1","vault":{"id":VAULT_ID},"fields": [{"type":"CONCEALED","id": "private_key", "value": pem}]}),
            ),
        ];
        for (at, body) in routes {
            Mock::given(path(at))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&connect)
                .await;
        }
        Self {
            dir,
            role,
            api: TcpListener::bind("127.0.0.1:0").unwrap(),
            approval: TcpListener::bind("127.0.0.1:0").unwrap(),
            connect,
        }
    }

    fn path(&self, file: &str) -> String {
        self.dir.path().join(file).display().to_string()
    }

    pub(super) fn serve(&self) -> Command {
        let mut cmd = self.command();
        cmd.arg("serve")
            .env("WARDEN_API_LISTEN", "127.0.0.1:0")
            .env("WARDEN_APPROVAL_LISTEN", "127.0.0.1:0");
        cmd
    }

    fn command(&self) -> Command {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_warden-server"));
        // Only `cargo llvm-cov` sets this: without it, this process reports no coverage.
        cmd.env_clear()
            .envs(warden_broker::testkit::postgres_env())
            .env("PGUSER", &self.role)
            .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|file| ("LLVM_PROFILE_FILE", file)))
            .env(
                "WARDEN_DEPLOYMENT",
                store::fixture::setting(self.path("warden.db")),
            )
            .env("WARDEN_PUBLIC_URL", "https://warden.example.ts.net")
            .env("WARDEN_OWNER_LOGIN", "owner@example.com")
            .env("WARDEN_OP_CONNECT_URL", self.connect.uri())
            .env("WARDEN_OP_CONNECT_TOKEN", TOKEN)
            .env("WARDEN_CATALOG_REVISION", REVISION)
            .env("WARDEN_NOTIFY", "ntfy")
            .env(
                "WARDEN_NOTIFY_NTFY_URL",
                format!("{}/topic", self.connect.uri()),
            )
            .env(
                "WARDEN_API_LISTEN",
                self.api.local_addr().unwrap().to_string(),
            )
            .env(
                "WARDEN_APPROVAL_LISTEN",
                self.approval.local_addr().unwrap().to_string(),
            )
            .stdin(Stdio::null());
        cmd
    }

    async fn enroll_a_passkey(&self) {
        let pool = store::open(&self.dir.path().join("warden.db"))
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO passkeys (id, label, credential, created_at) \
             VALUES ('a', 'phone', 'c', 1)",
        )
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;
    }
}

fn line_of<'a>(stdout: &'a str, check: &str) -> &'a str {
    stdout
        .lines()
        .find(|l| l.split_whitespace().any(|word| word == check))
        .unwrap_or_else(|| panic!("no line for {check} in {stdout}"))
}

fn stdout(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unapproved_first_start_does_not_bind_the_deployment() {
    let deployment = Deployment::new().await;
    let pool = store::open(&deployment.dir.path().join("warden.db"))
        .await
        .unwrap();
    let identity = async || {
        sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT audience, catalog FROM broker_identity",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let (audience, _) = identity().await;
    let other = "0".repeat(64);
    let failed = deployment
        .serve()
        .env("WARDEN_CATALOG_REVISION", &other)
        .output()
        .unwrap();
    assert!(!failed.status.success());
    assert_eq!(identity().await, (audience, None));
    let doctor = async || {
        let output = deployment.command().arg("doctor").output().unwrap();
        stdout(&output)
    };
    // Before the first start, that nothing is approved is no fault.
    let text = doctor().await;
    assert!(!text.contains("The deployment's database"), "{text}");
    sqlx::query("UPDATE broker_identity SET catalog=$1")
        .bind(&other)
        .execute(&pool)
        .await
        .unwrap();
    let text = doctor().await;
    let line = line_of(&text, "deployment");
    assert!(line.starts_with("FAIL"), "{text}");
    assert!(text.contains("approved for another catalog"), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_working_setup_exits_0_and_lists_what_only_the_owner_can_check() {
    let deployment = Deployment::new().await;
    deployment.enroll_a_passkey().await;
    // warden-z7mj: a full broker and its lease leave one session for doctor.
    let admin = store::open(&deployment.dir.path().join("warden.db"))
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "ALTER ROLE {} CONNECTION LIMIT 1",
        deployment.role
    )))
    .execute(&admin)
    .await
    .unwrap();
    admin.close().await;
    let output = deployment.command().arg("doctor").output().unwrap();
    let text = stdout(&output);
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(!text.contains("FAIL"), "{text}");
    assert!(text.contains("Not checked, so not passed: 4."), "{text}");
    assert!(text.contains("\n  tailscale.funnel-off: "), "{text}");
    for check in [
        "config",
        "connect.vault",
        "ssh-ca",
        "release-signing",
        "release-app",
        "passkey",
        "listener.api",
    ] {
        assert!(line_of(&text, check).starts_with("pass"), "{text}");
    }
    for check in ["connect.token-read-only", "tailscale.funnel-off", "notify"] {
        assert!(
            line_of(&text, check).starts_with("COULD NOT CHECK"),
            "{text}"
        );
    }
    assert!(!text.contains(TOKEN), "{text}");
}

/// No usable App, so that the real binary, which knows only the real GitHub, calls nobody.
#[tokio::test(flavor = "multi_thread")]
async fn check_github_ignores_unbound_apps_and_reports_a_missing_bound_key() {
    let deployment = Deployment::new().await;
    deployment.enroll_a_passkey().await;
    let doctor = || {
        let output = deployment
            .command()
            .args(["doctor", "--check-github"])
            .output()
            .unwrap();
        (output.status.code(), stdout(&output))
    };
    let (code, text) = doctor();
    assert_eq!(code, Some(0), "{text}");
    assert!(line_of(&text, "github").starts_with("pass"), "{text}");
    assert!(text.contains("Did not call GitHub."), "{text}");

    deployment.connect.reset().await;
    let items = json!([{"id": "app1", "title": "an-app", "tags": ["warden:github-app"]}]);
    for (at, body) in [
        (
            "/v1/vaults".to_owned(),
            json!([{"id": VAULT_ID, "name": "Warden"}]),
        ),
        (format!("/v1/vaults/{VAULT_ID}/items"), items),
        (
            format!("/v1/vaults/{VAULT_ID}/items/app1"),
            json!({"fields": []}),
        ),
    ] {
        Mock::given(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&deployment.connect)
            .await;
    }
    let (code, text) = doctor();
    assert_eq!(code, Some(1), "{text}");
    assert!(line_of(&text, "ssh-ca").starts_with("FAIL"), "{text}");
    assert!(line_of(&text, "github").starts_with("pass"), "{text}");
    assert!(text.contains("Did not call GitHub."), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn strict_exits_7_when_nothing_failed_but_something_was_not_checked() {
    let deployment = Deployment::new().await;
    deployment.enroll_a_passkey().await;
    let output = deployment
        .command()
        .args(["doctor", "--strict"])
        .output()
        .unwrap();
    let text = stdout(&output);
    assert_eq!(output.status.code(), Some(7), "{text}");
    assert!(!text.contains("FAIL"), "{text}");
    assert!(text.contains("Exit code 7."), "{text}");
    assert!(text.contains("\n  tailscale.funnel-off: "), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failure_exits_1_with_or_without_strict() {
    // No passkey is enrolled.
    let deployment = Deployment::new().await;
    for args in [&["doctor"][..], &["doctor", "--strict"][..]] {
        let output = deployment.command().args(args).output().unwrap();
        let text = stdout(&output);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {text}");
        assert!(line_of(&text, "passkey").starts_with("FAIL"), "{text}");
        assert!(text.contains("Exit code 1."), "{text}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_cut_audit_log_fails_and_the_output_says_the_way_out() {
    let deployment = Deployment::new().await;
    deployment.enroll_a_passkey().await;
    let pool = store::open(&deployment.dir.path().join("warden.db"))
        .await
        .unwrap();
    let audit = AuditLog::open(&pool).await.unwrap();
    let entry = AuditEvent::Denied {
        id: Id::random(),
        app: None,
    };
    audit.append(entry).await.unwrap();
    let output = deployment.command().arg("doctor").output().unwrap();
    let text = stdout(&output);
    assert_eq!(output.status.code(), Some(0), "{text}");
    assert!(line_of(&text, "audit.log").starts_with("pass"), "{text}");

    sqlx::query("DELETE FROM audit_entries")
        .execute(&pool)
        .await
        .unwrap();
    let output = deployment.command().arg("doctor").output().unwrap();
    let text = stdout(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(line_of(&text, "audit.log").starts_with("FAIL"), "{text}");
    assert!(text.contains("not with entry 1"), "{text}");
    assert!(text.contains("warden-server audit accept"), "{text}");
    assert_eq!(warden_broker::testkit::audit_text(&pool).await, "");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_role_that_can_change_the_audit_log_fails_until_the_named_statement_is_run() {
    let deployment = Deployment::new().await;
    deployment.enroll_a_passkey().await;
    let doctor = || {
        let output = deployment.command().arg("doctor").output().unwrap();
        (output.status.code(), stdout(&output))
    };
    let (code, text) = doctor();
    assert_eq!(code, Some(0), "{text}");
    assert!(line_of(&text, "audit.access").starts_with("pass"), "{text}");
    assert!(line_of(&text, "audit.size").starts_with("pass"), "{text}");

    let pool = store::open(&deployment.dir.path().join("warden.db"))
        .await
        .unwrap();
    let role = &deployment.role;
    let grant = format!("GRANT UPDATE ON audit_entries TO {role}");
    sqlx::query(sqlx::AssertSqlSafe(grant))
        .execute(&pool)
        .await
        .unwrap();
    let (code, text) = doctor();
    assert_eq!(code, Some(1), "{text}");
    assert!(line_of(&text, "audit.access").starts_with("FAIL"), "{text}");
    let schema = role.strip_prefix("run_").unwrap();
    let repair = format!("REVOKE UPDATE ON {schema}.audit_entries FROM {role};");
    assert!(text.contains(&repair), "{text}");
    sqlx::query(sqlx::AssertSqlSafe(repair))
        .execute(&pool)
        .await
        .unwrap();
    let (code, text) = doctor();
    assert_eq!(code, Some(0), "{text}");
}

/// The server's role has every right through a group. The repair leaves it those it needs, or
/// neither the server nor doctor could use the database afterwards.
#[tokio::test(flavor = "multi_thread")]
async fn the_repair_of_a_group_leaves_the_server_its_rights() {
    let deployment = Deployment::new().await;
    deployment.enroll_a_passkey().await;
    let pool = store::open(&deployment.dir.path().join("warden.db"))
        .await
        .unwrap();
    let role = &deployment.role;
    sqlx::raw_sql(sqlx::AssertSqlSafe(format!(
        "ALTER ROLE {role} RENAME TO group_{role}; CREATE ROLE {role} LOGIN; \
         GRANT group_{role} TO {role}; GRANT UPDATE ON audit_entries TO group_{role}"
    )))
    .execute(&pool)
    .await
    .unwrap();
    let doctor = || {
        let output = deployment.command().arg("doctor").output().unwrap();
        (output.status.code(), stdout(&output))
    };
    let (code, text) = doctor();
    assert_eq!(code, Some(1), "{text}");
    let schema = role.strip_prefix("run_").unwrap();
    let repair = format!("REVOKE UPDATE ON {schema}.audit_entries FROM group_{role};");
    assert!(text.contains(&format!("run `{repair}`")), "{text}");
    sqlx::query(sqlx::AssertSqlSafe(repair))
        .execute(&pool)
        .await
        .unwrap();
    let (code, text) = doctor();
    assert_eq!(code, Some(0), "{text}");
}

#[tokio::test(flavor = "multi_thread")]
async fn doctor_changes_no_data_and_sends_nothing_without_the_flag() {
    let deployment = Deployment::new().await;
    let dir = deployment.dir.path();

    let pool = store::open(&dir.join("warden.db")).await.unwrap();
    let audit = AuditLog::open(&pool).await.unwrap();
    let entry = AuditEvent::Denied {
        id: Id::random(),
        app: None,
    };
    audit.append(entry).await.unwrap();
    // Also what a doctor that repairs would change: the last entry is not the one recorded.
    warden_broker::testkit::break_audit_log(&pool).await;
    let log = async || {
        let head: (i64, String) = sqlx::query_as("SELECT seq, hash FROM audit_head")
            .fetch_one(&pool)
            .await
            .unwrap();
        (warden_broker::testkit::audit_text(&pool).await, head)
    };
    let identity = async || {
        sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT audience, catalog FROM broker_identity",
        )
        .fetch_one(&pool)
        .await
        .unwrap()
    };
    let before = identity().await;
    let log_before = log().await;
    let output = deployment.command().arg("doctor").output().unwrap();
    let text = stdout(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(line_of(&text, "passkey").starts_with("FAIL"), "{text}");
    assert!(line_of(&text, "audit.log").starts_with("FAIL"), "{text}");
    assert!(text.contains("sent no notification"), "{text}");
    assert_eq!(identity().await, before);
    assert_eq!(log().await, log_before);
    let requests = deployment.connect.received_requests().await.unwrap();
    assert!(
        requests.iter().all(|r| r.method.as_str() == "GET"),
        "{requests:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_flag_sends_one_notification_and_the_output_says_so() {
    let deployment = Deployment::new().await;
    Mock::given(path("/topic"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&deployment.connect)
        .await;
    let dir = deployment.dir.path();
    let pool = store::open(&dir.join("warden.db")).await.unwrap();
    let audit_before = warden_broker::testkit::audit_text(&pool).await;
    let output = deployment
        .command()
        .args(["doctor", "--send-test-notification"])
        .output()
        .unwrap();
    let text = stdout(&output);
    assert!(line_of(&text, "notify.ntfy").starts_with("pass"), "{text}");
    assert!(
        text.contains("test notification through each channel: ntfy"),
        "{text}"
    );
    let requests = deployment.connect.received_requests().await.unwrap();
    let posts = requests
        .iter()
        .filter(|r| r.method.as_str() == "POST")
        .count();
    assert_eq!(posts, 1);
    assert_eq!(
        warden_broker::testkit::audit_text(&pool).await,
        audit_before
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_missing_setting_exits_1_naming_it() {
    let deployment = Deployment::new().await;
    let output = deployment
        .command()
        .env_remove("WARDEN_OWNER_LOGIN")
        .arg("doctor")
        .output()
        .unwrap();
    let text = stdout(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("WARDEN_OWNER_LOGIN"), "{text}");
    assert!(!text.contains(TOKEN), "{text}");
}

/// Writes `content` to `name` in the deployment's directory, for the server's
/// user only, and returns its path.
fn secret_file(deployment: &Deployment, name: &str, content: &str) -> String {
    let file = deployment.path(name);
    fs::write(&file, content).unwrap();
    fs::set_permissions(&file, fs::Permissions::from_mode(0o400)).unwrap();
    file
}

#[tokio::test(flavor = "multi_thread")]
async fn secrets_in_files_work_and_their_content_is_not_printed() {
    let deployment = Deployment::new().await;
    deployment.enroll_a_passkey().await;
    let topic_url = format!("{}/private-topic", deployment.connect.uri());
    let token_file = secret_file(&deployment, "token", &format!("{TOKEN}\n"));
    let topic_file = secret_file(&deployment, "topic", &format!("{topic_url}\n"));
    Mock::given(path("/private-topic"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&deployment.connect)
        .await;
    let output = deployment
        .command()
        .env_remove("WARDEN_OP_CONNECT_TOKEN")
        .env_remove("WARDEN_NOTIFY_NTFY_URL")
        .env("WARDEN_OP_CONNECT_TOKEN_FILE", &token_file)
        .env("WARDEN_NOTIFY_NTFY_URL_FILE", &topic_file)
        .args(["doctor", "--send-test-notification"])
        .output()
        .unwrap();
    let text = stdout(&output);
    assert_eq!(output.status.code(), Some(0), "{text}");
    for check in ["config", "connect.token", "notify.ntfy"] {
        assert!(line_of(&text, check).starts_with("pass"), "{text}");
    }
    let requests = deployment.connect.received_requests().await.unwrap();
    assert!(
        requests.iter().any(|r| r
            .headers
            .get("authorization")
            .is_some_and(|value| value.as_bytes() == format!("Bearer {TOKEN}").as_bytes())),
        "Connect did not receive the token from the file"
    );
    let printed = [&output.stdout[..], &output.stderr[..]].concat();
    let printed = String::from_utf8(printed).unwrap();
    // Fixed messages: on failure, printing the output would expose the leak.
    assert!(!printed.contains(TOKEN), "the output contains the token");
    assert!(
        !printed.contains(&topic_url),
        "the output contains the topic URL"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_secret_file_that_cannot_be_used_fails_config_naming_the_variable() {
    let deployment = Deployment::new().await;
    let world_readable = secret_file(&deployment, "open", TOKEN);
    fs::set_permissions(&world_readable, fs::Permissions::from_mode(0o644)).unwrap();
    let two_lines = secret_file(&deployment, "lines", &format!("{TOKEN}\n{TOKEN}\n"));
    let missing = deployment.path("missing-token-file");
    let cases = [
        (missing.as_str(), "entity not found"),
        (world_readable.as_str(), "accessible to other users"),
        (two_lines.as_str(), "single line"),
    ];
    for (file, reason) in cases {
        let output = deployment
            .command()
            .env_remove("WARDEN_OP_CONNECT_TOKEN")
            .env("WARDEN_OP_CONNECT_TOKEN_FILE", file)
            .arg("doctor")
            .output()
            .unwrap();
        let text = stdout(&output);
        assert_eq!(output.status.code(), Some(1), "{text}");
        let line = line_of(&text, "config");
        assert!(line.starts_with("FAIL"), "{text}");
        assert!(line.contains("WARDEN_OP_CONNECT_TOKEN_FILE"), "{text}");
        assert!(line.contains(reason), "{text}");
        assert!(
            line_of(&text, "connect").starts_with("COULD NOT CHECK"),
            "{text}"
        );
        assert!(
            !text.contains(TOKEN),
            "the report contains the file's content"
        );
        assert!(text.contains("the secret files"), "{text}");
    }
    assert_eq!(
        deployment.connect.received_requests().await.unwrap().len(),
        0
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_token_refused_from_a_file_names_the_file_variable() {
    let deployment = Deployment::new().await;
    deployment.connect.reset().await;
    Mock::given(path("/v1/vaults"))
        .respond_with(ResponseTemplate::new(401).set_body_string(TOKEN))
        .mount(&deployment.connect)
        .await;
    let token_file = secret_file(&deployment, "token", TOKEN);
    let output = deployment
        .command()
        .env_remove("WARDEN_OP_CONNECT_TOKEN")
        .env("WARDEN_OP_CONNECT_TOKEN_FILE", &token_file)
        .arg("doctor")
        .output()
        .unwrap();
    let text = stdout(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(text.contains("WARDEN_OP_CONNECT_TOKEN_FILE"), "{text}");
    assert!(!text.contains(TOKEN), "the report contains the token");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_token_fails_and_is_not_printed() {
    let deployment = Deployment::new().await;
    deployment.connect.reset().await;
    Mock::given(path("/v1/vaults"))
        .respond_with(ResponseTemplate::new(401).set_body_string(TOKEN))
        .mount(&deployment.connect)
        .await;
    let output = deployment.command().arg("doctor").output().unwrap();
    let text = stdout(&output);
    assert_eq!(output.status.code(), Some(1), "{text}");
    assert!(
        line_of(&text, "connect.token").starts_with("FAIL"),
        "{text}"
    );
    assert!(
        line_of(&text, "ssh-ca").starts_with("COULD NOT CHECK"),
        "{text}"
    );
    assert!(!text.contains(TOKEN), "{text}");
}

/// A URL warden refuses is doctor's first failure, in words that say what to do.
#[tokio::test]
async fn remote_plain_http_fails_the_config_check() {
    let deployment = Deployment::new().await;
    let output = deployment
        .command()
        .env("WARDEN_OP_CONNECT_URL", "http://connect.example.com:8080")
        .arg("doctor")
        .output()
        .unwrap();
    let text = stdout(&output);
    let config = line_of(&text, "config");
    assert!(config.starts_with("FAIL"), "{text}");
    assert!(config.contains("WARDEN_OP_CONNECT_URL"), "{text}");
    assert!(config.contains("WARDEN_ALLOW_PLAIN_HTTP"), "{text}");
    assert!(!text.contains("connect.example.com"), "{text}");
}

#[tokio::test]
async fn doctor_names_plain_http_to_a_local_host() {
    let deployment = Deployment::new().await;
    let output = deployment.command().arg("doctor").output().unwrap();
    let text = stdout(&output);
    let line = line_of(&text, "plain-http");
    assert!(line.starts_with("pass"), "{text}");
    assert!(line.contains("WARDEN_OP_CONNECT_URL"), "{text}");
    assert!(!text.contains(&deployment.connect.uri()), "{text}");
}
