//! `warden-server delegate add|list|revoke`, the real binary.

use std::io::Write as _;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

use tempfile::TempDir;
use warden_broker::testkit::{audit_text, break_audit_log, create_database, with_database};

// Public, inert test vector. The broker receives only the verifier.
const TOKEN: &str = "wdd_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const DIGEST: &str = "81a3a37ca7ffafabe9b9e67c2807c9eb5675501c320ee5938afae6bb24ecfb80";
const OTHER: &str = "abdc795908a4e52ae30160d552d428ffe2defe45d67c02227699bfb2f58d939a";

struct Server {
    dir: TempDir,
}

impl Server {
    /// A server that has started once: it has a database.
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        create_database(&dir.path().join("db.sqlite"));
        Self { dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn run(&self, args: &[&str]) -> Output {
        self.run_with_input(
            args,
            if args.starts_with(&["delegate", "add"]) {
                DIGEST
            } else {
                ""
            },
        )
    }

    fn run_with_input(&self, args: &[&str], input: &str) -> Output {
        let mut child = Command::new(env!("CARGO_BIN_EXE_warden-server"))
            .args(args)
            .env(
                "WARDEN_DEPLOYMENT",
                warden_broker::store::fixture::setting(self.path("db.sqlite")),
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    }

    fn succeeds(&self, args: &[&str]) -> Output {
        let out = self.run(args);
        assert!(out.status.success(), "{}", text(&out.stderr));
        out
    }

    fn audit(&self) -> String {
        with_database(&self.path("db.sqlite"), async |pool| audit_text(pool).await)
    }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

// warden-4pk: clearing the last permission is a revocation even when the
// audit log takes no entry. A new permission still needs a working log.
#[tokio::test]
async fn clearing_the_ceiling_survives_an_unavailable_audit_log() {
    let server = Server::new();
    server.succeeds(&["delegate", "add", "controller"]);
    let configure = |input: &str| {
        let mut child = Command::new(env!("CARGO_BIN_EXE_warden-server"))
            .args(["delegate", "configure", "controller"])
            .env(
                "WARDEN_DEPLOYMENT",
                warden_broker::store::fixture::setting(server.path("db.sqlite")),
            )
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    };
    let policy = r#"[{"project":"33333333-3333-4333-8333-333333333333","repository":"example/service","permission":{"kind":"commit"}}]"#;
    assert!(configure(policy).status.success());
    let db = open_database(&server).await.unwrap();
    break_audit_log(&db).await;
    assert!(!configure("[]").status.success());
    assert!(!configure(policy).status.success());
    let (current, revision): (String, i64) =
        sqlx::query_as("SELECT policy,revision FROM delegate_limits WHERE delegate='controller'")
            .fetch_one(&db)
            .await
            .unwrap();
    assert_eq!(current, "[]");
    assert_eq!(revision, 2);
    assert_eq!(
        warden_broker::requests::unwritten_entries(&db)
            .await
            .unwrap()
            .len(),
        1
    );
}

/// The database that the commands of `server` worked on.
async fn open_database(server: &Server) -> anyhow::Result<sqlx::PgPool> {
    let deployment = warden_broker::store::fixture::deployment(server.path("db.sqlite"));
    warden_broker::store::open_existing(&deployment).await
}

#[test]
fn revoking_with_a_refused_or_missing_audit_log_still_stops_access() {
    for damage in [
        "DELETE FROM audit_entries",
        "ALTER TABLE audit_entries RENAME TO audit_entries_away",
    ] {
        let server = Server::new();
        server.succeeds(&["delegate", "add", "controller"]);
        with_database(&server.path("db.sqlite"), async |pool| {
            sqlx::raw_sql(damage).execute(pool).await.unwrap();
        });
        let output = server.run(&["delegate", "revoke", "controller"]);
        assert!(!output.status.success());
        let listing = server.succeeds(&["delegate", "list"]);
        assert!(text(&listing.stdout).contains("revoked@"));
        assert!(text(&output.stderr).contains("revoked"));
    }
}

// warden-4pk: no credential may enter operator output or the audit log.
#[tokio::test]
async fn add_enrolls_only_the_supplied_verifier_without_printing_a_credential() {
    let server = Server::new();
    let args = ["delegate", "add", "phone-cards"];
    for invalid in [
        "",
        TOKEN,
        &DIGEST[..63],
        &DIGEST.to_uppercase(),
        &"g".repeat(64),
        &format!("{DIGEST} "),
        &format!("{DIGEST}\n\n"),
        &format!("{DIGEST}\nextra"),
    ] {
        let out = server.run_with_input(&args, invalid);
        assert!(!out.status.success());
        assert_eq!(out.stdout, b"");
        assert!(!text(&out.stderr).contains(TOKEN));
    }
    assert_eq!(server.succeeds(&["delegate", "list"]).stdout, b"");
    let out = server.run_with_input(&args, &format!("{DIGEST}\n"));
    assert!(out.status.success());
    assert_eq!(out.stdout, b"");
    let db = open_database(&server).await.unwrap();
    let delegate = warden_broker::delegate::authenticate(&db, TOKEN)
        .await
        .unwrap();
    assert_eq!(delegate.as_str(), "phone-cards");
    assert!(
        warden_broker::delegate::authenticate(&db, DIGEST)
            .await
            .is_err()
    );
    assert!(
        !server
            .run(&["delegate", "add", "same-verifier"])
            .status
            .success()
    );

    let audit = server.audit();
    assert!(audit.contains(r#""type":"delegate_added""#), "{audit}");
    assert!(audit.contains("phone-cards"), "{audit}");
    for output in [text(&out.stderr), audit] {
        assert!(!output.contains(TOKEN) && !output.contains(DIGEST));
    }

    let list = text(&server.succeeds(&["delegate", "list"]).stdout);
    assert!(list.starts_with("phone-cards\tcreated@"), "{list}");
    assert!(list.trim_end().ends_with("\tactive"), "{list}");
    // A delegate is not an agent.
    assert_eq!(text(&server.succeeds(&["agent", "list"]).stdout), "");
}

#[test]
fn a_name_is_taken_for_good_and_must_be_valid() {
    let server = Server::new();
    server.succeeds(&["delegate", "add", "phone-cards"]);
    let again = server.run_with_input(&["delegate", "add", "phone-cards"], OTHER);
    assert!(!again.status.success());
    assert!(
        text(&again.stderr).contains("already exists"),
        "{}",
        text(&again.stderr)
    );
    assert_eq!(text(&again.stdout), "");

    let invalid = server.run_with_input(&["delegate", "add", "Phone_Cards"], "");
    assert_eq!(invalid.status.code(), Some(2));
    assert_eq!(text(&invalid.stdout), "");
}

#[tokio::test]
async fn an_enrolled_digest_cannot_turn_malformed_or_agent_credentials_into_a_controller() {
    let server = Server::new();
    for (name, malformed, digest) in [
        (
            "short",
            "wdd_AQ",
            "fe729bf397c30a052ef162eb2775d02002feaf759f197191ec462b603f327e33",
        ),
        (
            "trailing-bits",
            "wdd_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB",
            "d0a37fe36ef1b7bdee812b7bc8b99fdd2cbbc23d25119abbaba81ec26fcfc681",
        ),
        (
            "agent",
            "wdn_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "25928be821db08890451a479b81bcc1bd13b90b0dacdaf68f32648bad0ccb508",
        ),
    ] {
        let added = server.run_with_input(&["delegate", "add", name], digest);
        assert!(added.status.success());
        let db = open_database(&server).await.unwrap();
        assert!(matches!(
            warden_broker::delegate::authenticate(&db, malformed).await,
            Err(warden_broker::delegate::DelegateError::Unknown)
        ));
    }
}

#[test]
fn revoke_ends_the_delegate_and_is_on_record() {
    let server = Server::new();
    server.succeeds(&["delegate", "add", "phone-cards"]);
    let revoked = server.succeeds(&["delegate", "revoke", "phone-cards"]);
    assert!(text(&revoked.stderr).contains("delegate phone-cards revoked"));
    assert!(
        server.audit().contains(r#""type":"delegate_revoked""#),
        "{}",
        server.audit()
    );

    let list = text(&server.succeeds(&["delegate", "list"]).stdout);
    assert!(list.contains("\trevoked@"), "{list}");

    let twice = server.run(&["delegate", "revoke", "phone-cards"]);
    assert!(!twice.status.success());
    assert!(
        text(&twice.stderr).contains("delegate revoked"),
        "{}",
        text(&twice.stderr)
    );
    let unknown = server.run(&["delegate", "revoke", "tablet"]);
    assert!(!unknown.status.success());
    assert!(
        text(&unknown.stderr).contains("unknown delegate"),
        "{}",
        text(&unknown.stderr)
    );
    assert_eq!(server.audit().matches("delegate_revoked").count(), 1);

    // Both identities stay taken independently.
    assert!(
        !server
            .run_with_input(&["delegate", "add", "phone-cards"], OTHER)
            .status
            .success()
    );
    assert!(
        !server
            .run(&["delegate", "add", "other-controller"])
            .status
            .success()
    );
}
