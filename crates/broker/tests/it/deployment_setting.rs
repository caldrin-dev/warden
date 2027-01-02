//! `WARDEN_DEPLOYMENT` ties a server to one database, and that database holds the audience
//! and the catalog it was approved for. No file does.

use std::net::TcpListener;
use std::process::{Command, Output, Stdio};

use sqlx::PgPool;
use sqlx::postgres::PgConnectOptions;

use crate::common::pinned_deployment::Deployment;
use crate::local_backend_support::Files;

/// What a server that got past every check of its database says here: its port is taken.
const REACHED_THE_PORT: &str = "binding the agent API";

const REVISION: &str = "e682e5223ea2742426dea11f6e19522476d2140e19cdcce14c8caaf30dc559da";

const MISSING: &str = "missing required environment variable WARDEN_DEPLOYMENT";

/// The settings of an earlier version.
const OLD: [&str; 4] = [
    "WARDEN_DB_PATH",
    "WARDEN_AUDIT_PATH",
    "WARDEN_AUDIENCE_PATH",
    "WARDEN_RELAY_HOST_KEY_PATH",
];

fn command(args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_warden-server"));
    command
        .args(args)
        .env_clear()
        .envs(warden_broker::testkit::postgres_env())
        // Only `cargo llvm-cov` sets this: without it, this process reports no coverage.
        .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|file| ("LLVM_PROFILE_FILE", file)))
        .stdin(Stdio::null());
    command
}

/// What `output` printed on both streams.
fn said(output: &Output) -> String {
    [&output.stdout, &output.stderr]
        .map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        .concat()
}

/// What `init-database` made.
struct Database {
    schema: String,
    id: String,
    pool: PgPool,
}

impl Database {
    async fn new() -> Self {
        let output = command(&["init-database"]).output().unwrap();
        assert!(output.status.success(), "{}", said(&output));
        let printed = String::from_utf8(output.stdout).unwrap();
        let (schema, id) = printed
            .strip_prefix("WARDEN_DEPLOYMENT=")
            .and_then(|setting| setting.strip_suffix('\n'))
            .and_then(|setting| setting.split_once(':'))
            .unwrap_or_else(|| panic!("not the setting: {printed:?}"));
        Self {
            schema: schema.to_owned(),
            id: id.to_owned(),
            pool: PgPool::connect_with(PgConnectOptions::new()).await.unwrap(),
        }
    }

    fn setting(&self) -> String {
        format!("{}:{}", self.schema, self.id)
    }

    /// Run `sql`, in which `$SCHEMA` is this database's.
    async fn change(&self, sql: &str) {
        let sql = sql.replace("$SCHEMA", &self.schema);
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql))
            .execute(&self.pool)
            .await
            .unwrap();
    }

    /// The audience and the catalog stored.
    async fn identity(&self) -> (Option<String>, Option<String>) {
        let sql = format!(
            "SELECT audience, catalog FROM {}.broker_identity",
            self.schema
        );
        sqlx::query_as(sqlx::AssertSqlSafe(sql))
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }
}

/// `warden-server` with the local backend, whose API port is taken, so that a server that
/// starts stops too.
struct Local {
    files: Files,
    taken: TcpListener,
}

impl Local {
    fn new() -> Self {
        let files = Files::new();
        files.policy("");
        Self {
            files,
            taken: TcpListener::bind("127.0.0.1:0").unwrap(),
        }
    }

    fn command(&self, args: &[&str], setting: &str) -> Command {
        let mut command = command(args);
        command
            .env("WARDEN_DEPLOYMENT", setting)
            .env("WARDEN_PUBLIC_URL", "https://warden.example.ts.net")
            .env("WARDEN_OWNER_LOGIN", "owner@example.com")
            .env("WARDEN_SECRET_BACKEND", "local")
            .env("WARDEN_LOCAL_POLICY_FILE", &self.files.settings.policy_file)
            .env("WARDEN_LOCAL_SECRETS_DIR", &self.files.settings.secrets_dir)
            .env("WARDEN_NOTIFY", "ntfy")
            .env("WARDEN_NOTIFY_NTFY_URL", "https://ntfy.invalid/warden")
            .env(
                "WARDEN_API_LISTEN",
                self.taken.local_addr().unwrap().to_string(),
            );
        command
    }

    fn serve(&self, setting: &str) -> String {
        let output = self.command(&["serve"], setting).output().unwrap();
        assert!(!output.status.success());
        said(&output)
    }
}

#[tokio::test]
async fn init_database_prints_the_setting_and_stores_a_random_audience() {
    let (one, other) = (Database::new().await, Database::new().await);
    for database in [&one, &other] {
        assert_eq!(database.schema, format!("warden_{}", database.id));
        let (audience, catalog) = database.identity().await;
        assert_eq!(audience.unwrap().len(), 32);
        assert_eq!(catalog, None);
    }
    assert_ne!(one.id, other.id);
    assert_ne!(one.identity().await.0, other.identity().await.0);
}

#[tokio::test]
async fn the_first_start_pins_the_catalog_and_a_later_one_refuses_another() {
    let database = Database::new().await;
    let server = Local::new();
    let (audience, _) = database.identity().await;
    let first = server.serve(&database.setting());
    assert!(first.contains(REACHED_THE_PORT), "{first}");
    let pinned = (audience, Some("local".to_owned()));
    assert_eq!(database.identity().await, pinned);
    let again = server.serve(&database.setting());
    assert!(again.contains(REACHED_THE_PORT), "{again}");

    let other = server
        .command(&["serve"], &database.setting())
        .env_remove("WARDEN_LOCAL_POLICY_FILE")
        .env_remove("WARDEN_LOCAL_SECRETS_DIR")
        .env("WARDEN_SECRET_BACKEND", "1password")
        .env("WARDEN_OP_CONNECT_URL", "http://127.0.0.1:9")
        .env("WARDEN_OP_CONNECT_TOKEN", "unused")
        .env("WARDEN_CATALOG_REVISION", REVISION)
        .output()
        .unwrap();
    assert!(!other.status.success());
    let other = said(&other);
    assert!(other.contains("approved for another catalog"), "{other}");
    assert_eq!(database.identity().await, pinned);
}

/// An installation that an earlier version made and never started has none, and signed
/// agents pin it, so warden does not make one up.
#[tokio::test]
async fn a_database_without_an_audience_is_refused_and_gets_none() {
    let database = Database::new().await;
    database
        .change("UPDATE $SCHEMA.broker_identity SET audience=NULL")
        .await;
    let server = Local::new();
    let refused = server.serve(&database.setting());
    let doctor = server
        .command(&["doctor"], &database.setting())
        .output()
        .unwrap();
    for said in [refused, said(&doctor)] {
        assert!(said.contains("has no audience"), "{said}");
        // Most never set the variable, so their file is where it was by default.
        assert!(said.contains("/data/audience"), "{said}");
    }
    assert_eq!(database.identity().await, (None, None));
}

/// Only an edit by hand past the table's own check can leave one.
#[tokio::test]
async fn an_audience_that_is_not_one_is_refused_and_stays() {
    let database = Database::new().await;
    database
        .change(
            "ALTER TABLE $SCHEMA.broker_identity DROP CONSTRAINT broker_identity_audience_check;
             UPDATE $SCHEMA.broker_identity SET audience='not one'",
        )
        .await;
    let server = Local::new();
    let refused = server.serve(&database.setting());
    let doctor = server
        .command(&["doctor"], &database.setting())
        .output()
        .unwrap();
    for said in [refused, said(&doctor)] {
        assert!(
            said.contains("the audience in the database is not one"),
            "{said}"
        );
    }
    assert_eq!(
        database.identity().await,
        (Some("not one".to_owned()), None)
    );
}

#[tokio::test]
async fn a_setting_that_is_not_a_deployment_is_refused_and_says_what_to_do() {
    let database = Database::new().await;
    let server = Local::new();
    let id = &database.id;
    for (setting, reason) in [
        (database.schema.clone(), "must be <schema>:<id>"),
        (
            format!("{}:{id}0", database.schema),
            "must be <schema>:<id>",
        ),
        (format!("warden_{}:{id}", "0".repeat(32)), "names a schema"),
        (format!("public:{id}"), "names a schema"),
    ] {
        for args in [&["agent", "list"][..], &["serve"], &["doctor"]] {
            let output = server.command(args, &setting).output().unwrap();
            let said = said(&output);
            assert_eq!(output.status.code(), Some(1), "{setting} {args:?}: {said}");
            assert!(
                said.contains("WARDEN_DEPLOYMENT"),
                "{setting} {args:?}: {said}"
            );
            assert!(said.contains(reason), "{setting} {args:?}: {said}");
            assert!(said.contains("init-database"), "{setting} {args:?}: {said}");
        }
    }
}

/// Such as another broker's database at the same address.
#[tokio::test]
async fn a_database_with_another_identity_is_refused() {
    let database = Database::new().await;
    let server = Local::new();
    database
        .change("UPDATE $SCHEMA.broker_identity SET deployment=repeat('0',32)")
        .await;
    for args in [&["agent", "list"][..], &["serve"], &["doctor"]] {
        let output = server.command(args, &database.setting()).output().unwrap();
        let said = said(&output);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {said}");
        assert!(
            said.contains("belongs to another deployment"),
            "{args:?}: {said}"
        );
        assert!(said.contains("PGHOST"), "{args:?}: {said}");
    }
}

/// At once, and not only when the pool gives up.
#[tokio::test]
async fn a_database_without_the_deployment_is_named_by_a_command() {
    let database = Database::new().await;
    database.change("DROP SCHEMA $SCHEMA CASCADE").await;
    let output = Local::new()
        .command(&["agent", "list"], &database.setting())
        .output()
        .unwrap();
    let said = said(&output);
    assert_eq!(output.status.code(), Some(1), "{said}");
    assert!(said.contains(&database.setting()), "{said}");
    assert!(said.contains("PGHOST"), "{said}");
}

/// Ignoring one could hide a move to the database that was not finished.
#[tokio::test]
async fn a_setting_of_an_earlier_version_stops_the_server_and_doctor() {
    let database = Database::new().await;
    let server = Local::new();
    for (old, replacement) in [
        ("WARDEN_DB_PATH", "WARDEN_DEPLOYMENT"),
        ("WARDEN_AUDIT_PATH", "warden-server audit import"),
        ("WARDEN_AUDIENCE_PATH", "broker_identity.audience"),
        ("WARDEN_RELAY_HOST_KEY_PATH", "WARDEN_RELAY_HOST_KEY_FILE"),
    ] {
        for command in ["serve", "doctor"] {
            let output = server
                .command(&[command], &database.setting())
                .env(old, "/data/old")
                .output()
                .unwrap();
            let said = said(&output);
            assert_eq!(output.status.code(), Some(1), "{command} {old}: {said}");
            assert!(said.contains(old), "{command} {old}: {said}");
            assert!(said.contains(replacement), "{command} {old}: {said}");
        }
    }
    assert_eq!(database.identity().await.1, None, "a server started");
}

/// Revoking access is one of them, and no setting that is left over may prevent it.
#[tokio::test]
async fn a_setting_of_an_earlier_version_does_not_stop_a_command() {
    let database = Database::new().await;
    let output = Local::new()
        .command(&["agent", "list"], &database.setting())
        .envs(OLD.map(|old| (old, "/data/old")))
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", said(&output));
}

/// Whoever upgrades sees what the new setting is, from a command that reads no other one.
#[test]
fn a_missing_setting_names_what_it_replaces() {
    for blank in [None, Some(""), Some(" \n")] {
        let output = command(&["agent", "list"])
            .env("WARDEN_DB_PATH", "/data/warden.marker")
            .envs(blank.map(|blank| ("WARDEN_DEPLOYMENT", blank)))
            .output()
            .unwrap();
        let said = said(&output);
        assert_eq!(output.status.code(), Some(1), "{blank:?}: {said}");
        assert!(said.contains(MISSING), "{blank:?}: {said}");
        assert!(said.contains("WARDEN_DB_PATH"), "{blank:?}: {said}");
    }
}

/// Compose passes a variable that is unset on the host as a blank one.
#[test]
fn the_server_and_doctor_take_a_blank_setting_for_a_missing_one() {
    let server = Local::new();
    for command in ["serve", "doctor"] {
        for blank in [None, Some(""), Some(" \n")] {
            let output = server
                .command(&[command], blank.unwrap_or_default())
                .env_remove("WARDEN_DEPLOYMENT")
                .envs(blank.map(|blank| ("WARDEN_DEPLOYMENT", blank)))
                .output()
                .unwrap();
            let said = said(&output);
            assert_eq!(output.status.code(), Some(1), "{command} {blank:?}: {said}");
            assert!(said.contains(MISSING), "{command} {blank:?}: {said}");
        }
    }
}

/// `stage-catalog` with only the settings of Connect, which does not answer. The test
/// cluster has a catalog, whose revision is [`REVISION`].
fn stage_catalog(args: &[&str]) -> Command {
    let mut command = command(&["stage-catalog"]);
    command
        .args(args)
        .env("WARDEN_OP_CONNECT_URL", "http://127.0.0.1:9")
        .env("WARDEN_OP_CONNECT_TOKEN", "unused");
    command
}

/// What `stage-catalog` says here once it asked the database what it had to, for each way to
/// call it that needs no deployment.
const FIRST_CATALOG: [(&[&str], &str); 3] = [
    (&["--verify", REVISION], "catalog credentials unavailable"),
    (&[], "source policy validation failed"),
    (&["--commit"], "source policy validation failed"),
];

/// Both ways to install make the catalog first. The SQLite import wants its revision, and
/// only then prints the deployment, while the old settings are still there.
#[test]
fn a_first_catalog_needs_no_deployment() {
    for (args, reached) in FIRST_CATALOG {
        for blank in [None, Some(" ")] {
            let output = stage_catalog(args)
                .envs(OLD.map(|old| (old, "/data/old")))
                .envs(blank.map(|blank| ("WARDEN_DEPLOYMENT", blank)))
                .output()
                .unwrap();
            let said = said(&output);
            assert!(said.contains(reached), "{args:?} {blank:?}: {said}");
        }
    }
}

#[tokio::test]
async fn a_catalog_is_not_staged_or_verified_beside_another_deployment() {
    let database = Database::new().await;
    let named = database.setting();
    for (args, reached) in FIRST_CATALOG {
        let output = stage_catalog(args)
            .env("WARDEN_DEPLOYMENT", &named)
            .output()
            .unwrap();
        let said = said(&output);
        assert!(said.contains(reached), "{args:?}: {said}");
        assert!(!said.contains("note:"), "{args:?}: {said}");
    }
    database
        .change("UPDATE $SCHEMA.broker_identity SET deployment=repeat('0',32)")
        .await;
    let first = FIRST_CATALOG.map(|(args, _)| args);
    let from: [&[&str]; 3] = [
        &["--from", "missing.json", "--commit"],
        &["--from", "missing.json", "--replace", REVISION],
        &["--from", "missing.json", "--extend", REVISION],
    ];
    for args in first.into_iter().chain(from) {
        let output = stage_catalog(args)
            .env("WARDEN_DEPLOYMENT", &named)
            .output()
            .unwrap();
        let said = said(&output);
        assert_eq!(output.status.code(), Some(1), "{args:?}: {said}");
        assert!(
            said.contains("belongs to another deployment"),
            "{args:?}: {said}"
        );
    }
}

/// One session for the state and one for the catalog. Otherwise a login with room for just
/// these waits for a third until the command gives up.
#[tokio::test(flavor = "multi_thread")]
async fn a_catalog_and_its_deployment_take_one_session_each() {
    let mut deployment = Deployment::with(&[]).await;
    deployment.give_to_an_owner().await;
    deployment.limit_the_owner(2).await;
    let output = deployment.run(&["stage-catalog", "--verify", &deployment.pin]);
    let said = said(&output);
    assert!(output.status.success(), "{said}");
}

/// The value may be known before the schema is there, as when both are restored.
#[tokio::test]
async fn a_first_catalog_says_that_the_deployment_is_not_there_yet() {
    let database = Database::new().await;
    database.change("DROP SCHEMA $SCHEMA CASCADE").await;
    let named = database.setting();
    for (args, reached) in FIRST_CATALOG {
        let output = stage_catalog(args)
            .env("WARDEN_DEPLOYMENT", &named)
            .output()
            .unwrap();
        let said = said(&output);
        assert!(said.contains(reached), "{args:?}: {said}");
        assert!(said.contains("note:"), "{args:?}: {said}");
        assert!(said.contains(&named), "{args:?}: {said}");
    }
    // A change of the catalog of a deployment needs that deployment.
    for (deployment, reason) in [(&*named, "has no deployment"), ("", MISSING)] {
        let output = stage_catalog(&["--from", "missing.json", "--replace", REVISION])
            .env("WARDEN_DEPLOYMENT", deployment)
            .output()
            .unwrap();
        let said = said(&output);
        assert_eq!(output.status.code(), Some(1), "{said}");
        assert!(said.contains(reason), "{said}");
    }
}
