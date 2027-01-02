//! A database apart from the one that the other tests share. Each of their deployments has a
//! schema of its own there, but the policy catalog is one schema for the whole database.

use std::ffi::OsString;
use std::process::{Command, Output, Stdio};

use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use sqlx::{PgConnection, PgPool};
use warden_broker::store::standalone::RoleName;
use warden_broker::test_wait::within_hang;
use warden_broker_proto::Id;

pub(crate) struct OwnDatabase {
    name: String,
    pub(crate) pool: PgPool,
}

impl OwnDatabase {
    /// An empty one. It goes with the server of the test run.
    pub(crate) async fn new() -> Self {
        Self::made_with("").await
    }

    /// An empty one, made with `clauses` of `CREATE DATABASE` in place of what the shared one
    /// has.
    pub(crate) async fn made_with(clauses: &str) -> Self {
        // Only the template that nobody changes can be copied into another encoding.
        let clauses = if clauses.is_empty() {
            String::new()
        } else {
            format!("TEMPLATE template0 {clauses}")
        };
        let name = format!("own_{}", Id::random());
        let options = PgConnectOptions::new().ssl_mode(PgSslMode::Disable);
        let connect = async |options| {
            PgPoolOptions::new()
                .max_connections(1)
                .connect_with(options)
                .await
                .unwrap()
        };
        let shared = connect(options.clone()).await;
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "CREATE DATABASE {name} {clauses}"
        )))
        .execute(&shared)
        .await
        .unwrap();
        shared.close().await;
        let pool = connect(options.database(&name)).await;
        Self { name, pool }
    }

    /// To connect to it as `role`, or as who the other tests are.
    pub(crate) fn options(&self, role: Option<&str>) -> PgConnectOptions {
        let options = PgConnectOptions::new()
            .ssl_mode(PgSslMode::Disable)
            .database(&self.name);
        match role {
            Some(role) => options.username(role),
            None => options,
        }
    }

    /// A new role that may log in and do nothing else yet, with a name that no other test
    /// has: roles are shared by the whole server.
    pub(crate) async fn service_role(&self) -> RoleName {
        let name = format!("run_{}", Id::random());
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE ROLE {name} LOGIN")))
            .execute(&self.pool)
            .await
            .unwrap();
        name.parse().unwrap()
    }

    /// Run `sql`, which a test writes with names of its own, as who the other tests are.
    pub(crate) async fn change(&self, sql: impl Into<String>) {
        sqlx::raw_sql(sqlx::AssertSqlSafe(sql.into()))
            .execute(&self.pool)
            .await
            .unwrap();
    }

    /// Wait until the query `condition` says that it holds.
    pub(crate) async fn until(&self, condition: &str) {
        within_hang(condition, async {
            loop {
                let holds: bool = sqlx::query_scalar(sqlx::AssertSqlSafe(condition.to_owned()))
                    .fetch_one(&self.pool)
                    .await
                    .unwrap();
                if holds {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await;
    }

    /// Wait until another session waits for a lock that the one on `holder` has. Any other wait
    /// does not count: a command can wait for a session of the command before it, which still
    /// ends.
    pub(crate) async fn until_one_waits_for(&self, holder: &mut PgConnection) {
        let pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
            .fetch_one(holder)
            .await
            .unwrap();
        self.until(&format!(
            "SELECT EXISTS (SELECT FROM pg_stat_activity WHERE datname = current_database() \
                 AND backend_type = 'client backend' AND {pid} = ANY (pg_blocking_pids(pid)))"
        ))
        .await;
    }

    /// Run `warden-server` with `args` on this database as `role`, with no other setting.
    pub(crate) fn run_as(&self, role: &str, args: &[&str]) -> Output {
        run_server(
            &[],
            args,
            &[
                ("PGDATABASE", OsString::from(&self.name)),
                ("PGUSER", OsString::from(role)),
            ],
        )
    }

    /// Run `warden-server` with `args` on this database, with `settings` alone.
    pub(crate) fn run(&self, settings: &[(&str, &str)], args: &[&str]) -> Output {
        run_server(
            settings,
            args,
            &[("PGDATABASE", OsString::from(&self.name))],
        )
    }
}

/// Run `warden-server` with `args` on the shared database, but for what `other` says, with
/// `settings` alone. Its umask lets no one else read what it makes.
pub(crate) fn run_server(
    settings: &[(&str, &str)],
    args: &[&str],
    other: &[(&str, OsString)],
) -> Output {
    Command::new("/bin/sh")
        .args(["-c", "umask 077; exec \"$0\" \"$@\""])
        .arg(env!("CARGO_BIN_EXE_warden-server"))
        .args(args)
        .env_clear()
        .envs(warden_broker::testkit::postgres_env())
        .envs(std::env::var_os("LLVM_PROFILE_FILE").map(|file| ("LLVM_PROFILE_FILE", file)))
        .envs(other.iter().map(|(name, value)| (name, value)))
        .envs(settings.iter().copied())
        .stdin(Stdio::null())
        .output()
        .unwrap()
}
