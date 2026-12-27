//! A database apart from the one that the other tests share. Each of their deployments has a
//! schema of its own there, but the policy catalog is one schema for the whole database.

use std::ffi::OsString;
use std::process::{Command, Output, Stdio};

use sqlx::PgPool;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions, PgSslMode};
use warden_broker_proto::Id;

pub(crate) struct OwnDatabase {
    name: String,
    pub(crate) pool: PgPool,
}

impl OwnDatabase {
    /// An empty one. It goes with the server of the test run.
    pub(crate) async fn new() -> Self {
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
        sqlx::query(sqlx::AssertSqlSafe(format!("CREATE DATABASE {name}")))
            .execute(&shared)
            .await
            .unwrap();
        shared.close().await;
        let pool = connect(options.database(&name)).await;
        Self { name, pool }
    }

    pub(crate) async fn change(&self, sql: &'static str) {
        sqlx::raw_sql(sql).execute(&self.pool).await.unwrap();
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
