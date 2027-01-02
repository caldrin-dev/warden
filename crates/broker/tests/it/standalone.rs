//! The standalone mode.

use std::fs::{self, Permissions};
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::Path;

use sqlx::{PgPool, Row as _};
use tempfile::TempDir;

use warden_broker::standalone::administrator::Administrator;

use crate::common::own_database::OwnDatabase;

#[cfg(test)]
mod administrator;
#[cfg(test)]
mod hosted;
#[cfg(test)]
mod keys;
#[cfg(test)]
mod last_look;
#[cfg(test)]
mod lease;
#[cfg(test)]
mod next_run;
#[cfg(test)]
mod others;
#[cfg(test)]
mod prepare;
#[cfg(test)]
mod serve;
#[cfg(test)]
mod start_over;
#[cfg(test)]
mod state_directory;
#[cfg(test)]
mod unconfirmed;
#[cfg(test)]
mod update;

/// The choice of a database without a helper.
const ROOT: Option<&Administrator> = Some(&Administrator::Root);

/// The arguments of `prepare-database` for `role`, without a helper.
fn prepare_args(role: &str) -> [&str; 6] {
    [
        "standalone",
        "prepare-database",
        "--service-role",
        role,
        "--administrator",
        "root",
    ]
}

/// Run `prepare-database` for `role` on `database`, with the real binary, and give its exit
/// code and all that it said.
fn run_prepare(database: &OwnDatabase, role: &str) -> (Option<i32>, String) {
    let output = database.run(&[], &prepare_args(role));
    let said = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
    (output.status.code(), said)
}

/// A directory with `mode` in which the test's server answers, there as long as the first value,
/// and its real path.
fn socket_directory(mode: u32) -> (TempDir, String) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().canonicalize().unwrap();
    put_the_server_in(&path, mode);
    let path = path.into_os_string().into_string().unwrap();
    (dir, path)
}

/// Let the test's server answer in the directory `path` too, which then gets `mode`.
fn put_the_server_in(path: &Path, mode: u32) {
    let name = ".s.PGSQL.5432";
    let server = Path::new(&std::env::var_os("PGHOST").unwrap()).join(name);
    symlink(server, path.join(name)).unwrap();
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

/// Every schema, relation, right and row of the database of `pool`, to see that nothing changed.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    [rights(pool).await, rows(pool).await].concat()
}

/// The schemas that are not the server's own.
const USERS: &str = "n.nspname <> 'information_schema' AND n.nspname NOT LIKE 'pg\\_%'";

/// What [`snapshot`] gives but the rows.
async fn rights(pool: &PgPool) -> Vec<String> {
    sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT concat_ws(' ', 'database', datacl::text) FROM pg_database \
             WHERE datname = current_database() \
         UNION ALL SELECT concat_ws(' ', 'schema', n.nspname, n.nspacl::text) \
             FROM pg_namespace n WHERE {USERS} \
         UNION ALL SELECT concat_ws(' ', 'relation', n.nspname, c.relname, c.relacl::text) \
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE {USERS} \
         ORDER BY 1"
    )))
    .fetch_all(pool)
    .await
    .unwrap()
}

/// Every row that [`snapshot`] gives.
async fn rows(pool: &PgPool) -> Vec<String> {
    let tables: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT format('%I.%I', n.nspname, c.relname) FROM pg_class c \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE c.relkind = 'r' AND {USERS} ORDER BY 1"
    )))
    .fetch_all(pool)
    .await
    .unwrap();
    // PostgreSQL quoted the names. One message reads all the tables, and each statement gives one
    // row, in their order.
    let all: Vec<String> = tables
        .iter()
        .map(|table| {
            format!(
                "SELECT coalesce(string_agg(t::text, ';' ORDER BY t::text), '') FROM {table} t;"
            )
        })
        .collect();
    let rows = sqlx::raw_sql(sqlx::AssertSqlSafe(all.concat()))
        .fetch_all(pool)
        .await
        .unwrap();
    assert_eq!(rows.len(), tables.len());
    let each = tables.iter().zip(rows).map(|(table, row)| {
        let rows: String = row.get(0);
        format!("rows of {table}: {rows}")
    });
    each.collect()
}
