//! The standalone mode.

use sqlx::PgPool;

use warden_broker::standalone::administrator::Administrator;

use crate::common::own_database::OwnDatabase;

#[cfg(test)]
mod administrator;
#[cfg(test)]
mod hosted;
#[cfg(test)]
mod last_look;
#[cfg(test)]
mod next_run;
#[cfg(test)]
mod others;
#[cfg(test)]
mod prepare;
#[cfg(test)]
mod start_over;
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

/// Every schema, relation, right and row of the database of `pool`, to see that nothing changed.
async fn snapshot(pool: &PgPool) -> Vec<String> {
    const USERS: &str = "n.nspname <> 'information_schema' AND n.nspname NOT LIKE 'pg\\_%'";
    let mut seen: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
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
    .unwrap();
    let tables: Vec<String> = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
        "SELECT format('%I.%I', n.nspname, c.relname) FROM pg_class c \
         JOIN pg_namespace n ON n.oid = c.relnamespace \
         WHERE c.relkind = 'r' AND {USERS} ORDER BY 1"
    )))
    .fetch_all(pool)
    .await
    .unwrap();
    for table in tables {
        let rows: String = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT coalesce(string_agg(t::text, ';' ORDER BY t::text), '') FROM {table} t"
        )))
        .fetch_one(pool)
        .await
        .unwrap();
        seen.push(format!("rows of {table}: {rows}"));
    }
    seen
}
