//! A database of the standalone mode. The schema `warden_standalone` marks it, and says which
//! of its deployments is in use.

use std::fmt;
use std::str::FromStr;

use anyhow::{Context as _, Result, bail, ensure};
use sqlx::{ConnectOptions as _, Connection as _, PgConnection};
use warden_broker_proto::Id;

use self::next_run::SaysAll;
use super::{Deployment, HAS_IDENTITY, STATE_VERSION, connection_options};
use crate::standalone::administrator::Administrator;

pub(crate) mod directory;
pub(crate) mod next_run;
pub mod prepare;
pub mod start_over;

/// The version of the schema `warden_standalone`.
const LAYOUT_VERSION: i32 = 1;

/// Why a database that says it is of this mode is refused for what is not there.
const LACKS: &str =
    "it lacks a table of the schema warden_standalone, or the schema warden_catalog";

/// PostgreSQL's code for a column that is not there.
const NO_SUCH_COLUMN: &str = "42703";

/// A role's name that needs no quoting: `^[a-z_][a-z0-9_]{0,62}$`.
#[derive(Debug, Clone)]
pub struct RoleName(String);

impl FromStr for RoleName {
    type Err = &'static str;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        let starts = |byte: u8| byte.is_ascii_lowercase() || byte == b'_';
        let goes_on = |byte: u8| starts(byte) || byte.is_ascii_digit();
        let is_plain = name.len() <= 63
            && name.bytes().next().is_some_and(starts)
            && name.bytes().all(goes_on);
        if is_plain {
            Ok(Self(name.to_owned()))
        } else {
            Err(
                "a role's name here is up to 63 lower-case letters, digits and underscores, \
                 and does not start with a digit",
            )
        }
    }
}

impl fmt::Display for RoleName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// What is in the database.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// Nothing of warden's and no table of anybody's.
    NotPrepared,
    /// Not a database of this mode, or a damaged one. The text is for the log.
    Refused(&'static str),
    /// A database of this mode and of this program's version.
    Current(Deployment),
    /// A database of this mode that an earlier program made: [`prepare`](prepare::prepare)
    /// updates it.
    Older(Deployment),
    /// A database of this mode that a later program made. Nothing opens it with this program,
    /// so there is no deployment to give.
    Newer,
}

/// Look at what is in the database, on a connection of its own that can change nothing and is
/// closed again. It names every table with its schema, and never goes through `connect`, which
/// shows no table of a version that it does not know.
///
/// # Errors
/// The database cannot be reached or read.
pub async fn look() -> Result<Found> {
    let mut conn = connection_options().await?.connect().await?;
    let found = look_on(&mut conn).await?;
    conn.close().await?;
    Ok(found)
}

/// [`look`], on `conn`, whose settings it leaves as they were.
pub(crate) async fn look_on(conn: &mut PgConnection) -> Result<Found> {
    let mut tx = conn
        .begin_with("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY")
        .await?;
    search_no_schema_of_users(&mut tx).await?;
    let found = found(&mut tx, STATE_VERSION).await?;
    tx.rollback().await?;
    Ok(found)
}

/// Until the transaction on `conn` ends, or it says otherwise, a name without a schema is
/// PostgreSQL's own: a function or operator that a role left in `public`, or in a schema of
/// warden's, is not found, whatever types it takes.
async fn search_no_schema_of_users(conn: &mut PgConnection) -> Result<(), sqlx::Error> {
    sqlx::raw_sql("SET LOCAL search_path = pg_catalog, pg_temp")
        .execute(conn)
        .await?;
    Ok(())
}

/// Whether the database that `conn` is on was prepared for this mode: whether the schema
/// `warden_standalone` exists. The one question that both modes ask. Any role may.
pub(crate) async fn is_standalone(conn: &mut PgConnection) -> Result<bool, sqlx::Error> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM pg_catalog.pg_namespace WHERE nspname = 'warden_standalone')",
    )
    .fetch_one(conn)
    .await
}

/// [`look`], on `conn`, for a program whose state version is `current`.
async fn found(conn: &mut PgConnection, current: i64) -> Result<Found, sqlx::Error> {
    if !is_standalone(&mut *conn).await? {
        let is_used: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT FROM pg_catalog.pg_namespace \
                 WHERE nspname = 'warden' OR nspname LIKE 'warden\\_%') \
             OR EXISTS (SELECT FROM pg_catalog.pg_class c \
                 JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
                 WHERE n.nspname <> 'information_schema' AND n.nspname NOT LIKE 'pg\\_%' \
                     AND c.relkind IN ('r', 'p', 'v', 'm', 'f', 'S'))",
        )
        .fetch_one(conn)
        .await?;
        return Ok(if is_used {
            Found::Refused("it holds schemas or tables, and was not prepared for this mode")
        } else {
            Found::NotPrepared
        });
    }
    let has_layout: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT FROM pg_catalog.pg_class c \
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = 'warden_standalone' AND c.relname = 'layout' AND c.relkind = 'r')",
    )
    .fetch_one(&mut *conn)
    .await?;
    if !has_layout {
        return Ok(Found::Refused(LACKS));
    }
    let layouts: Vec<(i32, i32)> =
        sqlx::query_as("SELECT version, catalog FROM warden_standalone.layout")
            .fetch_all(&mut *conn)
            .await?;
    let [(layout, catalog_files)] = layouts[..] else {
        return Ok(Found::Refused("it does not say what its layout is"));
    };
    // Before anything else is looked at: a later program may keep it another way.
    if layout > LAYOUT_VERSION || catalog_files > prepare::CATALOG_COUNT {
        return Ok(Found::Newer);
    }
    let has_the_rest: bool = sqlx::query_scalar(
        "SELECT count(*) = 2 AND EXISTS (SELECT FROM pg_catalog.pg_namespace \
             WHERE nspname = 'warden_catalog') \
         FROM pg_catalog.pg_class c \
         JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace \
         WHERE n.nspname = 'warden_standalone' \
             AND c.relname IN ('deployments', 'service_keys') AND c.relkind = 'r'",
    )
    .fetch_one(&mut *conn)
    .await?;
    if !has_the_rest {
        return Ok(Found::Refused(LACKS));
    }
    // The first file makes the catalog's schema, so a database of this mode has it.
    if layout != LAYOUT_VERSION || catalog_files < 1 {
        return Ok(Found::Refused(
            "its layout is not one that a version of warden made",
        ));
    }
    let in_use: Vec<String> = sqlx::query_scalar(
        "SELECT id FROM warden_standalone.deployments WHERE started_over_at IS NULL",
    )
    .fetch_all(&mut *conn)
    .await?;
    let [id] = in_use.as_slice() else {
        return Ok(Found::Refused("it does not have one deployment in use"));
    };
    let Ok(id) = Id::try_from(id.clone()) else {
        return Ok(Found::Refused("the ID of its deployment is not one"));
    };
    let deployment = Deployment::standalone(id);
    let has_state: bool = sqlx::query_scalar(HAS_IDENTITY)
        .bind(deployment.schema())
        .fetch_one(&mut *conn)
        .await?;
    if !has_state {
        return Ok(Found::Refused("the schema of its deployment is not there"));
    }
    // The schema's name is a fixed prefix and an ID, so it needs no quoting.
    let identities: Vec<(i64, String)> = sqlx::query_as(sqlx::AssertSqlSafe(format!(
        "SELECT version, deployment FROM {}.broker_identity",
        deployment.schema()
    )))
    .fetch_all(conn)
    .await?;
    Ok(match identities.as_slice() {
        [(version, stored)] if stored == deployment.id().as_str() && *version >= 1 => {
            if *version > current {
                Found::Newer
            } else if *version < current || catalog_files < prepare::CATALOG_COUNT {
                Found::Older(deployment)
            } else {
                Found::Current(deployment)
            }
        }
        _ => Found::Refused(
            "the schema of its deployment holds another one, or no version of warden's",
        ),
    })
}

/// Who may start over and link a first phone, as stored when the database was prepared. To read
/// the table can run code of its owner, so this comes after a check that it is nobody else's. It
/// names the table with its schema, so the search path need not have it.
async fn administrator(conn: &mut PgConnection) -> Result<Administrator> {
    readable_administrator(conn).await?.context(
        "the database does not say who its administrator is, or what it says is damaged: \
         restore it from a backup",
    )
}

/// What [`administrator`] gives, or none where that is not there once or is damaged.
async fn readable_administrator(conn: &mut PgConnection) -> Result<Option<Administrator>> {
    let read = sqlx::query_scalar("SELECT administrator FROM warden_standalone.layout")
        .fetch_all(conn)
        .await;
    let stored: Vec<String> = match read {
        Err(sqlx::Error::Database(error)) if error.code().as_deref() == Some(NO_SUCH_COLUMN) => {
            bail!(SaysAll(
                "an earlier build of warden, which was never released, made this database without \
                 asking who its administrator is: make a new database, then prepare that with \
                 `warden-server standalone prepare-database --administrator`"
            ))
        }
        read => read?,
    };
    Ok(match stored.as_slice() {
        [one] => one.parse().ok(),
        _ => None,
    })
}

/// The stored administrator is another than the one that the command found first. No command
/// changes it, so another role did, and what is stored may ask for less than the owner chose.
/// So this names no command that would go on with it.
#[derive(Debug, thiserror::Error)]
#[error(
    "the stored administrator changed while this ran. No command of warden's does that, so another \
     role wrote to the table warden_standalone.layout, and nothing may rely on who is stored there \
     now. Restore the database from a backup, or make a new database and prepare that with the \
     administrator that you intend"
)]
struct AdministratorChanged;

/// That the stored administrator is still `seen`. The transaction that takes the rights of the
/// service's role reads it first, and until that is committed the role can change it with a right
/// that was given by hand. So this is called once that is committed, and by the last look.
async fn check_same_administrator(conn: &mut PgConnection, seen: &Administrator) -> Result<()> {
    ensure!(
        readable_administrator(conn).await?.as_ref() == Some(seen),
        AdministratorChanged
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::RoleName;

    #[test]
    fn a_role_name_that_needs_quoting_is_refused() {
        for name in ["", "Warden", "a b", "a;b", "a\"b", "1a", &"a".repeat(64)] {
            assert!(name.parse::<RoleName>().is_err(), "{name}");
        }
        for name in ["warden_service", "_warden", &"a".repeat(63)] {
            assert_eq!(name.parse::<RoleName>().unwrap().to_string(), name);
        }
    }
}
