//! What the other roles of the server have in the database: what they own, the rights to add to
//! warden's schemas, their sessions and their transactions. An update and a start-over write as
//! the owner of the database, and nothing of theirs may run then.
//!
//! Code runs as the owner if a statement finds it by its name, or if it is attached to a table
//! that the statement uses. The first needs an object that such a role owns. So does the second,
//! but for a trigger, which has no owner. Nothing can be added once no role holds a right to,
//! and no session or transaction is left that began with one.
//!
//! The superusers are not among these roles: nothing holds against them.

use std::time::Duration;

use anyhow::{Result, bail, ensure};
use sqlx::PgConnection;
use tokio::time::Instant;

use super::super::next_run::InDoubt;
use crate::limit::Limit;

/// How long the sessions of other roles, or their transactions, get to end: those of a service
/// that was just stopped are about to.
pub(crate) static SESSIONS_END_MS: Limit = Limit::new(10_000);

/// How often their end is looked for.
pub(crate) static LOOK_MS: Limit = Limit::new(50);

/// What to do about an object that another role could have made. Never to keep it under another
/// owner: its code would then run as that owner.
const NOT_MADE: &str = "Warden does not run or take over what it did not make: remove that. \
    Where it is or replaced something of warden's own, restore the \
    database from a backup instead";

/// What another role owns in the database, with `$1`, or only in schemas that are named as
/// warden's. The server records the owner of every kind of object in one place. Large objects
/// and default rights hold no code, and any role that may connect can make them.
const OWNED: &str =
    "SELECT format('the %s %s, which the role %I owns', i.type, i.identity, r.rolname)
FROM pg_catalog.pg_shdepend s JOIN pg_catalog.pg_roles r ON r.oid = s.refobjid,
    pg_identify_object(s.classid, s.objid, s.objsubid) i
WHERE s.dbid = (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())
    AND s.refclassid = 'pg_catalog.pg_authid'::regclass AND s.deptype = 'o'
    AND s.classid <> 'pg_catalog.pg_largeobject'::regclass
    AND s.classid <> 'pg_catalog.pg_default_acl'::regclass
    AND r.rolname <> current_user AND NOT r.rolsuper
    AND ($1 OR coalesce(i.schema, i.name) LIKE 'warden%')
ORDER BY 1";

/// That no other role owns anything in warden's schemas, which are about to be read: to read a
/// view or a table of such a role's can run its code.
pub(in crate::store::standalone) async fn check_warden_is_the_owners(
    conn: &mut PgConnection,
) -> Result<()> {
    let owned = named(conn, OWNED, false).await?;
    ensure!(
        owned.is_empty(),
        InDoubt(format!(
            "what warden keeps must belong to the owner of the database, and there is {}. \
             {NOT_MADE}",
            owned.join(", ")
        ))
    );
    Ok(())
}

async fn named(
    conn: &mut PgConnection,
    query: &'static str,
    everywhere: bool,
) -> Result<Vec<String>, sqlx::Error> {
    sqlx::query_scalar(query)
        .bind(everywhere)
        .fetch_all(conn)
        .await
}

/// The triggers that warden's own files make, as the server writes them, in the schema `warden`.
/// A migration that makes another one, or changes one, adds it here. Nothing else says who made
/// a trigger, and its condition can hold any expression.
const TRIGGERS: [&str; 3] = [
    "CREATE TRIGGER automatic_agent_key_changed AFTER UPDATE OF key_hash, key_fingerprint \
     ON warden.agents FOR EACH ROW WHEN (((old.key_hash IS DISTINCT FROM new.key_hash) OR \
     (old.key_fingerprint IS DISTINCT FROM new.key_fingerprint))) \
     EXECUTE FUNCTION warden.invalidate_agent_rules()",
    "CREATE TRIGGER history_repository_on_request AFTER INSERT ON warden.requests \
     FOR EACH ROW EXECUTE FUNCTION warden.remember_repositories()",
    "CREATE TRIGGER immutable_device BEFORE UPDATE OF name, key_hash, auth_kind \
     ON warden.agents FOR EACH ROW WHEN (((old.key_hash = ('device:'::text || old.name)) OR \
     (new.key_hash = ('device:'::text || new.name)))) \
     EXECUTE FUNCTION warden.refuse_device_change()",
];

/// The triggers on the tables of the schemas `$1` that are not among `$2`.
const OTHER_TRIGGERS: &str =
    "SELECT format('the trigger %s, which is not one that warden makes', i.identity)
FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace,
    pg_identify_object('pg_catalog.pg_trigger'::regclass, t.oid, 0) i
WHERE n.nspname = ANY($1) AND NOT t.tgisinternal AND pg_get_triggerdef(t.oid) <> ALL($2)
ORDER BY 1";

/// That the database holds no code that another role could have made: nothing that such a role
/// owns, in any schema, and no trigger on a table of `schemas` but warden's own. The first of
/// `schemas` is that of the state.
pub(super) async fn check_code(conn: &mut PgConnection, schemas: &[&str; 3]) -> Result<()> {
    let mut found = named(&mut *conn, OWNED, true).await?;
    let own = TRIGGERS.map(|made| made.replace(" warden.", &format!(" {}.", schemas[0])));
    let triggers: Vec<String> = sqlx::query_scalar(OTHER_TRIGGERS)
        .bind(&schemas[..])
        .bind(&own[..])
        .fetch_all(conn)
        .await?;
    found.extend(triggers);
    ensure!(
        found.is_empty(),
        InDoubt(format!(
            "this command could run the code of another role as the owner of the database: there \
             is {}. {NOT_MADE}",
            found.join(", ")
        ))
    );
    Ok(())
}

/// The rights of other roles, or of PUBLIC, to add something to the schemas `$1`: an object, a
/// trigger on a table, or a foreign key to one. And any right there that they may pass on.
const RIGHTS_TO_ADD: &str = "WITH rights(what, acl) AS (
    SELECT format('the schema %I', nspname), nspacl FROM pg_catalog.pg_namespace
        WHERE nspname = ANY($1)
    UNION ALL
    SELECT format('%I.%I', n.nspname, c.relname), c.relacl
        FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = ANY($1)
    UNION ALL
    SELECT format('%I.%I', n.nspname, c.relname), a.attacl
        FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = ANY($1) AND NOT a.attisdropped
)
SELECT DISTINCT format('%s on %s, which %s holds', a.privilege_type, p.what,
    CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE format('the role %I', r.rolname) END)
FROM rights p, aclexplode(p.acl) a LEFT JOIN pg_catalog.pg_roles r ON r.oid = a.grantee
WHERE (a.privilege_type IN ('CREATE', 'TRIGGER', 'REFERENCES') OR a.is_grantable)
    AND (r.oid IS NULL OR r.rolname <> current_user AND NOT r.rolsuper)
ORDER BY 1";

/// That no other role may add anything to `schemas`, or pass on a right there.
pub(super) async fn check_rights_to_add(
    conn: &mut PgConnection,
    schemas: &[&str; 3],
) -> Result<()> {
    let held: Vec<String> = sqlx::query_scalar(RIGHTS_TO_ADD)
        .bind(&schemas[..])
        .fetch_all(conn)
        .await?;
    ensure!(
        held.is_empty(),
        InDoubt(format!(
            "another role could add code that this command runs as the owner of the database, or \
             pass on a right, with {}. Take that back as who granted it",
            held.join(", ")
        ))
    );
    Ok(())
}

/// A session on the database of a role that is no superuser, but for this one.
struct Session {
    what: String,
    /// It is not the owner's, or not known to be.
    is_anothers: bool,
    /// The transaction that it is in, by a name that no later one gets.
    transaction: Option<String>,
}

/// A session checks its right to connect under a lock on the database, which it gives back once
/// it is listed. Any user sees the locks.
const STARTING: &str = "SELECT format('a session that starts (process %s)', l.pid)
FROM pg_catalog.pg_locks l
WHERE l.locktype = 'object' AND l.classid = 'pg_catalog.pg_database'::regclass
    AND l.objid = (SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database())
    AND l.pid <> pg_backend_pid()";

/// Any user sees whose each session is, and its locks. Each transaction holds one on its own
/// number.
const LISTED: &str = "SELECT format('a session of the role %s (process %s)',
        coalesce(quote_ident(r.rolname), 'with the number ' || a.usesysid), a.pid),
    r.rolname IS DISTINCT FROM current_user, l.virtualxid
FROM pg_catalog.pg_stat_activity a LEFT JOIN pg_catalog.pg_roles r ON r.oid = a.usesysid
    LEFT JOIN pg_catalog.pg_locks l ON l.pid = a.pid AND l.locktype = 'virtualxid'
        AND l.virtualxid = l.virtualtransaction
WHERE a.datname = current_database() AND a.usesysid IS NOT NULL AND a.pid <> pg_backend_pid()
    AND (r.oid IS NULL OR NOT r.rolsuper)";

/// The prepared transactions of every role that is no superuser, the owner too. They are in no
/// session, and can be committed at any time. Any user sees them.
const PREPARED: &str = "SELECT format('the prepared transaction %L of the role %I', p.gid, p.owner)
FROM pg_catalog.pg_prepared_xacts p LEFT JOIN pg_catalog.pg_roles r ON r.rolname = p.owner
WHERE p.database = current_database() AND (r.oid IS NULL OR NOT r.rolsuper)";

async fn sessions(conn: &mut PgConnection) -> Result<Vec<Session>, sqlx::Error> {
    // First, so that a session that starts is in one or the other.
    let starting: Vec<String> = sqlx::query_scalar(STARTING).fetch_all(&mut *conn).await?;
    // Otherwise the list stays as it was first read until the transaction ends.
    sqlx::query("SELECT pg_stat_clear_snapshot()")
        .execute(&mut *conn)
        .await?;
    let listed: Vec<(String, bool, Option<String>)> =
        sqlx::query_as(LISTED).fetch_all(conn).await?;
    let starting = starting.into_iter().map(|what| (what, true, None));
    Ok(starting
        .chain(listed)
        .map(|(what, is_anothers, transaction)| Session {
            what,
            is_anothers,
            transaction,
        })
        .collect())
}

/// Wait until no other role has a session on the database, and nobody a prepared transaction.
/// The owner of the database may not end another role's session.
pub(super) async fn wait_for_sessions(conn: &mut PgConnection) -> Result<()> {
    wait(conn, Instant::now(), |session| session.is_anothers).await
}

/// Wait until no transaction of this database that began before this was called can still commit
/// a change of rights or objects: those that were open have ended, and none is prepared or being
/// committed.
///
/// Called right before the look at the rights that decides what the command reports, this
/// is enough for that look to hold, whoever is connected to this database:
///
/// - A change is made by a transaction. One that began before and has ended is seen by the look.
///   One that was open is waited for. If it is prepared instead of ended, it leaves its session
///   but is listed, whoever prepared it and whenever.
/// - One that begins later has only the rights that are committed by then. The command takes
///   the service's role every right to pass on in warden's schemas before it calls this, and has
///   that committed or, in an update, has the role locked out. The look itself refuses a right
///   there that any other role may pass on, and anything there that the service's role owns.
/// - So what can still change what the service's role may do is the decision of the owner,
///   whoever has its rights, and the superusers, or of a role that they let change the log
///   elsewhere or lend a membership. What they begin after this is as what they do once the
///   command has ended. Superusers are trusted throughout, so theirs is never waited for.
///
/// It does this twice, for the end of a prepared transaction. `COMMIT PREPARED` takes it off the
/// list, then removes the files of the tables that it dropped, and only then tells the other
/// sessions to forget the rights they remember. In between, a first wait finds nothing
/// prepared, and the look would answer from what this session remembers. But `COMMIT PREPARED`
/// runs in a transaction of its own session, which ends after all of that. So it is open when
/// the first wait ends, and the second waits for it. A third would find nothing more: whatever
/// was prepared by a transaction from before the call was off the list when the first wait
/// ended, and what is prepared later began later. An ordinary commit tells the others before
/// its transaction leaves the list. A superuser's session that commits a prepared transaction
/// is not waited for either.
///
/// Every user sees all sessions, their locks and the prepared transactions, on PostgreSQL 16,
/// 17 and 18. If a superuser took that away, the queries fail, and the command with them.
pub(super) async fn wait_until_nothing_older_can_commit(conn: &mut PgConnection) -> Result<()> {
    let start = Instant::now();
    let rounds = if std::env::args().any(|arg| arg.contains("::stress::m0")) { 1 } else { 2 };
    for _ in 0..rounds {
        let open: Vec<String> = sessions(&mut *conn)
            .await?
            .into_iter()
            .filter_map(|session| session.transaction)
            .collect();
        wait(&mut *conn, start, |session| {
            session
                .transaction
                .as_ref()
                .is_some_and(|transaction| open.contains(transaction))
        })
        .await?;
    }
    Ok(())
}

/// Wait until there is no session that `counts`, and no prepared transaction. It fails with what
/// the first look finds that begins once [`SESSIONS_END_MS`] have passed since `start`.
async fn wait(
    conn: &mut PgConnection,
    start: Instant,
    counts: impl Fn(&Session) -> bool,
) -> Result<()> {
    loop {
        // Before the look: what a session became meanwhile, such as a prepared transaction, is
        // what the error must name.
        let is_last = start.elapsed() >= Duration::from_millis(SESSIONS_END_MS.get());
        let mut left: Vec<String> = sessions(&mut *conn)
            .await?
            .into_iter()
            .filter(&counts)
            .map(|session| session.what)
            .collect();
        // After the sessions, so that a transaction that is being prepared is in one or the
        // other.
        let prepared: Vec<String> = sqlx::query_scalar(PREPARED).fetch_all(&mut *conn).await?;
        left.extend(prepared);
        if left.is_empty() {
            return Ok(());
        }
        if is_last {
            bail!(
                "there is {}. End the session or roll the transaction back, as that role or as a \
                 superuser",
                left.join(", ")
            );
        }
        tokio::time::sleep(Duration::from_millis(LOOK_MS.get())).await;
    }
}

#[cfg(test)]
#[cfg(feature = "testkit")]
mod tests {
    use sqlx::{ConnectOptions as _, Connection as _};
    use warden_broker_proto::Id;

    use super::TRIGGERS;
    use crate::store::migrations::{MIGRATIONS, STATE_VERSION, make_state};
    use crate::store::{Deployment, connection_options};

    /// Otherwise the next update would refuse what this program made itself.
    #[tokio::test]
    async fn the_triggers_are_those_of_a_new_database() {
        let mut conn = connection_options().await.unwrap().connect().await.unwrap();
        let mut tx = conn.begin().await.unwrap();
        let deployment = Deployment::standalone(Id::random());
        make_state(&mut tx, &deployment, &MIGRATIONS, STATE_VERSION)
            .await
            .unwrap();
        sqlx::raw_sql("SET LOCAL search_path = pg_catalog")
            .execute(&mut *tx)
            .await
            .unwrap();
        let mut made: Vec<String> = sqlx::query_scalar(
            "SELECT replace(pg_get_triggerdef(t.oid), $1, 'warden') FROM pg_trigger t \
                 JOIN pg_class c ON c.oid = t.tgrelid \
             WHERE c.relnamespace = to_regnamespace($1) AND NOT t.tgisinternal",
        )
        .bind(deployment.schema())
        .fetch_all(&mut *tx)
        .await
        .unwrap();
        made.sort();
        assert_eq!(made, TRIGGERS);
        tx.rollback().await.unwrap();
    }
}
