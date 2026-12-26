//! What the server's database role may do to the audit log's tables, and how large the log is.
//!
//! The role has to add entries and must not be able to change or delete one. It could through
//! a grant to itself, to `PUBLIC` or on single columns, through a role it is a member of, as
//! the owner of the table or of its schema, or as a superuser. A trigger on the table would run
//! with the rights of whoever writes to it next, the schema's owner included, so the right to
//! create one counts too.

use sqlx::PgPool;
use warden_broker_proto::doctor::Check;

use crate::store::{self, Deployment};

const ACCESS: &str = "audit.access";
const SIZE: &str = "audit.size";

/// What the database says of the table `audit_entries`. Every name is quoted for SQL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditTable {
    schema: String,
    schema_owner: String,
    /// The role that logged in. It can always return to itself, whatever role it acts as.
    login: String,
    /// The role that the server's statements run as: the login, unless a setting changes it.
    role: String,
    powers: Vec<Power>,
    /// Tables of the audit log, each with the documented privileges that `role` lacks.
    missing: Vec<(String, String)>,
    /// The table with its index, as text with a unit.
    size: String,
    /// The number of the last entry. `None` if the role may not read the table.
    entries: Option<i64>,
}

/// One way in which the login can change or delete entries.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Power {
    holder: Holder,
    what: What,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Holder {
    Login,
    Public,
    /// This role, of which the login is a member, holds it or leads to the one that does.
    Member(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum What {
    Superuser,
    OwnsSchema,
    OwnsTable,
    /// On the table, or on a column of it.
    Privilege(String),
}

/// Every way in which the login can change or delete entries, one per row: the role it is a
/// member of (`PUBLIC`, or NULL for itself), and what that gives.
///
/// `reach` holds the roles whose rights the login has. It `acts` as those it can `SET ROLE` to,
/// and only then has their attributes and can go on to the roles they can act as. A role that
/// it administers it can grant to itself. `via` is the membership of its own that leads there.
const POWERS: &str = "WITH RECURSIVE log AS (
    SELECT c.oid, c.relowner, c.relacl, n.nspowner
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = current_schema() AND c.relname = 'audit_entries'
), edges(member, role, acts, needs_acting) AS (
    SELECT member, roleid, false, false FROM pg_auth_members WHERE inherit_option
    UNION ALL SELECT member, roleid, true, true FROM pg_auth_members WHERE set_option
    UNION ALL SELECT member, roleid, true, false FROM pg_auth_members WHERE admin_option
), reach(role, acts, via) AS (
    SELECT oid, true, NULL::oid FROM pg_roles WHERE rolname = session_user
    UNION
    SELECT e.role, e.acts, coalesce(r.via, e.role)
    FROM reach r JOIN edges e ON e.member = r.role AND (r.acts OR NOT e.needs_acting)
), granted(grantee, what) AS (
    SELECT a.grantee, a.privilege_type FROM log, aclexplode(log.relacl) a
    UNION
    SELECT a.grantee, a.privilege_type
    FROM log JOIN pg_attribute t ON t.attrelid = log.oid, aclexplode(t.attacl) a
), powers(via, what) AS (
    SELECT r.via, 'superuser' FROM reach r JOIN pg_roles p ON p.oid = r.role
        WHERE r.acts AND p.rolsuper
    UNION SELECT r.via, 'schema' FROM reach r JOIN log ON log.nspowner = r.role
    UNION SELECT r.via, 'table' FROM reach r JOIN log ON log.relowner = r.role
    UNION SELECT r.via, w.what FROM reach r, (VALUES ('UPDATE'), ('DELETE')) w(what)
        WHERE r.role = 'pg_write_all_data'::regrole
    UNION SELECT r.via, g.what FROM reach r JOIN granted g ON g.grantee = r.role, log
        WHERE g.grantee <> log.relowner
    UNION SELECT 0::oid, g.what FROM granted g WHERE g.grantee = 0
)
SELECT CASE p.via WHEN 0 THEN 'PUBLIC' ELSE quote_ident(v.rolname) END, p.what
FROM powers p LEFT JOIN pg_roles v ON v.oid = p.via
WHERE p.what IN ('superuser', 'schema', 'table', 'UPDATE', 'DELETE', 'TRUNCATE', 'TRIGGER')
ORDER BY p.via NULLS FIRST, p.what DESC";

/// The documented privileges that the role lacks, by table.
const MISSING: &str = "SELECT t.name, string_agg(w.what, ', ' ORDER BY w.at)
FROM (VALUES ('audit_entries', 2), ('audit_head', 4), ('unwritten_audit', 4)) t(name, wanted),
    unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE']) WITH ORDINALITY w(what, at)
WHERE w.at <= t.wanted AND NOT coalesce(has_table_privilege(
    to_regclass(format('%I.%I', current_schema(), t.name)), w.what), false)
GROUP BY t.name ORDER BY t.name";

const NAMES: &str = "SELECT quote_ident(n.nspname), quote_ident(o.rolname),
    quote_ident(session_user), quote_ident(current_user),
    pg_size_pretty(pg_total_relation_size(c.oid))
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_roles o ON o.oid = n.nspowner
WHERE n.nspname = current_schema() AND c.relname = 'audit_entries'";

/// Read it from the database `db`, changing nothing. `None` if there is no such deployment.
pub(super) async fn probe(db: &Deployment) -> Result<Option<AuditTable>, String> {
    let pool = match store::open_audit_log(db, true).await {
        Ok(pool) => pool,
        Err(e) if store::is_missing(&e) => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    let table = read(&pool).await;
    pool.close().await;
    table.map(Some).map_err(|e| e.to_string())
}

async fn read(pool: &PgPool) -> Result<AuditTable, sqlx::Error> {
    let (schema, schema_owner, login, role, size) = sqlx::query_as(NAMES).fetch_one(pool).await?;
    let missing: Vec<(String, String)> = sqlx::query_as(MISSING).fetch_all(pool).await?;
    let powers: Vec<(Option<String>, String)> = sqlx::query_as(POWERS).fetch_all(pool).await?;
    let is_readable = !missing
        .iter()
        .any(|(table, lacks)| table == "audit_entries" && lacks.contains("SELECT"));
    // The entries are numbered from 1 without a gap, so this counts them with one look at the
    // index, however many there are.
    let entries = if is_readable {
        let last = sqlx::query_scalar("SELECT coalesce(max(seq), 0) FROM audit_entries");
        Some(last.fetch_one(pool).await?)
    } else {
        None
    };
    Ok(AuditTable {
        schema,
        schema_owner,
        login,
        role,
        powers: powers.into_iter().map(Power::from_row).collect(),
        missing,
        size,
        entries,
    })
}

impl Power {
    fn from_row((via, what): (Option<String>, String)) -> Self {
        Self {
            holder: match via {
                None => Holder::Login,
                // A role of this name would be quoted.
                Some(via) if via == "PUBLIC" => Holder::Public,
                Some(via) => Holder::Member(via),
            },
            what: match what.as_str() {
                "superuser" => What::Superuser,
                "schema" => What::OwnsSchema,
                "table" => What::OwnsTable,
                _ => What::Privilege(what),
            },
        }
    }

    fn describe(&self) -> String {
        let what = match &self.what {
            What::Superuser => "is a superuser".to_owned(),
            What::OwnsSchema => "owns the schema".to_owned(),
            What::OwnsTable => "owns the table".to_owned(),
            What::Privilege(privilege) => format!("has {privilege}"),
        };
        match &self.holder {
            Holder::Login => format!("it {what}"),
            Holder::Public => format!("PUBLIC {what}"),
            Holder::Member(role) => format!("through its membership in {role} it {what}"),
        }
    }
}

impl AuditTable {
    /// Whether the server logs in as an administrator, which no grant can restrict.
    fn is_administrator(&self) -> bool {
        self.powers.iter().any(|power| {
            power.holder == Holder::Login
                && matches!(power.what, What::Superuser | What::OwnsSchema)
        })
    }

    /// The privileges on the table that `holder` was granted, for a `REVOKE`.
    fn granted_to(&self, holder: &Holder) -> Option<String> {
        let granted: Vec<&str> = self
            .powers
            .iter()
            .filter(|power| power.holder == *holder)
            .filter_map(|power| match &power.what {
                What::Privilege(privilege) => Some(privilege.as_str()),
                What::Superuser | What::OwnsSchema | What::OwnsTable => None,
            })
            .collect();
        (!granted.is_empty()).then(|| granted.join(", "))
    }

    /// The statements that take every power away and give every missing privilege.
    fn repairs(&self) -> Vec<String> {
        let Self {
            schema,
            schema_owner,
            login,
            role,
            ..
        } = self;
        let table = format!("{schema}.audit_entries");
        let mut statements = Vec::new();
        let owns_table = Power {
            holder: Holder::Login,
            what: What::OwnsTable,
        };
        if self.powers.contains(&owns_table) {
            statements.push(format!("ALTER TABLE {table} OWNER TO {schema_owner};"));
            // The new owner takes over what the old one was granted.
            statements.push(format!("GRANT SELECT, INSERT ON {table} TO {role};"));
        }
        for (holder, name) in [(Holder::Login, login.as_str()), (Holder::Public, "PUBLIC")] {
            if let Some(granted) = self.granted_to(&holder) {
                // On the table, this also takes away what was granted on its columns.
                statements.push(format!("REVOKE {granted} ON {table} FROM {name};"));
            }
        }
        let mut memberships: Vec<&str> = self
            .powers
            .iter()
            .filter_map(|power| match &power.holder {
                Holder::Member(via) => Some(via.as_str()),
                Holder::Login | Holder::Public => None,
            })
            .collect();
        memberships.dedup();
        for via in memberships {
            statements.push(format!("REVOKE {via} FROM {login};"));
        }
        for (table, lacks) in &self.missing {
            statements.push(format!("GRANT {lacks} ON {schema}.{table} TO {role};"));
        }
        statements
    }

    fn access(&self) -> Check {
        let Self { login, role, .. } = self;
        let mut problems = Vec::new();
        if !self.powers.is_empty() {
            let powers: Vec<String> = self.powers.iter().map(Power::describe).collect();
            problems.push(format!(
                "The server's role {login} can change or delete audit entries: {}.",
                powers.join("; ")
            ));
        }
        for (table, lacks) in &self.missing {
            problems.push(format!("The role {role} lacks {lacks} on {table}."));
        }
        if problems.is_empty() {
            return Check::pass(
                ACCESS,
                format!("The role {role} can add audit entries, and cannot change or delete one."),
            );
        }
        let action = if self.is_administrator() {
            format!(
                "Give the server a role of its own: `CREATE ROLE run_warden LOGIN;`, or another \
                 unused name. As an administrator, give it the grants under \"Isolation and \
                 provisioning\" in docs/postgres.md, for the schema {}. Then set PGUSER to it, \
                 and restart the server. If the server has such a role already, run doctor as it.",
                self.schema
            )
        } else {
            format!(
                "As an administrator of the database, run `{}`, then run doctor again.",
                self.repairs().join(" ")
            )
        };
        Check::fail(ACCESS, problems.join(" "), action)
    }

    fn size(&self) -> Check {
        let size = &self.size;
        match self.entries {
            Some(entries) => Check::pass(
                SIZE,
                format!(
                    "The audit log takes {size} in the database, and its last entry is number \
                     {entries}. That is how many there are if audit.log passes."
                ),
            ),
            None => Check::could_not_check(
                SIZE,
                format!(
                    "The audit log takes {size} in the database. Its entries were not counted: \
                     the role {} may not read them.",
                    self.role
                ),
                "Fix audit.access first, then run doctor again.",
            ),
        }
    }
}

pub(super) fn checks(probe: Result<Option<AuditTable>, String>) -> [Check; 2] {
    let (reason, action) = match probe {
        Ok(Some(table)) => return [table.access(), table.size()],
        Ok(None) => (
            "Not checked: there is no database yet.".to_owned(),
            "Run doctor again once `warden-server init-database` has made it.",
        ),
        Err(reason) => (
            format!("The database could not be read: {reason}"),
            "Fix what the message names, then run doctor again as the broker's user.",
        ),
    };
    [ACCESS, SIZE].map(|name| Check::could_not_check(name, reason.clone(), action))
}

#[cfg(test)]
mod tests;
