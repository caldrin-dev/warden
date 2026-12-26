//! What the server's database role may do to the audit log's tables, and how large the log is.
//!
//! The role has to add entries and must not be able to change or delete one. It could through
//! a grant to itself, to `PUBLIC` or on single columns, through a role it is a member of, as
//! the owner of the table or of its schema, or as a superuser. It could also leave something
//! for a role that may: a trigger on a table of the log runs with the rights of whoever writes
//! to it next, the schema's owner included. So does a function in the schema, which the search
//! path puts before the built-in ones. So the rights to create these count too.

use sqlx::PgPool;
use warden_broker_proto::doctor::Check;

use crate::store::{self, Deployment};

const ACCESS: &str = "audit.access";
const SIZE: &str = "audit.size";
/// The table of the entries. The others only hold what goes with it.
const ENTRIES: &str = "audit_entries";

/// What the database says of the audit log's tables. Every name is quoted for SQL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditTable {
    database: String,
    schema: String,
    schema_owner: String,
    /// The role that logged in. It can always return to itself, whatever role it acts as.
    login: String,
    /// The role that the server's statements run as: the login, unless a setting changes it.
    role: String,
    powers: Vec<Power>,
    /// The login's own memberships, in the order in which they can be revoked.
    memberships: Vec<Membership>,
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
    via: Via,
    what: What,
}

/// How the login comes to a power.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Via {
    Login,
    Public,
    /// This role, of which the login is a member, has it or leads to the one that does.
    Member(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum What {
    Superuser,
    Owns(Place),
    /// A role that `PostgreSQL` comes with has this privilege on every table.
    BuiltIn(String),
    Granted(Grant),
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Place {
    Schema,
    Table(String),
}

/// A privilege that was granted, and what takes it back.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Grant {
    /// With the column, if it is on one only.
    privilege: String,
    place: Place,
    holder: String,
    /// Who granted it, unless that is the owner, for whom an administrator's `REVOKE` acts.
    grantor: Option<String>,
    /// The holder granted it to others, so it can only be taken back with theirs.
    passed_on: bool,
}

/// One grant of a membership to the login.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Membership {
    role: String,
    /// Who granted it, unless a superuser's plain `REVOKE` finds it.
    grantor: Option<String>,
    /// The login made others a member, which ends with this.
    passed_on: bool,
}

/// Every way in which the login can change or delete entries, one per row. `via` is the role
/// it is a member of (`PUBLIC`, or NULL for itself), and an empty `place` is the schema.
///
/// `reach` holds the roles whose rights the login has. It `acts` as those it can `SET ROLE` to,
/// and only then has their attributes and can go on to the roles they can act as. A role that
/// it administers it can grant to itself, unless that is a superuser. `via` is the membership
/// of its own that leads there.
const POWERS: &str = "WITH RECURSIVE places(name, owner, acl, relation) AS (
    SELECT c.relname::text, c.relowner, c.relacl, c.oid
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = current_schema()
        AND c.relname IN ('audit_entries', 'audit_head', 'unwritten_audit')
    UNION ALL
    SELECT '', nspowner, nspacl, NULL FROM pg_namespace WHERE nspname = current_schema()
), edges(member, role, acts, needs_acting) AS (
    SELECT member, roleid, false, false FROM pg_auth_members WHERE inherit_option
    UNION ALL SELECT member, roleid, true, true FROM pg_auth_members WHERE set_option
    UNION ALL SELECT m.member, m.roleid, true, false
        FROM pg_auth_members m JOIN pg_roles p ON p.oid = m.roleid
        WHERE m.admin_option AND NOT p.rolsuper
), reach(role, acts, via) AS (
    SELECT oid, true, NULL::oid FROM pg_roles WHERE rolname = session_user
    UNION
    SELECT e.role, e.acts, coalesce(r.via, e.role)
    FROM reach r JOIN edges e ON e.member = r.role AND (r.acts OR NOT e.needs_acting)
), granted(place, owner, grantee, grantor, privilege, what) AS (
    SELECT p.name, p.owner, a.grantee, a.grantor, a.privilege_type, a.privilege_type
    FROM places p, aclexplode(p.acl) a
    UNION ALL
    SELECT p.name, p.owner, a.grantee, a.grantor, a.privilege_type,
        format('%s (%I)', a.privilege_type, t.attname)
    FROM places p JOIN pg_attribute t ON t.attrelid = p.relation AND NOT t.attisdropped,
        aclexplode(t.attacl) a
), powers(kind, via, place, what, holder, grantor, passed_on) AS (
    SELECT 'superuser', r.via, '', '', NULL::oid, NULL::oid, false
        FROM reach r JOIN pg_roles p ON p.oid = r.role WHERE r.acts AND p.rolsuper
    UNION SELECT 'owner', r.via, p.name, '', NULL, NULL, false
        FROM reach r JOIN places p ON p.owner = r.role
    UNION SELECT 'built-in', r.via, '', w.what, NULL, NULL, false
        FROM reach r, (VALUES ('UPDATE'), ('DELETE')) w(what)
        WHERE r.role = 'pg_write_all_data'::regrole
    UNION SELECT 'grant', h.via, g.place, g.what, g.grantee, nullif(g.grantor, g.owner),
        EXISTS (SELECT FROM granted o WHERE o.grantor = g.grantee AND o.place = g.place
            AND o.privilege = g.privilege)
        FROM (SELECT role, via FROM reach UNION SELECT 0::oid, 0::oid) h
        JOIN granted g ON g.grantee = h.role AND g.grantee <> g.owner
        WHERE (g.place, g.privilege) IN (('', 'CREATE'), ('audit_entries', 'UPDATE'),
            ('audit_entries', 'DELETE'), ('audit_entries', 'TRUNCATE'),
            ('audit_entries', 'TRIGGER'), ('audit_head', 'TRIGGER'),
            ('unwritten_audit', 'TRIGGER'))
)
SELECT p.kind, CASE p.via WHEN 0 THEN 'PUBLIC' ELSE quote_ident(v.rolname) END, p.place, p.what,
    CASE p.holder WHEN 0 THEN 'PUBLIC' ELSE quote_ident(h.rolname) END, quote_ident(g.rolname),
    p.passed_on
FROM powers p LEFT JOIN pg_roles v ON v.oid = p.via LEFT JOIN pg_roles h ON h.oid = p.holder
    LEFT JOIN pg_roles g ON g.oid = p.grantor
ORDER BY p.via NULLS FIRST, p.kind DESC, p.place, p.what DESC, h.rolname, g.rolname";

/// A row of [`POWERS`].
type PowerRow = (
    String,
    Option<String>,
    String,
    String,
    Option<String>,
    Option<String>,
    bool,
);

/// `PostgreSQL` keeps who granted a membership. A superuser's plain `REVOKE` takes back only
/// what the first superuser granted, whose id is always 10. A role can only grant one that it
/// has `WITH ADMIN`, so what others granted from such a membership comes before it.
const MEMBERSHIPS: &str = "SELECT quote_ident(r.rolname) AS role,
    CASE WHEN m.grantor <> 10 THEN quote_ident(g.rolname) END AS grantor,
    m.admin_option AND EXISTS (SELECT FROM pg_auth_members o
        WHERE o.roleid = m.roleid AND o.grantor = m.member AND o.member <> m.member) AS passed_on
FROM pg_auth_members m JOIN pg_roles u ON u.oid = m.member JOIN pg_roles r ON r.oid = m.roleid
    LEFT JOIN pg_roles g ON g.oid = m.grantor
WHERE u.rolname = session_user ORDER BY r.rolname, m.admin_option, g.rolname";

/// The documented privileges that the role lacks, by table.
const MISSING: &str = "SELECT t.name, string_agg(w.what, ', ' ORDER BY w.at)
FROM (VALUES ('audit_entries', 2), ('audit_head', 4), ('unwritten_audit', 4)) t(name, wanted),
    unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE']) WITH ORDINALITY w(what, at)
WHERE w.at <= t.wanted AND NOT coalesce(has_table_privilege(
    to_regclass(format('%I.%I', current_schema(), t.name)), w.what), false)
GROUP BY t.name ORDER BY t.name";

const NAMES: &str = "SELECT quote_ident(current_database()), quote_ident(n.nspname),
    quote_ident(o.rolname), quote_ident(session_user), quote_ident(current_user),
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
    let (database, schema, schema_owner, login, role, size) =
        sqlx::query_as(NAMES).fetch_one(pool).await?;
    let missing: Vec<(String, String)> = sqlx::query_as(MISSING).fetch_all(pool).await?;
    let powers: Vec<PowerRow> = sqlx::query_as(POWERS).fetch_all(pool).await?;
    let memberships: Vec<(String, Option<String>, bool)> =
        sqlx::query_as(MEMBERSHIPS).fetch_all(pool).await?;
    let is_readable = !missing
        .iter()
        .any(|(table, lacks)| table == ENTRIES && lacks.contains("SELECT"));
    // The entries are numbered from 1 without a gap, so this counts them with one look at the
    // index, however many there are.
    let entries = if is_readable {
        let last = sqlx::query_scalar("SELECT coalesce(max(seq), 0) FROM audit_entries");
        Some(last.fetch_one(pool).await?)
    } else {
        None
    };
    Ok(AuditTable {
        database,
        schema,
        schema_owner,
        login,
        role,
        powers: powers.into_iter().map(Power::from_row).collect(),
        memberships: memberships
            .into_iter()
            .map(|(role, grantor, passed_on)| Membership {
                role,
                grantor,
                passed_on,
            })
            .collect(),
        missing,
        size,
        entries,
    })
}

impl Power {
    fn from_row((kind, via, place, what, holder, grantor, passed_on): PowerRow) -> Self {
        let place = if place.is_empty() {
            Place::Schema
        } else {
            Place::Table(place)
        };
        Self {
            via: match via {
                None => Via::Login,
                // A role of this name would be quoted.
                Some(via) if via == "PUBLIC" => Via::Public,
                Some(via) => Via::Member(via),
            },
            what: match (kind.as_str(), holder) {
                ("superuser", _) => What::Superuser,
                ("owner", _) => What::Owns(place),
                (_, Some(holder)) => What::Granted(Grant {
                    privilege: what,
                    place,
                    holder,
                    grantor,
                    passed_on,
                }),
                (_, None) => What::BuiltIn(what),
            },
        }
    }

    /// The role whose membership has to end, where no `REVOKE` of a privilege helps.
    fn ends(&self) -> Option<&str> {
        match (&self.via, &self.what) {
            (Via::Member(_), What::Granted(_)) | (Via::Login | Via::Public, _) => None,
            (Via::Member(role), _) => Some(role),
        }
    }

    fn describe(&self) -> String {
        let what = match &self.what {
            What::Superuser => "is a superuser".to_owned(),
            What::Owns(Place::Schema) => "owns the schema".to_owned(),
            What::Owns(Place::Table(table)) if table == ENTRIES => "owns the table".to_owned(),
            What::Owns(Place::Table(table)) => format!("owns {table}"),
            What::BuiltIn(privilege) => format!("has {privilege}"),
            What::Granted(grant) => {
                let place = match &grant.place {
                    Place::Schema => " on the schema".to_owned(),
                    Place::Table(table) if table == ENTRIES => String::new(),
                    Place::Table(table) => format!(" on {table}"),
                };
                format!("has {}{place}", grant.privilege)
            }
        };
        match &self.via {
            Via::Login => format!("it {what}"),
            Via::Public => format!("PUBLIC {what}"),
            Via::Member(role) => format!("through its membership in {role} it {what}"),
        }
    }

    /// Whether it changes entries only through what the role leaves for another to run.
    fn is_indirect(&self) -> bool {
        match &self.what {
            What::Granted(grant) => matches!(grant.privilege.as_str(), "CREATE" | "TRIGGER"),
            What::Owns(Place::Table(table)) => table != ENTRIES,
            What::Superuser | What::Owns(Place::Schema) | What::BuiltIn(_) => false,
        }
    }
}

impl AuditTable {
    /// Whether the server logs in as an administrator, which no grant can restrict.
    fn is_administrator(&self) -> bool {
        self.powers.iter().any(|power| {
            power.via == Via::Login
                && matches!(power.what, What::Superuser | What::Owns(Place::Schema))
        })
    }

    /// The roles whose membership has to end.
    fn ended(&self) -> Vec<&str> {
        let mut ended: Vec<&str> = self.powers.iter().filter_map(Power::ends).collect();
        ended.dedup();
        ended
    }

    /// The `REVOKE` for each grant, one for all that differ only in the privilege. A grant that
    /// is only reached through an `ended` membership stays, as others may need it.
    fn revokes(&self, ended: &[&str]) -> Vec<String> {
        let mut together: Vec<(&Grant, Vec<&str>, bool)> = Vec::new();
        for power in &self.powers {
            let What::Granted(grant) = &power.what else {
                continue;
            };
            if matches!(&power.via, Via::Member(role) if ended.contains(&role.as_str())) {
                continue;
            }
            let same = together.iter_mut().find(|(other, ..)| {
                (&other.place, &other.holder, &other.grantor)
                    == (&grant.place, &grant.holder, &grant.grantor)
            });
            if let Some((_, privileges, passed_on)) = same {
                if !privileges.contains(&grant.privilege.as_str()) {
                    privileges.push(&grant.privilege);
                }
                *passed_on |= grant.passed_on;
            } else {
                together.push((grant, vec![&grant.privilege], grant.passed_on));
            }
        }
        // A role that lost its right can no longer take back what it granted with it.
        together.sort_by_key(|(grant, ..)| grant.grantor.is_none());
        together
            .into_iter()
            .map(|(grant, privileges, passed_on)| {
                let place = match &grant.place {
                    Place::Schema => format!("SCHEMA {}", self.schema),
                    Place::Table(table) => format!("{}.{table}", self.schema),
                };
                let revoke = format!(
                    "REVOKE {} ON {place} FROM {}{};",
                    privileges.join(", "),
                    grant.holder,
                    cascade(passed_on)
                );
                match &grant.grantor {
                    // GRANTED BY can only name the current role here, unlike for a membership.
                    Some(grantor) => format!("SET ROLE {grantor}; {revoke} RESET ROLE;"),
                    None => revoke,
                }
            })
            .collect()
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
        let mut statements = Vec::new();
        for power in &self.powers {
            if let (Via::Login, What::Owns(Place::Table(table))) = (&power.via, &power.what) {
                let documented = if table == ENTRIES {
                    "SELECT, INSERT"
                } else {
                    "SELECT, INSERT, UPDATE, DELETE"
                };
                statements.push(format!(
                    "ALTER TABLE {schema}.{table} OWNER TO {schema_owner};"
                ));
                // The new owner takes over what the old one was granted.
                statements.push(format!("GRANT {documented} ON {schema}.{table} TO {role};"));
            }
        }
        let ended = self.ended();
        statements.extend(self.revokes(&ended));
        for membership in &self.memberships {
            if ended.contains(&membership.role.as_str()) {
                let by = membership.grantor.as_ref();
                statements.push(format!(
                    "REVOKE {} FROM {login}{}{};",
                    membership.role,
                    by.map_or_else(String::new, |by| format!(" GRANTED BY {by}")),
                    cascade(membership.passed_on)
                ));
            }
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
        if self.powers.iter().any(Power::is_indirect) {
            problems.push(
                "A function that it creates in the schema, or a trigger on a table there, can \
                 run with the rights of the schema's owner."
                    .to_owned(),
            );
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
            self.another_role()
        } else {
            self.repair_steps()
        };
        Check::fail(ACCESS, problems.join(" "), action)
    }

    fn another_role(&self) -> String {
        format!(
            "Give the server a role of its own, with `CREATE ROLE run_warden LOGIN;` and `GRANT \
             CONNECT ON DATABASE {} TO run_warden;`, or another unused name. As an \
             administrator, give it the grants under \"Isolation and provisioning\" in \
             docs/postgres.md, for the schema {}, and let it log in: pg_hba.conf, the user name \
             map or the client certificate may name only the old role. Then set PGUSER to it, \
             and restart the server. If the server has such a role already, run doctor as it.",
            self.database, self.schema
        )
    }

    fn repair_steps(&self) -> String {
        let ended = self.ended();
        let first = if ended.is_empty() {
            String::new()
        } else {
            format!(
                "First give {} itself the grants under \"Isolation and provisioning\" in \
                 docs/postgres.md, for the schema {}. The repair ends its membership in {}, and \
                 everything that it had through that is lost. ",
                self.login,
                self.schema,
                ended.join(" and ")
            )
        };
        format!(
            "{first}As an administrator of the database, run `{}`, then run doctor again.",
            self.repairs().join(" ")
        )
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

/// The end of a `REVOKE` for something that its holder `passed_on`, which fails without it.
fn cascade(passed_on: bool) -> &'static str {
    if passed_on { " CASCADE" } else { "" }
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
