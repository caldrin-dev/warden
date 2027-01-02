//! What the server's database role may do to the audit log's tables, and how large the log is.
//!
//! The role has to add entries and must not be able to change or delete one. It could through
//! a grant to itself, to `PUBLIC` or on single columns, through a role it is a member of, as
//! the owner of the table or of its schema, or as a superuser. It could also leave something
//! for a role that may: a trigger on any table runs with the rights of whoever writes to it
//! next, and the commands of an administrator and the migrations write to many as the schema's
//! owner. So does a function in the state schema, which the search path puts before the
//! built-in ones. So the rights to create these count too, on every table that the database has
//! in the state schema, in the catalog's and in that of the standalone mode, which no hosted
//! database has. Nobody has the last two on the search path, so the right to create something new
//! there gives nothing.

use sqlx::PgPool;
use warden_broker_proto::doctor::Check;

use crate::store::{self, Deployment};

const ACCESS: &str = "audit.access";
const SIZE: &str = "audit.size";
/// The schema of the approved catalog. A deployment with a local file has none.
const CATALOG: &str = "warden_catalog";
/// The schema that only a database of the standalone mode has.
const STANDALONE: &str = "warden_standalone";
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
    /// Tables, each with the documented privileges of [`MISSING`] that `role` lacks.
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

/// Tables of one schema, or the schema itself if there are none.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Place {
    schema: String,
    tables: Vec<String>,
    /// These are all the tables of the schema.
    is_every: bool,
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
    /// The grantor cannot name a table of the schema, as it may not use the schema.
    is_shut_out: bool,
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

/// Every way in which the login can change or delete entries, one per row for all the tables of
/// a schema. `via` is the role it is a member of (`PUBLIC`, or NULL for itself), and an empty
/// `place` is the schema.
///
/// `reach` holds the roles whose rights the login has. It `acts` as those it can `SET ROLE` to,
/// and only then has their attributes and can go on to the roles they can act as. A role that
/// it administers it can grant to itself, unless that is a superuser. `via` is the membership
/// of its own that leads there.
const POWERS: &str = "WITH RECURSIVE schemas AS (
    SELECT * FROM pg_namespace
        WHERE nspname IN (current_schema(), 'warden_catalog', 'warden_standalone')
), places(schema, name, owner, acl, relation) AS (
    SELECT n.nspname, c.relname::text, c.relowner, c.relacl, c.oid
    FROM pg_class c JOIN schemas n ON n.oid = c.relnamespace
    WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
    UNION ALL
    SELECT nspname, '', nspowner, nspacl, NULL FROM schemas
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
), granted(schema, place, owner, grantee, grantor, privilege, what) AS (
    SELECT p.schema, p.name, p.owner, a.grantee, a.grantor, a.privilege_type, a.privilege_type
    FROM places p, aclexplode(p.acl) a
    UNION ALL
    SELECT p.schema, p.name, p.owner, a.grantee, a.grantor, a.privilege_type,
        format('%s (%I)', a.privilege_type, t.attname)
    FROM places p JOIN pg_attribute t ON t.attrelid = p.relation AND NOT t.attisdropped,
        aclexplode(t.attacl) a
), powers(kind, via, schema, place, what, holder, grantor, passed_on) AS (
    SELECT 'superuser', r.via, current_schema(), '', '', NULL::oid, NULL::oid, false
        FROM reach r JOIN pg_roles p ON p.oid = r.role WHERE r.acts AND p.rolsuper
    UNION SELECT 'owner', r.via, p.schema, p.name, '', NULL, NULL, false
        FROM reach r JOIN places p ON p.owner = r.role
    UNION SELECT 'built-in', r.via, current_schema(), '', w.what, NULL, NULL, false
        FROM reach r, (VALUES ('UPDATE'), ('DELETE')) w(what)
        WHERE r.role = 'pg_write_all_data'::regrole
    UNION SELECT 'grant', h.via, g.schema, g.place, g.what, g.grantee, nullif(g.grantor, g.owner),
        EXISTS (SELECT FROM granted o WHERE o.grantor = g.grantee AND o.schema = g.schema
            AND o.place = g.place AND o.privilege = g.privilege)
        FROM (SELECT role, via FROM reach UNION SELECT 0::oid, 0::oid) h
        JOIN granted g ON g.grantee = h.role AND g.grantee <> g.owner
        WHERE g.privilege = 'TRIGGER' OR g.schema = current_schema() AND (g.place, g.privilege)
            IN (('', 'CREATE'), ('audit_entries', 'UPDATE'), ('audit_entries', 'DELETE'),
                ('audit_entries', 'TRUNCATE'))
)
SELECT p.kind, CASE p.via WHEN 0 THEN 'PUBLIC' ELSE quote_ident(v.rolname) END,
    quote_ident(p.schema),
    coalesce(array_agg(quote_ident(p.place) ORDER BY p.place) FILTER (WHERE p.place <> ''), '{}'),
    count(*) = (SELECT count(*) FROM places a WHERE a.schema = p.schema AND a.name <> ''),
    p.what, CASE p.holder WHEN 0 THEN 'PUBLIC' ELSE quote_ident(h.rolname) END,
    quote_ident(g.rolname), coalesce(NOT has_schema_privilege(p.grantor, p.schema, 'USAGE'), false),
    bool_or(p.passed_on)
FROM powers p LEFT JOIN pg_roles v ON v.oid = p.via LEFT JOIN pg_roles h ON h.oid = p.holder
    LEFT JOIN pg_roles g ON g.oid = p.grantor
GROUP BY p.kind, p.via, v.rolname, p.schema, p.place = '', p.what, p.holder, h.rolname, p.grantor,
    g.rolname
ORDER BY p.via NULLS FIRST, p.kind DESC, p.schema = 'warden_catalog', p.place = '' DESC,
    p.what DESC, h.rolname, g.rolname";

/// A row of [`POWERS`].
type PowerRow = (
    String,
    Option<String>,
    String,
    Vec<String>,
    bool,
    String,
    Option<String>,
    Option<String>,
    bool,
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

/// The documented privileges that the role lacks, by table: on the audit log's, and on the columns
/// of the launches, which are granted one by one, so that a new one is easily forgotten. An earlier
/// database does not have them all.
const MISSING: &str = "SELECT t.name, string_agg(w.what, ', ' ORDER BY w.at)
FROM (VALUES ('audit_entries', 2), ('audit_head', 4), ('unwritten_audit', 4)) t(name, wanted),
    unnest(ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE']) WITH ORDINALITY w(what, at)
WHERE w.at <= t.wanted AND NOT coalesce(has_table_privilege(
    to_regclass(format('%I.%I', current_schema(), t.name)), w.what), false)
GROUP BY t.name
UNION ALL
SELECT 'proxy_launches', format('UPDATE (%s)', string_agg(a.attname, ', ' ORDER BY a.attnum))
FROM pg_attribute a
WHERE a.attrelid = to_regclass(format('%I.proxy_launches', current_schema()))
    AND a.attname IN ('end_before', 'confirmed_before', 'is_open') AND NOT a.attisdropped
    AND NOT has_column_privilege(a.attrelid, a.attnum, 'UPDATE')
HAVING count(*) > 0
ORDER BY 1";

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

/// What is wrong with the rights of the role that connects: a way to change the audit log, a role
/// that it is a member of, or a right that the log needs and it lacks. Empty when all is well. This
/// changes nothing on `pool`, which has the schema of the deployment first on its search path.
///
/// # Errors
/// The database cannot be read. The text can name a role.
pub(crate) async fn audit_log_rights(pool: &PgPool) -> Result<Vec<String>, sqlx::Error> {
    Ok(read(pool).await?.faults())
}

async fn read(pool: &PgPool) -> Result<AuditTable, sqlx::Error> {
    let mut tx = pool.begin().await?;
    // In a database with many tables PostgreSQL overestimates the cost of `POWERS` so much that
    // it compiles the query first, which takes about a second for a millisecond of work.
    sqlx::raw_sql("SET TRANSACTION READ ONLY; SET LOCAL jit = off")
        .execute(&mut *tx)
        .await?;
    let (database, schema, schema_owner, login, role, size) =
        sqlx::query_as(NAMES).fetch_one(&mut *tx).await?;
    let missing: Vec<(String, String)> = sqlx::query_as(MISSING).fetch_all(&mut *tx).await?;
    let powers: Vec<PowerRow> = sqlx::query_as(POWERS).fetch_all(&mut *tx).await?;
    let memberships: Vec<(String, Option<String>, bool)> =
        sqlx::query_as(MEMBERSHIPS).fetch_all(&mut *tx).await?;
    let is_readable = !missing
        .iter()
        .any(|(table, lacks)| table == ENTRIES && lacks.contains("SELECT"));
    // The entries are numbered from 1 without a gap, so this counts them with one look at the
    // index, however many there are.
    let entries = if is_readable {
        let last = sqlx::query_scalar("SELECT coalesce(max(seq), 0) FROM audit_entries");
        Some(last.fetch_one(&mut *tx).await?)
    } else {
        None
    };
    tx.rollback().await?;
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
    fn from_row(row: PowerRow) -> Self {
        let (kind, via, schema, tables, is_every, what, holder, grantor, is_shut_out, passed_on) =
            row;
        let place = Place {
            schema,
            tables,
            is_every,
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
                    is_shut_out,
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
            What::Owns(place) => format!("owns {}", place.describe()),
            What::BuiltIn(privilege) => format!("has {privilege}"),
            What::Granted(grant) => {
                format!("has {} on {}", grant.privilege, grant.place.describe())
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
            What::Owns(place) => !place.tables.iter().any(|table| table == ENTRIES),
            What::Superuser | What::BuiltIn(_) => false,
        }
    }
}

impl Place {
    fn describe(&self) -> String {
        let Self { schema, tables, .. } = self;
        match tables.as_slice() {
            [] => format!("the schema {schema}"),
            // The names in the state schema are warden's own, and need no schema.
            [_, _, _, _, ..] => format!("{} tables of {schema}", tables.len()),
            _ if schema == CATALOG || schema == STANDALONE => self.names(),
            _ => tables.join(", "),
        }
    }

    /// The tables, with the schema.
    fn names(&self) -> String {
        let names: Vec<String> = self
            .tables
            .iter()
            .map(|table| format!("{}.{table}", self.schema))
            .collect();
        names.join(", ")
    }

    /// What a `REVOKE` by `grantor`, or by the owner of each table, names. The short form is as
    /// exact, as the holder has the privilege on no other table. But another grantor may have no
    /// right on those, and then the statement would fail.
    fn revoked(&self, grantor: Option<&String>) -> String {
        match self.tables.len() {
            0 => format!("SCHEMA {}", self.schema),
            2.. if self.is_every || grantor.is_none() => {
                format!("ALL TABLES IN SCHEMA {}", self.schema)
            }
            _ => self.names(),
        }
    }
}

impl AuditTable {
    /// Each thing that a role with exactly the documented rights does not have. Unlike
    /// [`AuditTable::access`], any membership is one.
    fn faults(&self) -> Vec<String> {
        let Self { login, role, .. } = self;
        let powers = self.powers.iter().map(Power::describe);
        let can_change = powers.map(|power| format!("{login} can change the audit log: {power}"));
        let memberships = self.memberships.iter();
        let is_member = memberships.map(|of| format!("{login} is a member of {}", of.role));
        let missing = self.missing.iter();
        let lacks = missing.map(|(table, lacks)| format!("{role} lacks {lacks} on {table}"));
        can_change.chain(is_member).chain(lacks).collect()
    }

    /// Whether the server logs in as an administrator, which no grant can restrict.
    fn is_administrator(&self) -> bool {
        self.powers.iter().any(|power| {
            power.via == Via::Login
                && match &power.what {
                    What::Superuser => true,
                    What::Owns(place) => place.tables.is_empty() && place.schema == self.schema,
                    What::BuiltIn(_) | What::Granted(_) => false,
                }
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
                let revoke = format!(
                    "REVOKE {} ON {} FROM {}{};",
                    privileges.join(", "),
                    grant.place.revoked(grant.grantor.as_ref()),
                    grant.holder,
                    cascade(passed_on)
                );
                let Some(grantor) = &grant.grantor else {
                    return revoke;
                };
                // GRANTED BY can only name the current role here, unlike for a membership.
                let revoke = format!("SET ROLE {grantor}; {revoke} RESET ROLE;");
                if grant.is_shut_out {
                    let schema = &grant.place.schema;
                    format!(
                        "GRANT USAGE ON SCHEMA {schema} TO {grantor}; {revoke} \
                         REVOKE USAGE ON SCHEMA {schema} FROM {grantor};"
                    )
                } else {
                    revoke
                }
            })
            .collect()
    }

    /// The documented privileges on `table` of `place`, if it is one of the audit log's.
    fn documented_on(&self, place: &Place, table: &str) -> Option<&'static str> {
        match table {
            _ if place.schema != self.schema => None,
            ENTRIES => Some("SELECT, INSERT"),
            "audit_head" | "unwritten_audit" => Some("SELECT, INSERT, UPDATE, DELETE"),
            _ => None,
        }
    }

    /// Whether the repair takes something from the login as its owner without giving back the
    /// documented privileges, which only the document has.
    fn loses_documented(&self) -> bool {
        self.powers.iter().any(|power| match &power.what {
            What::Owns(place) if power.via == Via::Login => {
                let is_other = |table: &String| self.documented_on(place, table).is_none();
                place.tables.is_empty() || place.tables.iter().any(is_other)
            }
            _ => false,
        })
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
            let (Via::Login, What::Owns(place)) = (&power.via, &power.what) else {
                continue;
            };
            let of = &place.schema;
            if place.tables.is_empty() {
                statements.push(format!("ALTER SCHEMA {of} OWNER TO {schema_owner};"));
            }
            for table in &place.tables {
                statements.push(format!("ALTER TABLE {of}.{table} OWNER TO {schema_owner};"));
                // The new owner takes over what the old one was granted.
                if let Some(documented) = self.documented_on(place, table) {
                    statements.push(format!("GRANT {documented} ON {of}.{table} TO {role};"));
                }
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
                "A function that it creates in the schema, or a trigger on a table that an \
                 administrator's command writes to, can run with the rights of the schema's owner."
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
             administrator, give it {}, and let it log in: pg_hba.conf, the user name \
             map or the client certificate may name only the old role. Then set PGUSER to it, \
             and restart the server. If the server has such a role already, run doctor as it.",
            self.database,
            self.documented_grants()
        )
    }

    fn documented_grants(&self) -> String {
        format!(
            "the grants under \"Isolation and provisioning\" in docs/postgres.md, for the schema {}",
            self.schema
        )
    }

    fn repair_steps(&self) -> String {
        let ended = self.ended();
        let grants = self.documented_grants();
        let first = if ended.is_empty() {
            String::new()
        } else {
            format!(
                "First give {} itself {grants}. The repair ends its membership in {}, and \
                 everything that it had through that is lost. ",
                self.login,
                ended.join(" and ")
            )
        };
        let again = if self.loses_documented() {
            format!(
                ", then give {} {grants}, as it loses its rights with the ownership",
                self.role
            )
        } else {
            String::new()
        };
        let others = if self.takes_from_others(&ended) {
            " Other roles lose what the statements take from PUBLIC or a group, or with CASCADE: \
             check first who needs it."
        } else {
            ""
        };
        format!(
            "{first}As an administrator of the database, run `{}`{again}, then run doctor \
             again.{others}",
            self.repairs().join(" ")
        )
    }

    /// Whether the repair may take a right from a role other than the login.
    fn takes_from_others(&self, ended: &[&str]) -> bool {
        self.powers
            .iter()
            .any(|power| match (&power.via, &power.what) {
                (Via::Member(role), _) if ended.contains(&role.as_str()) => false,
                (_, What::Granted(grant)) => grant.holder != self.login || grant.passed_on,
                _ => false,
            })
            || self
                .memberships
                .iter()
                .any(|own| own.passed_on && ended.contains(&own.role.as_str()))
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
