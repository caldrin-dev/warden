//! What names a catalog entry that is taken out of the catalog, and ending the saved rules
//! and live grants among it. docs/threat-model.md has the argument.
//!
//! Runtime lookup is by entry name, so a row refers to an entry by its name alone, in
//! whatever role. A row that cannot be read may name one, so it is never skipped,
//! except where its holder can get nothing again: a revoked agent's rule and a removed app's enrolment.

use std::collections::{BTreeSet, HashMap};
use std::fmt;

use sqlx::postgres::PgRow;
use sqlx::{PgConnection, Row as _};
use warden_broker_proto::launch::call::CallAction;
use warden_broker_proto::{Access, CreateRequest, GrantAccess, GrantView, Id};

use super::automatic::{CallPermission, RuleScope, RuleTarget, end_rule};
use super::grants::{revoke_request_of, revoked_entry};
use super::{RequestError, over_by, parse, stored_view};
use crate::audit::AuditEvent;
use crate::delegate::{intent::Intent, limit_names};
use crate::launcher::enrolment::MayAsk;

#[cfg(test)]
mod tests;

/// Who the grant of a removed entry is revoked by.
const REMOVED: &str = "catalog entry removed";

/// The name that `access` looks a catalog entry up by. A GitHub token, a release and a call of
/// GitHub name a repository, never an entry.
fn named(access: &Access) -> Option<&str> {
    match access {
        Access::Ssh { target, .. } => Some(target.as_str()),
        Access::Api { secret, .. } => Some(secret.as_str()),
        Access::Operation(operation) => Some(operation.target.as_str()),
        Access::Permission(permission) => Some(permission.target.as_str()),
        Access::CommitSigning {}
        | Access::GithubToken(_)
        | Access::Release { .. }
        | Access::ReleasePermission { .. }
        | Access::TrustedApp(_) => None,
        Access::Call(call) => match &call.action {
            CallAction::Api { service, .. } => Some(service.as_str()),
            CallAction::Ssh { target, .. } => Some(target.as_str()),
            CallAction::Github { .. }
            | CallAction::Fetch {}
            | CallAction::PushRefs {}
            | CallAction::Push { .. }
            | CallAction::Commit {} => None,
        },
    }
}

fn named_by_rule(target: &RuleTarget) -> Option<&str> {
    match target {
        RuleTarget::Exact(exact) => named(&exact.access),
        RuleTarget::Operation(operation) => Some(operation.target.as_str()),
        RuleTarget::Call(call) => match &call.permission {
            CallPermission::Api { service, .. } => Some(service.as_str()),
            CallPermission::Ssh { target, .. } => Some(target.as_str()),
            CallPermission::Github { .. }
            | CallPermission::Fetch {}
            | CallPermission::Push { .. }
            | CallPermission::Commit {} => None,
        },
        RuleTarget::Installation { .. } | RuleTarget::Github(_) | RuleTarget::Releases(_) => None,
    }
}

/// An SSH certificate grant does not name its target.
fn named_by_grant(view: &GrantView) -> Option<&str> {
    match &view.access {
        GrantAccess::Api(api) => Some(api.secret.as_str()),
        GrantAccess::Relay(relay) => Some(relay.target.as_str()),
        GrantAccess::Ssh(_)
        | GrantAccess::CommitSigning(_)
        | GrantAccess::GithubToken(_)
        | GrantAccess::Release(_) => None,
    }
}

/// What names a removed entry and cannot be ended with it.
pub(crate) enum StillNamed {
    Request {
        id: String,
        name: String,
    },
    /// An approved call of a trusted app that was not sent.
    Approved {
        id: String,
        name: String,
    },
    Native {
        delegate: String,
        name: String,
    },
    Delegate {
        delegate: String,
        name: String,
    },
    Device {
        device: String,
        name: String,
    },
    Launcher {
        agent: String,
        name: String,
    },
    /// A permission in the enrolment of a trusted app.
    App {
        app: String,
        name: String,
    },
    /// A row that may name any of `names`. `way_out` says what ends it.
    Unreadable {
        what: &'static str,
        id: String,
        names: String,
        way_out: String,
    },
}

impl StillNamed {
    fn unreadable(what: &'static str, id: String, names: &str, way_out: String) -> Self {
        let names = names.to_owned();
        Self::Unreadable {
            what,
            id,
            names,
            way_out,
        }
    }
}

impl fmt::Display for StillNamed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let shown = |text: &str| text.escape_debug().to_string();
        match self {
            Self::Request { id, name } => write!(
                f,
                "the request {} waits for an answer and names \"{}\". Deny it, or let it expire, \
                 then run this again",
                shown(id),
                shown(name)
            ),
            Self::Approved { id, name } => write!(
                f,
                "the call {} of a trusted app is approved, was not sent and names \"{}\". Its \
                 approval ends within 5 minutes: run this again then",
                shown(id),
                shown(name)
            ),
            Self::Native { delegate, name } => write!(
                f,
                "a request of the native controller {} names \"{}\". It ends within 5 minutes: \
                 run this again then",
                shown(delegate),
                shown(name)
            ),
            Self::Delegate { delegate, name } => write!(
                f,
                "the limits of the delegate {} name \"{}\". Change them with `warden-server \
                 delegate configure`, or revoke the delegate",
                shown(delegate),
                shown(name)
            ),
            Self::Device { device, name } => write!(
                f,
                "the device {0} may read with \"{1}\" without asking. `warden-server agent revoke \
                 {0}` ends that, with all else that {0} has",
                shown(device),
                shown(name)
            ),
            Self::Launcher { agent, name } => write!(
                f,
                "a launcher row of the agent {} has the target \"{}\". Remove that row",
                shown(agent),
                shown(name)
            ),
            Self::App { app, name } => write!(
                f,
                "the trusted app {0} is enrolled to ask for calls with \"{1}\". Run \
                 `warden-server launcher configure {0}` with a list that does not name it, or with \
                 [] if its role has ended",
                shown(app),
                shown(name)
            ),
            Self::Unreadable {
                what,
                id,
                names,
                way_out,
            } => write!(
                f,
                "{what} {} cannot be read, so it is not known whether it names {names}. {way_out}",
                shown(id)
            ),
        }
    }
}

/// A rule or a grant that ends with the removed entry `name`.
pub(crate) struct Ended {
    pub name: String,
    pub what: EndedWhat,
}

pub(crate) enum EndedWhat {
    Rule {
        id: Id,
        agent: String,
        state: String,
    },
    Grant {
        id: String,
        agent: String,
        not_after: i64,
    },
}

/// What was read of a table: the rows that name a removed entry, and those that cannot be read.
struct Found<T> {
    named: Vec<T>,
    unreadable: Vec<Damaged>,
}

/// A row that cannot be read, of `agent`.
struct Damaged {
    id: String,
    agent: String,
    /// It is of a trusted app, and `agent` names no agent.
    is_of_app: bool,
}

impl Damaged {
    fn of(row: &PgRow) -> Result<Self, sqlx::Error> {
        Ok(Self {
            id: row.try_get("id")?,
            agent: row.try_get("agent")?,
            is_of_app: row.try_get("is_of_app")?,
        })
    }
}

impl<T> Found<T> {
    const fn new() -> Self {
        Self {
            named: Vec::new(),
            unreadable: Vec::new(),
        }
    }
}

struct NamedRule {
    id: Id,
    agent: String,
    state: String,
    name: String,
}

struct NamedGrant {
    id: String,
    agent: String,
    not_after: i64,
    name: String,
}

/// The current version of each rule that is not deleted. One of a revoked agent that cannot
/// be read, or ended by its ID, gives nothing again, so it is left alone.
async fn rules(
    conn: &mut PgConnection,
    names: &BTreeSet<&str>,
) -> Result<Found<NamedRule>, RequestError> {
    let rows = sqlx::query(
        "SELECT r.id, r.agent, COALESCE(app.name, r.agent) AS whose, r.state, v.scope,
                r.launcher_app IS NOT NULL AS is_of_app,
                COALESCE(a.revoked_at, app.removed_at) IS NOT NULL AS agent_revoked
         FROM automatic_rules r
         LEFT JOIN automatic_rule_versions v ON (v.rule_id, v.revision) = (r.id, r.revision)
         LEFT JOIN agents a ON a.name = r.agent
         LEFT JOIN trusted_apps app ON app.id = r.launcher_app
         WHERE r.state <> 'deleted' ORDER BY r.id",
    )
    .fetch_all(conn)
    .await?;
    let mut found = Found::new();
    for row in rows {
        let is_revoked: bool = row.try_get("agent_revoked")?;
        let scope = row
            .try_get::<Option<String>, _>("scope")?
            .and_then(|stored| RuleScope::decode(&stored).ok());
        let Some(scope) = scope else {
            if !is_revoked {
                found.unreadable.push(Damaged::of(&row)?);
            }
            continue;
        };
        let Some(name) = named_by_rule(&scope.target).filter(|name| names.contains(name)) else {
            continue;
        };
        match parse(&row, "id") {
            Ok(id) => found.named.push(NamedRule {
                id,
                agent: row.try_get("whose")?,
                state: row.try_get("state")?,
                name: name.to_owned(),
            }),
            // It cannot be ended, so it is refused like one that cannot be read.
            Err(_) if !is_revoked => found.unreadable.push(Damaged::of(&row)?),
            Err(_) => {}
        }
    }
    Ok(found)
}

/// The grants that are not over, also those of a later start.
async fn grants(
    conn: &mut PgConnection,
    names: &BTreeSet<&str>,
    now: i64,
) -> Result<Found<NamedGrant>, RequestError> {
    let rows = sqlx::query(
        "SELECT id, agent, FALSE AS is_of_app, not_after, view FROM grants
         WHERE revoked_at IS NULL AND not_after > $1 ORDER BY id",
    )
    .bind(over_by(now))
    .fetch_all(conn)
    .await?;
    let mut found = Found::new();
    for row in rows {
        let Ok(view) = stored_view(row.try_get("view")?) else {
            found.unreadable.push(Damaged::of(&row)?);
            continue;
        };
        if let Some(name) = named_by_grant(&view).filter(|name| names.contains(name)) {
            found.named.push(NamedGrant {
                id: row.try_get("id")?,
                agent: row.try_get("agent")?,
                not_after: row.try_get("not_after")?,
                name: name.to_owned(),
            });
        }
    }
    Ok(found)
}

/// The rules and grants that name a removed entry, all of them read, for [`end_access_to`].
pub(crate) struct ToEnd {
    rules: Vec<NamedRule>,
    grants: Vec<NamedGrant>,
}

/// The rules and live grants that name one of `names`, or all that keeps these from being
/// removed: what else names one, and what cannot be read. `conn` holds the write lock.
///
/// # Errors
/// Storage failures.
pub(crate) async fn what_names(
    conn: &mut PgConnection,
    names: &BTreeSet<&str>,
    now: i64,
) -> Result<Result<ToEnd, Vec<StillNamed>>, RequestError> {
    let all = names
        .iter()
        .map(|name| format!("\"{}\"", name.escape_debug()))
        .collect::<Vec<_>>()
        .join(" or ");
    let rules = rules(&mut *conn, names).await?;
    let grants = grants(&mut *conn, names, now).await?;
    let damaged_rules = rules.unreadable.into_iter();
    let damaged_grants = grants.unreadable.into_iter();
    let mut held: Vec<_> = damaged_rules
        .map(|row| ("the saved rule", row))
        .chain(damaged_grants.map(|row| ("the grant", row)))
        .map(|(what, damaged)| {
            let Damaged {
                id,
                agent,
                is_of_app,
            } = damaged;
            let way_out = if is_of_app {
                "Remove the rule on the Automatic approvals page while the broker runs".to_owned()
            } else {
                let agent = agent.escape_debug();
                format!(
                    "End it on the Access page while the broker runs, or run `warden-server agent \
                     revoke {agent}`, which ends all else that {agent} has"
                )
            };
            StillNamed::unreadable(what, id, &all, way_out)
        })
        .collect();
    held.extend(waiting(&mut *conn, names, now, &all).await?);
    held.extend(approved_calls(&mut *conn, names, now, &all).await?);
    held.extend(set_offline(&mut *conn, names, &all).await?);
    held.extend(enrolled(conn, names, &all).await?);
    Ok(if held.is_empty() {
        Ok(ToEnd {
            rules: rules.named,
            grants: grants.named,
        })
    } else {
        Err(held)
    })
}

/// The requests that wait, of agents and of native controllers, that name one of `names`.
/// `all` is how a row that cannot be read is told of them.
async fn waiting(
    conn: &mut PgConnection,
    names: &BTreeSet<&str>,
    now: i64,
    all: &str,
) -> Result<Vec<StillNamed>, sqlx::Error> {
    let mut held = Vec::new();
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT id, body FROM requests WHERE status = 'pending' AND expires_at > $1 ORDER BY id",
    )
    .bind(over_by(now))
    .fetch_all(&mut *conn)
    .await?;
    for (id, body) in rows {
        let Ok(request) = serde_json::from_str::<CreateRequest>(&body) else {
            let way_out = "Let it expire, then run this again".to_owned();
            held.push(StillNamed::unreadable(
                "the waiting request",
                id,
                all,
                way_out,
            ));
            continue;
        };
        if let Some(name) = named(&request.access).filter(|name| names.contains(name)) {
            held.push(StillNamed::Request {
                id,
                name: name.to_owned(),
            });
        }
    }

    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT delegate, nonce, envelope FROM native_requests
         WHERE state IN ('pending','approved') AND expires > $1 ORDER BY delegate, nonce",
    )
    .bind(over_by(now))
    .fetch_all(&mut *conn)
    .await?;
    for (delegate, nonce, envelope) in rows {
        let Some(intent) = Intent::parse(envelope.as_bytes()) else {
            let id = format!("{nonce} of {delegate}");
            let what = "the request of a native controller";
            let way_out = format!(
                "Let it expire, or run `warden-server delegate revoke {}`",
                delegate.escape_debug()
            );
            held.push(StillNamed::unreadable(what, id, all, way_out));
            continue;
        };
        if let Some(name) = intent.action.named().filter(|name| names.contains(name)) {
            held.push(StillNamed::Native {
                delegate,
                name: name.to_owned(),
            });
        }
    }
    Ok(held)
}

/// The calls of trusted apps that are approved, can still be sent and name one of `names`. The app
/// has the bytes, and a broker that starts while its clock is unusable does not end them. Those of
/// agents name no API secret, and end with the broker.
async fn approved_calls(
    conn: &mut PgConnection,
    names: &BTreeSet<&str>,
    now: i64,
    all: &str,
) -> Result<Vec<StillNamed>, sqlx::Error> {
    // One without its request says as little as one whose request cannot be read.
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT coalesce(r.id, o.operation), r.body
         FROM proxy_operations o LEFT JOIN requests r ON r.id = o.request_id
         WHERE starts_with(o.principal, 'launcher:') AND o.phase = 'approved' AND NOT o.stopped
             AND o.live_until > $1 ORDER BY o.operation",
    )
    .bind(over_by(now))
    .fetch_all(conn)
    .await?;
    let mut held = Vec::new();
    for (id, body) in rows {
        let request = body.and_then(|stored| serde_json::from_str::<CreateRequest>(&stored).ok());
        let Some(request) = request else {
            let way_out = "Its approval ends within 5 minutes: run this again then".to_owned();
            held.push(StillNamed::unreadable(
                "the approved call",
                id,
                all,
                way_out,
            ));
            continue;
        };
        if let Some(name) = named(&request.access).filter(|name| names.contains(name)) {
            held.push(StillNamed::Approved {
                id,
                name: name.to_owned(),
            });
        }
    }
    Ok(held)
}

/// What the operator set offline, or a passkey, that names one of `names` and gives access
/// until it is changed.
async fn set_offline(
    conn: &mut PgConnection,
    names: &BTreeSet<&str>,
    all: &str,
) -> Result<Vec<StillNamed>, sqlx::Error> {
    let mut held = Vec::new();
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT l.delegate, l.policy FROM delegate_limits l JOIN delegates d ON d.name = l.delegate
         WHERE d.revoked IS NULL ORDER BY l.delegate",
    )
    .fetch_all(&mut *conn)
    .await?;
    for (delegate, policy) in rows {
        let Some(limited) = limit_names(&policy) else {
            let what = "the limits of the delegate";
            let way_out = "Replace them with `warden-server delegate configure`, or revoke the \
                           delegate"
                .to_owned();
            held.push(StillNamed::unreadable(what, delegate, all, way_out));
            continue;
        };
        let limited: BTreeSet<_> = limited.into_iter().collect();
        for name in limited {
            if names.contains(name.as_str()) {
                held.push(StillNamed::Delegate {
                    delegate: delegate.clone(),
                    name,
                });
            }
        }
    }

    let owned: Vec<&str> = names.iter().copied().collect();
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT DISTINCT d.agent, d.secret FROM device_reads d JOIN agents a ON a.name = d.agent
         WHERE a.revoked_at IS NULL AND d.secret = ANY($1) ORDER BY d.agent, d.secret",
    )
    .bind(&owned)
    .fetch_all(&mut *conn)
    .await?;
    held.extend(
        rows.into_iter()
            .map(|(device, name)| StillNamed::Device { device, name }),
    );

    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT DISTINCT agent, target FROM proxy_launcher_policy
         WHERE target = ANY($1) ORDER BY agent, target",
    )
    .bind(&owned)
    .fetch_all(conn)
    .await?;
    held.extend(
        rows.into_iter()
            .map(|(agent, name)| StillNamed::Launcher { agent, name }),
    );
    Ok(held)
}

/// What the trusted apps are enrolled to ask for that names one of `names`. Also of an app
/// without the role `launcher`: its rows count again once it has the role again. A removed app
/// gets nothing again, so its rows are left alone.
async fn enrolled(
    conn: &mut PgConnection,
    names: &BTreeSet<&str>,
    all: &str,
) -> Result<Vec<StillNamed>, sqlx::Error> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT a.name, p.permission
         FROM proxy_launcher_policy p JOIN trusted_apps a ON a.id = p.launcher_app
         WHERE a.removed_at IS NULL ORDER BY a.name, p.revision",
    )
    .fetch_all(conn)
    .await?;
    let (mut naming, mut damaged) = (BTreeSet::new(), BTreeSet::new());
    for (app, permission) in rows {
        let Ok(may_ask) = serde_json::from_str::<MayAsk>(&permission) else {
            damaged.insert(app);
            continue;
        };
        if let Some(name) = may_ask.named().filter(|name| names.contains(name)) {
            naming.insert((app, name.to_owned()));
        }
    }
    let naming = naming.into_iter();
    let mut held: Vec<_> = naming
        .map(|(app, name)| StillNamed::App { app, name })
        .collect();
    held.extend(damaged.into_iter().map(|app| {
        let way_out = format!(
            "Replace it with `warden-server launcher configure {}`, or with [] if its role has \
             ended",
            app.escape_debug()
        );
        StillNamed::unreadable("the enrolment of the trusted app", app, all, way_out)
    }));
    Ok(held)
}

/// End what [`what_names`] found at `now`, in the same transaction on `conn`, which holds the
/// write lock. Gives what ends, and its audit entries.
///
/// # Errors
/// Storage failures.
pub(crate) async fn end_access_to(
    conn: &mut PgConnection,
    ToEnd { rules, grants }: ToEnd,
    now: i64,
) -> Result<(Vec<Ended>, Vec<AuditEvent>), RequestError> {
    let (mut ended, mut events) = (Vec::new(), Vec::new());
    // The grants first, so that each says why it ended.
    for grant in grants {
        let revoked = sqlx::query(
            "UPDATE grants SET revoked_at = $1, revoked_by = $2
             WHERE id = $3 AND revoked_at IS NULL RETURNING id, request_id",
        )
        .bind(now)
        .bind(REMOVED)
        .bind(&grant.id)
        .fetch_one(&mut *conn)
        .await?;
        revoke_request_of(&mut *conn, &revoked).await?;
        let whose = format!("the removed entry {}", grant.name.escape_debug());
        events.push(revoked_entry(&revoked, REMOVED, &whose));
        ended.push(Ended {
            name: grant.name,
            what: EndedWhat::Grant {
                id: grant.id,
                agent: grant.agent,
                not_after: grant.not_after,
            },
        });
    }
    // A rule also ends what it gave, which can be a grant that does not name the entry. The
    // grants that are gone after it are the ones it ended.
    let mut live = live_grants(&mut *conn, now).await?;
    for rule in rules {
        let (stopped, _) = end_rule(&mut *conn, &rule.id, "deleted", None, None, now).await?;
        events.extend(stopped);
        let still = live_grants(&mut *conn, now).await?;
        for (id, (agent, not_after)) in live {
            if !still.contains_key(&id) {
                ended.push(Ended {
                    name: rule.name.clone(),
                    what: EndedWhat::Grant {
                        id,
                        agent,
                        not_after,
                    },
                });
            }
        }
        live = still;
        ended.push(Ended {
            name: rule.name,
            what: EndedWhat::Rule {
                id: rule.id,
                agent: rule.agent,
                state: rule.state,
            },
        });
    }
    Ok((ended, events))
}

/// Each grant that is not over, with its agent and end.
async fn live_grants(
    conn: &mut PgConnection,
    now: i64,
) -> Result<HashMap<String, (String, i64)>, sqlx::Error> {
    let rows: Vec<(String, String, i64)> = sqlx::query_as(
        "SELECT id, agent, not_after FROM grants WHERE revoked_at IS NULL AND not_after > $1",
    )
    .bind(over_by(now))
    .fetch_all(conn)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(id, agent, not_after)| (id, (agent, not_after)))
        .collect())
}
