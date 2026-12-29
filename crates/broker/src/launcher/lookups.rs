//! What a registration tells a launcher of the places that its project may reach, so that its tools
//! know which calls to bring to warden: the origin of each service, and the host and port of each
//! SSH target. For a project that may sign commits also whose signature that is, for git's
//! configuration. Only what is enrolled for the project is looked up, and no value is asked for.
//!
//! Whoever calls [`look_up`] for an app holds an [`AppLookup`](crate::load::AppLookup) meanwhile.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::time::Duration;

use futures_util::{StreamExt as _, TryStreamExt as _, stream};
use tokio::sync::Semaphore;
use warden_broker_proto::launch::{CommitLookup, ServiceLookup, SshLookup};
use warden_broker_proto::{SecretName, TargetName, UnixUser};

use super::enrolment::{Enrolment, MayAsk};
use crate::policy::{CommitSigner, PolicyError, SecretBackend};

/// The most items that are looked up at once for one registration, of all kinds together.
const AT_ONCE: usize = 8;

/// The longest that all of them may take together, as for the reads for one commit signature: the
/// launcher must hear the refusal before it gives up.
const LIMIT: Duration = Duration::from_secs(20);

/// What `reading` found, unless it takes longer than [`LIMIT`]. It is given up then, with whatever
/// place its caller holds for it.
///
/// # Errors
/// Those of `reading`, and [`PolicyError::Unavailable`] if it is not done in time.
pub(crate) async fn in_time<T>(
    reading: impl Future<Output = Result<T, PolicyError>>,
) -> Result<T, PolicyError> {
    tokio::time::timeout(LIMIT, reading)
        .await
        .unwrap_or_else(|_| {
            Err(PolicyError::Unavailable(format!(
                "the reads for a launcher took more than {} s",
                LIMIT.as_secs()
            )))
        })
}

/// The longest origin or host that is told. No host name is longer than 253 bytes.
const MAX_PLACE: usize = 300;

/// How many of those that were left out for one reason the log names.
const NAMED: usize = 3;

/// The places that a project may reach.
pub(crate) struct Lookups {
    pub(crate) services: Vec<ServiceLookup>,
    pub(crate) ssh: Vec<SshLookup>,
    pub(crate) commit: Option<CommitLookup>,
}

/// The items that an enrolment names, each once, in the order of its entries.
#[derive(Default)]
struct Named {
    services: Vec<SecretName>,
    /// With the users of each.
    targets: Vec<(TargetName, Vec<UnixUser>)>,
    /// Whether commits may be signed. There is one signer, so no name.
    commits: bool,
}

impl Named {
    /// At most as many reads as the enrolment has entries, of which it has at most 1024.
    fn of(enrolment: &Enrolment) -> Self {
        let mut named = Self::default();
        let mut services = HashSet::new();
        let mut targets = HashMap::new();
        for permission in enrolment.may_ask() {
            match permission {
                MayAsk::Api { service, .. } => {
                    if services.insert(service) {
                        named.services.push(service.clone());
                    }
                }
                MayAsk::Ssh { target, user } => {
                    let at = *targets.entry(target).or_insert_with(|| {
                        named.targets.push((target.clone(), Vec::new()));
                        named.targets.len() - 1
                    });
                    if let Some((_, users)) = named.targets.get_mut(at) {
                        users.push(user.clone());
                    }
                }
                MayAsk::Commit {} => named.commits = true,
                MayAsk::Github { .. } | MayAsk::Fetch {} | MayAsk::Push { .. } => {}
            }
        }
        named
    }
}

/// Something that the launcher is not told of, though the backend has it.
struct LeftOut {
    what: String,
    /// Names no value of an item.
    why: Cow<'static, str>,
}

/// What came of the lookup of one item. Without anything in it the item is not there.
struct Found<T> {
    told: Vec<T>,
    left_out: Vec<LeftOut>,
}

impl<T> Found<T> {
    const fn nothing() -> Self {
        Self {
            told: Vec::new(),
            left_out: Vec::new(),
        }
    }

    fn told(what: T) -> Self {
        Self {
            told: vec![what],
            left_out: Vec::new(),
        }
    }

    fn left_out(what: String, why: impl Into<Cow<'static, str>>) -> Self {
        let why = why.into();
        Self {
            told: Vec::new(),
            left_out: vec![LeftOut { what, why }],
        }
    }

    /// What is told of all of `each`. What was left out goes to `left_out`.
    fn collect(each: Vec<Self>, left_out: &mut Vec<LeftOut>) -> Vec<T> {
        let mut told = Vec::new();
        for found in each {
            told.extend(found.told);
            left_out.extend(found.left_out);
        }
        told
    }
}

/// Look up in `backend` what `enrolment` names. What cannot be used is left out, and the log says so
/// in one line for all of it. What is not there is left out silently.
///
/// # Errors
/// [`PolicyError::Unavailable`] if the backend does not answer, or not in time, or cannot read one
/// of the items.
pub(crate) async fn look_up(
    backend: &dyn SecretBackend,
    enrolment: &Enrolment,
) -> Result<Lookups, PolicyError> {
    let Named {
        services,
        targets,
        commits,
    } = Named::of(enrolment);
    let places = &Semaphore::new(AT_ONCE);
    let reading = async {
        tokio::try_join!(
            async {
                if commits {
                    placed(places, commit_signer(backend)).await
                } else {
                    Ok(Found::nothing())
                }
            },
            stream::iter(services)
                .map(|name| placed(places, service(backend, name)))
                .buffered(AT_ONCE)
                .try_collect::<Vec<_>>(),
            stream::iter(targets)
                .map(|(name, users)| placed(places, target(backend, name, users)))
                .buffered(AT_ONCE)
                .try_collect::<Vec<_>>(),
        )
    };
    let (commit, services, ssh) = in_time(reading).await?;
    let mut left_out = Vec::new();
    let found = Lookups {
        services: Found::collect(services, &mut left_out),
        ssh: Found::collect(ssh, &mut left_out),
        commit: Found::collect(vec![commit], &mut left_out).pop(),
    };
    if !left_out.is_empty() {
        tracing::warn!(
            project = %enrolment.project,
            left_out = left_out.len(),
            why = %reasons(&left_out),
            "a launcher is not told of everything that its project is enrolled for"
        );
    }
    Ok(found)
}

/// `read`, once it has one of `places`.
async fn placed<T>(
    places: &Semaphore,
    read: impl Future<Output = Result<T, PolicyError>>,
) -> Result<T, PolicyError> {
    let _place = places.acquire().await.map_err(|_| {
        PolicyError::Unavailable("the lookups for a launch were given up".to_owned())
    })?;
    read.await
}

/// Each reason in `left_out`, with how many it holds for and the first [`NAMED`] of them.
fn reasons(left_out: &[LeftOut]) -> String {
    let mut by_reason: Vec<(&str, Vec<&str>)> = Vec::new();
    for LeftOut { what, why } in left_out {
        match by_reason.iter_mut().find(|(reason, _)| reason == why) {
            Some((_, all)) => all.push(what),
            None => by_reason.push((why, vec![what])),
        }
    }
    let lines = by_reason.iter().map(|(why, all)| {
        let more = if all.len() > NAMED { ", …" } else { "" };
        let named: Vec<&str> = all.iter().take(NAMED).copied().collect();
        format!("{why}: {} ({}{more})", all.len(), named.join(", "))
    });
    lines.collect::<Vec<_>>().join("; ")
}

/// The item that `read` found for `what`, or what came of the lookup without it.
fn usable<T, U>(
    what: &str,
    read: Result<T, PolicyError>,
) -> Result<Result<T, Found<U>>, PolicyError> {
    match read {
        Ok(item) => Ok(Ok(item)),
        Err(PolicyError::NotFound(_) | PolicyError::UnknownSecret(_)) => Ok(Err(Found::nothing())),
        Err(e @ PolicyError::Unavailable(_)) => Err(e),
        // Which field is at fault is in the report of doctor.
        Err(_) => {
            let why = "the item cannot be used";
            Ok(Err(Found::left_out(what.to_owned(), why)))
        }
    }
}

/// Where the service `name` is. Not for one that offers a provider's API: no call of an app could
/// use it, as none of a delegate can.
async fn service(
    backend: &dyn SecretBackend,
    name: SecretName,
) -> Result<Found<ServiceLookup>, PolicyError> {
    let what = format!("service {name}");
    let policy = match usable(&what, backend.api_secret(&name).await)? {
        Ok(policy) => policy,
        Err(without) => return Ok(without),
    };
    let origin = policy.origin.ascii_serialization();
    let why = if policy.is_provider() {
        "it stands for the API of a provider"
    } else if policy.name != name {
        "the item has another name"
    } else if origin.len() > MAX_PLACE {
        "the origin is too long"
    } else {
        return Ok(Found::told(ServiceLookup {
            service: name,
            origin,
        }));
    };
    Ok(Found::left_out(what, why))
}

/// Where the SSH target `name` is, for each of `users` that it takes.
async fn target(
    backend: &dyn SecretBackend,
    name: TargetName,
    users: Vec<UnixUser>,
) -> Result<Found<SshLookup>, PolicyError> {
    let what = format!("target {name}");
    let policy = match usable(&what, backend.ssh_target(&name).await)? {
        Ok(policy) => policy,
        Err(without) => return Ok(without),
    };
    let why = if policy.name != name {
        "the item has another name"
    } else if policy.host_keys.is_empty() {
        "the target has no host keys"
    } else if policy.host.len() > MAX_PLACE {
        "the host is too long"
    } else {
        let (taken, refused): (Vec<_>, Vec<_>) = users
            .into_iter()
            .partition(|user| policy.users.contains(user));
        return Ok(Found {
            told: taken
                .into_iter()
                .map(|user| SshLookup {
                    target: name.clone(),
                    user,
                    host: policy.host.clone(),
                    port: policy.port,
                })
                .collect(),
            left_out: refused
                .iter()
                .map(|user| LeftOut {
                    what: format!("{user} on {what}"),
                    why: Cow::Borrowed("the target does not take the user"),
                })
                .collect(),
        });
    };
    Ok(Found::left_out(what, why))
}

/// Who signs commits, unless no key could sign one or its item does not say whose it is.
async fn commit_signer(backend: &dyn SecretBackend) -> Result<Found<CommitLookup>, PolicyError> {
    match backend.commit_signer().await {
        Ok(CommitSigner {
            name,
            email,
            public_key,
        }) => Ok(Found::told(CommitLookup {
            name,
            email,
            public_key,
        })),
        Err(PolicyError::NoCommitSigningKey) => Ok(Found::nothing()),
        Err(e @ PolicyError::Unavailable(_)) => Err(e),
        // It names the item and the field, and quotes neither. Doctor does not look at who signs.
        Err(e) => {
            let why = format!("a launcher is not told who signs commits, as {e}");
            Ok(Found::left_out("the commit signer".to_owned(), why))
        }
    }
}
