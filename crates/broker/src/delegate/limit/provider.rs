//! Operator policy inspection. This does not issue a grant or establish
//! that an installation, role or cluster will accept an operation.
use super::{AppState, DelegateName, Failure, Permission, RepoName, TargetName, current, intent};
use serde::Deserialize;
use serde_json::{Value, json};
use warden_broker_proto::github_permissions::Permission as GithubRight;

fn valid_resource(value: &str) -> bool {
    if value == "*" {
        return true;
    }
    if value.len() > 1024 || !value.bytes().all(|b| b.is_ascii_graphic()) {
        return false;
    }
    let Some(tail) = value.strip_prefix("arn:aws:") else {
        return false;
    };
    let mut fields = tail.splitn(4, ':');
    let segment = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    fields.next().is_some_and(|s| !s.is_empty() && segment(s))
        && fields.next().is_some_and(segment)
        && fields.next().is_some_and(|s| {
            s.is_empty() || s == "*" || (s.len() == 12 && s.bytes().all(|b| b.is_ascii_digit()))
        })
        && fields.next().is_some_and(|s| !s.is_empty())
}

impl Permission {
    // A well-formed name remains requestable when a service grows. Only
    // reviewed rights can be shared across launches.
    pub(super) fn risk(&self) -> Option<bool> {
        match self {
            Self::Github { right } => Some(right.parse::<GithubRight>().ok()?.is_sensitive()),
            Self::Aws {
                action, resource, ..
            } => {
                use warden_broker_proto::aws_policy::{action_is_sensitive, valid_action};
                (action.len() <= 256
                    && !action.contains(['*', '?'])
                    && valid_action(action)
                    && valid_resource(resource))
                .then(|| action_is_sensitive(action))
            }
            Self::NomadAcl { right, .. } => {
                let (kind, name) = right.split_once(':')?;
                (matches!(kind, "policy" | "role")
                    && (1..=128).contains(&name.len())
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
                .then_some(true)
            }
            _ => None,
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Selection {
    Github {
        rights: Vec<String>,
    },
    Aws {
        target: TargetName,
        resource: String,
        actions: Vec<String>,
    },
    NomadAcl {
        target: TargetName,
        rights: Vec<String>,
    },
}

pub(super) fn nomad_rights(
    target: &TargetName,
    rights: &[String],
) -> Result<Vec<Permission>, Failure> {
    Selection::NomadAcl {
        target: target.clone(),
        rights: rights.to_vec(),
    }
    .expand()
}

pub(super) fn aws_rights(r: &intent::AwsRequest) -> Result<Vec<Permission>, Failure> {
    Selection::Aws {
        target: r.target.clone(),
        actions: r.actions.clone(),
        resource: r.resource.clone(),
    }
    .expand()
}

impl Selection {
    fn expand(self) -> Result<Vec<Permission>, Failure> {
        let ordered = |rights: &[String]| {
            (1..=64).contains(&rights.len())
                && rights.windows(2).all(|pair| matches!(pair,[a,b] if a<b))
        };
        match self {
            Self::Github { rights } if ordered(&rights) => {
                let mut names = std::collections::HashSet::new();
                if !rights
                    .iter()
                    .all(|r| r.split_once(':').is_some_and(|(n, _)| names.insert(n)))
                {
                    return Err(Failure::Invalid);
                }
                Ok(rights
                    .into_iter()
                    .map(|right| Permission::Github { right })
                    .collect())
            }
            Self::Aws {
                target,
                resource,
                actions,
            } if ordered(&actions) => Ok(actions
                .into_iter()
                .map(|action| Permission::Aws {
                    target: target.clone(),
                    resource: resource.clone(),
                    action,
                })
                .collect()),
            Self::NomadAcl { target, rights } if ordered(&rights) => Ok(rights
                .into_iter()
                .map(|right| Permission::NomadAcl {
                    target: target.clone(),
                    right,
                })
                .collect()),
            _ => Err(Failure::Invalid),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Query {
    project: String,
    repository: RepoName,
    session: String,
    generation: String,
    selection: Selection,
}

pub(in crate::delegate) async fn preview(
    state: &AppState,
    name: &DelegateName,
    bytes: &[u8],
) -> Result<Value, Failure> {
    let q: Query = serde_json::from_slice(bytes).map_err(|_| Failure::Invalid)?;
    let ids = [&q.project, &q.session, &q.generation];
    if !ids
        .iter()
        .enumerate()
        .all(|(i, s)| intent::uuid(s) && !ids[..i].contains(s))
    {
        return Err(Failure::Invalid);
    }
    let required = q.selection.expand()?;
    let (revision, scopes) = current(state, name).await?;
    let mut sensitive = false;
    for permission in &required {
        sensitive |= permission.risk().ok_or(Failure::Invalid)?;
        if !scopes.iter().any(|s| {
            s.matches(&q.project, &q.repository, &q.session, &q.generation)
                && s.permission == *permission
        }) {
            return Err(Failure::Denied);
        }
    }
    Ok(json!({"revision":revision,"sensitive":sensitive,"permissions":required}))
}
