//! v1 controller envelopes contain only bounded resource and identity metadata.
//! Exact payloads (including commands) are checked at use and are never stored.
use crate::policy::check_path_prefix;
use serde::{Deserialize, Serialize};
use warden_broker_proto::{SecretName, TargetName, UnixUser, release::RepoName};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum Provider {
    Claude,
    Codex,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Action {
    Aws {
        request: AwsRequest,
    },
    Nomad {
        request: NomadRequest,
        rights: Vec<String>,
    },
    NomadApi {
        target: TargetName,
        rights: Vec<String>,
        method: String,
        path: String,
    },
    GithubRest {
        method: String,
        path: String,
        right: String,
    },
    Github {
        method: String,
        path: String,
        right: String,
    },
    Fetch {},
    Push {},
    Api {
        secret: SecretName,
        method: String,
        path: String,
    },
    Ssh {
        target: TargetName,
        user: UnixUser,
    },
    Commit {},
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Intent {
    pub version: u8,
    pub session: String,
    pub generation: String,
    pub provider: Provider,
    pub project: String,
    pub nonce: String,
    pub issued: i64,
    pub expires: i64,
    pub repository: RepoName,
    pub action: Action,
    pub digest: String,
}

fn lower(byte: u8) -> bool {
    byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)
}

pub(super) fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            14 => b == b'4',
            19 => matches!(b, b'8' | b'9' | b'a' | b'b'),
            _ => lower(b),
        })
}
pub(super) fn path(p: &str) -> bool {
    p.len() <= 512 && !p.contains('%') && check_path_prefix(p).is_ok()
}
pub(super) fn method(m: &str) -> bool {
    matches!(m, "GET" | "HEAD" | "POST" | "PUT" | "PATCH" | "DELETE")
}
/// Parse rights independently of the operation classifier. Only operator
/// ceilings can offer a right. Sensitive ones still require a passkey.
pub(super) fn level(right: &str) -> Option<warden_broker_proto::github_permissions::Level> {
    let permission = right
        .parse::<warden_broker_proto::github_permissions::Permission>()
        .ok()?;
    (!permission.is_sensitive()).then_some(permission.level())
}

pub(super) fn github_route(repo: &RepoName, verb: &str, route: &str) -> bool {
    method(verb) && path(route) && route.starts_with(&format!("/repos/{repo}/"))
}

fn rest_rights(selection: &str) -> bool {
    use warden_broker_proto::github_permissions::PermissionSet;
    let mut last = "";
    selection.split(',').all(|right| {
        let valid = last < right && level(right).is_some();
        last = right;
        valid
    }) && PermissionSet::parse(selection).is_ok()
}

fn rights(r: &str, method: &str, graph: bool) -> bool {
    let mut previous = "";
    let mut writes = false;
    if r.len() > 1024 {
        return false;
    }
    for right in r.split(',') {
        let Some(rank) = level(right) else {
            return false;
        };
        if previous >= right {
            return false;
        }
        writes |= rank == warden_broker_proto::github_permissions::Level::Write;
        previous = right;
    }
    if writes {
        matches!(method, "POST" | "PATCH" | "PUT")
    } else {
        method == "GET" || graph
    }
}
pub(super) fn under(p: &str, prefix: &str) -> bool {
    p == prefix
        || p.strip_prefix(prefix)
            .is_some_and(|suffix| prefix.ends_with('/') || suffix.starts_with('/'))
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AwsRequest {
    pub target: TargetName,
    pub actions: Vec<String>,
    pub resource: String,
    pub method: String,
    pub path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NomadRequest {
    pub target: TargetName,
    pub namespace: TargetName,
    pub job: TargetName,
    pub operation: NomadOperation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub(super) enum NomadOperation {
    Status,
    Dispatch,
}

impl NomadOperation {
    pub(super) fn label(self) -> &'static str {
        match self {
            Self::Status => "status",
            Self::Dispatch => "dispatch",
        }
    }
}

impl Action {
    pub(super) fn valid(&self, repo: &RepoName) -> bool {
        match self {
            Self::Aws { request: r } => {
                method(&r.method) && path(&r.path) && super::limit::valid_aws(r)
            }
            Self::GithubRest {
                method,
                path,
                right,
            } => github_route(repo, method, path) && rest_rights(right),
            Self::Github {
                method: m,
                path: p,
                right,
            } => {
                let graph = m == "POST" && p == "/graphql";
                path(p) && (graph || under(p, &format!("/repos/{repo}"))) && rights(right, m, graph)
            }
            Self::Api {
                method: m, path: p, ..
            } => path(p) && method(m),
            Self::Nomad { request, rights } => super::limit::valid_nomad(&request.target, rights),
            Self::NomadApi {
                target,
                rights,
                method: m,
                path: p,
            } => {
                super::limit::valid_nomad(target, rights)
                    && method(m)
                    && path(p)
                    && p.starts_with("/v1/")
            }
            Self::Fetch {} | Self::Push {} | Self::Ssh { .. } | Self::Commit {} => true,
        }
    }
    pub(super) fn resource(&self) -> String {
        match self {
            Self::Aws { request } => {
                format!("aws {} {}", request.target, request.actions.join(","))
            }
            Self::NomadApi {
                target,
                rights,
                method,
                ..
            } => format!("nomad_api {target} {method} {}", rights.join(",")),
            Self::Nomad { request, rights } => format!(
                "nomad {} {}/{} {} {}",
                request.target,
                request.namespace,
                request.job,
                request.operation.label(),
                rights.join(",")
            ),
            Self::GithubRest {
                method,
                path,
                right,
            } => format!(
                "github_rest {method} {} {right}",
                super::requests::digest(path.as_bytes())
            ),
            Self::Github { right, .. } => format!("github {right}"),
            Self::Api { secret, method, .. } => format!("api {secret} {method}"),
            Self::Ssh { target, user } => format!("ssh {target} {user}"),
            Self::Fetch {} => "fetch".into(),
            Self::Push {} => "push".into(),
            Self::Commit {} => "commit".into(),
        }
    }
}

impl Intent {
    pub(super) fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > 16384 {
            return None;
        }
        let v: Self = serde_json::from_slice(bytes).ok()?;
        let ids = [&v.session, &v.generation, &v.project, &v.nonce];
        (v.version == 1
            && ids
                .iter()
                .enumerate()
                .all(|(i, s)| uuid(s) && !ids[..i].contains(s))
            && v.issued > 0
            && (1..=300).contains(&v.expires.checked_sub(v.issued)?)
            && !v
                .repository
                .as_str()
                .bytes()
                .any(|b| b.is_ascii_uppercase())
            && v.digest.len() == 64
            && v.digest.bytes().all(lower)
            && v.action.valid(&v.repository))
        .then_some(v)
    }
    pub(super) fn live(&self, now: i64) -> bool {
        self.issued <= now && now < self.expires
    }
}

/// Whether a request is structurally valid at `now`. This never authorizes
/// the operation. Exposed for the protocol conformance and fuzz suites.
#[must_use]
pub fn valid_envelope(bytes: &[u8], now: i64) -> bool {
    Intent::parse(bytes).is_some_and(|v| v.live(now))
}
