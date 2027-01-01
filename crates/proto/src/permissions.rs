//! What an agent will need, asked about before it starts. A need names a type of permission
//! and how long it is needed, never one call. `POST /v1/permissions/check` answers each need
//! from what the broker knows at that moment: it is a snapshot, and promises nothing for later.

use serde::{Deserialize, Serialize};

use crate::launch::call::CallAccess;
use crate::operation::{OperationAccess, Provider};
use crate::release::{CommitId, ReleaseCount, ReleaseTag, RepoName};
use crate::signing::MAX_TARGET_LEN;
use crate::{
    Access, GithubTokenAccess, Id, ParseError, SecretName, TargetName, TrustedAppAccess, UnixUser,
    Window,
};

/// Most needs in one call.
pub const MAX_NEEDS: usize = 20;

/// The type of permission that calls through `warden launch` need, in the terms of an
/// automatic approval rule for them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperationPermission {
    /// Target the calls go to.
    pub target: TargetName,
    /// Project of the launches.
    pub project: Id,
    /// Repository of the launches, in lower case.
    pub repository: RepoName,
    /// Where the calls take effect.
    pub provider: Provider,
    /// What the calls do, by the broker's name for it, as in
    /// [`OperationAccess::action`](crate::operation::OperationAccess::action).
    pub action: serde_json::Value,
    /// The one thing that the action names, such as a job. Absent for an action that names
    /// none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    /// Whether a deployment also returns the log of a task.
    #[serde(default)]
    pub logs: bool,
}

impl OperationPermission {
    /// The kind of permission and its target, such as `Nomad permission on cluster`.
    #[must_use]
    pub fn kind(&self) -> String {
        format!("{} permission on {}", self.provider.name(), self.target)
    }

    /// Checks the form of what an agent sends.
    ///
    /// # Errors
    /// The first field that fails, without quoting it.
    pub fn check_new(&self) -> Result<(), ParseError> {
        self.provider.check_ahead()?;
        if self
            .repository
            .as_str()
            .bytes()
            .any(|b| b.is_ascii_uppercase())
        {
            return Err(invalid("the repository must be in lower case"));
        }
        if self.resource.as_ref().is_some_and(|name| {
            !(1..=MAX_TARGET_LEN).contains(&name.len())
                || !name.bytes().all(|b| b.is_ascii_graphic())
        }) {
            return Err(invalid(
                "the resource must be printable ASCII without spaces",
            ));
        }
        Ok(())
    }
}

/// [`Access`], read without ignoring a field that it does not know. The compiler checks that
/// each kind here is one of [`Access`] with the same fields. A test checks that none is missing.
#[derive(Deserialize)]
#[serde(
    remote = "Access",
    tag = "kind",
    rename_all = "lowercase",
    deny_unknown_fields
)]
enum StrictAccess {
    Ssh {
        target: TargetName,
        user: UnixUser,
        public_key: String,
    },
    Api {
        secret: SecretName,
        #[serde(default)]
        methods: Option<Vec<String>>,
        #[serde(default)]
        path_prefix: Option<String>,
    },
    #[serde(rename = "commit_signing")]
    CommitSigning {},
    #[serde(rename = "github_token")]
    GithubToken(GithubTokenAccess),
    Release {
        repository: RepoName,
        tag: ReleaseTag,
        commit: CommitId,
    },
    #[serde(rename = "release_permission")]
    ReleasePermission {
        repository: RepoName,
        count: ReleaseCount,
    },
    Operation(Box<OperationAccess>),
    Permission(Box<OperationPermission>),
    #[serde(rename = "trusted_app")]
    TrustedApp(Box<TrustedAppAccess>),
    Call(Box<CallAccess>),
}

/// One permission, and how long it is needed from now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Need {
    /// The permission, in the words of a request for it. A field that the kind does not have
    /// is refused, unlike in a request: the answer would be about something else.
    #[serde(deserialize_with = "StrictAccess::deserialize")]
    pub access: Access,
    /// Seconds, in whole minutes, within the limits of a [`Window`].
    pub secs: u32,
}

impl Need {
    /// How long it is needed, as a request for it says it.
    ///
    /// # Errors
    /// The seconds are no valid [`Window`].
    pub fn window(&self) -> Result<Window, ParseError> {
        Window::from_secs(i64::from(self.secs))
    }
}

/// From one to [`MAX_NEEDS`] needs, each of a form that a new request may have.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<Need>", into = "Vec<Need>")]
pub struct Needs(Vec<Need>);

impl Needs {
    /// The needs, in the order they were given.
    #[must_use]
    pub fn as_slice(&self) -> &[Need] {
        &self.0
    }
}

impl TryFrom<Vec<Need>> for Needs {
    type Error = ParseError;

    fn try_from(needs: Vec<Need>) -> Result<Self, Self::Error> {
        if !(1..=MAX_NEEDS).contains(&needs.len()) {
            return Err(invalid("name between 1 and 20 permissions"));
        }
        for need in &needs {
            need.window()?;
            need.access.check_new()?;
        }
        Ok(Self(needs))
    }
}

impl From<Needs> for Vec<Need> {
    fn from(needs: Needs) -> Self {
        needs.0
    }
}

/// Body of `POST /v1/permissions/check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckRequest {
    /// What to check.
    pub needs: Needs,
}

/// Response to a [`CheckRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckResponse {
    /// One answer for each need, in the same order.
    pub answers: Vec<Answer>,
    /// What else there is to know of some of the needs. Absent if there is nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<Note>,
}

/// What the agent should know of a permission whatever the answer: that its calls to AWS would be
/// sent with the whole role, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Note {
    /// The place of the need in the list, from 0.
    pub need: usize,
    /// For the agent.
    pub text: String,
}

/// What the agent would get if it used or requested the permission now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "answer", rename_all = "snake_case")]
pub enum Answer {
    /// Allowed for all of the asked time, without the owner.
    Allowed {
        /// When it ends, Unix seconds. `None` if it has no end.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        until: Option<i64>,
    },
    /// A request for it waits for the owner.
    Pending {
        /// That request.
        id: Id,
    },
    /// The owner has to approve it.
    NeedsApproval,
    /// Asking the owner now would not give it.
    Impossible {
        /// Why, for the agent.
        reason: String,
        /// The need itself is wrong, such as an operation of AWS that does not exist: the agent
        /// has to name it in another way.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        misnamed: bool,
    },
}

const fn invalid(reason: &'static str) -> ParseError {
    ParseError::new("permissions", reason)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn operation(change: impl FnOnce(&mut Value)) -> Value {
        let mut access = json!({
            "kind": "permission", "target": "cluster", "project": "1".repeat(32),
            "repository": "example/service",
            "provider": {"nomad": {"namespace": "default", "region": "global"}},
            "action": {"nomad": "deploy_job"}, "resource": "web",
        });
        change(&mut access);
        json!({"access": access, "secs": 3600})
    }

    fn parse(needs: &[Value]) -> Result<CheckRequest, serde_json::Error> {
        serde_json::from_value(json!({ "needs": needs }))
    }

    #[test]
    fn takes_from_one_to_twenty_needs() {
        let need = json!({"access": {"kind": "commit_signing"}, "secs": 3600});
        for (count, taken) in [(0, false), (1, true), (20, true), (21, false)] {
            let needs = vec![need.clone(); count];
            assert_eq!(parse(&needs).is_ok(), taken, "{count} needs");
        }
    }

    #[test]
    fn refuses_a_need_that_no_request_could_ask_for() {
        let signing = |secs: i64| json!({"access": {"kind": "commit_signing"}, "secs": secs});
        let set = |field: &'static str, value: Value| operation(|access| access[field] = value);
        let releases = |count: i64| {
            let access = json!({"kind": "release_permission", "repository": "example/service",
                "count": count});
            json!({"access": access, "secs": 3600})
        };
        let year = 365 * 24 * 60 * 60;
        for (need, taken) in [
            (signing(60), true),
            (signing(year), true),
            (signing(0), false),
            (signing(61), false),
            (signing(year + 60), false),
            (operation(|_| {}), true),
            (set("logs", json!(true)), true),
            (set("resource", Value::Null), true),
            (set("resource", json!("")), false),
            (set("resource", json!("web\u{202e}bew")), false),
            (set("repository", json!("Example/service")), false),
            (
                set(
                    "provider",
                    json!({"nomad": {"namespace": "a b", "region": "global"}}),
                ),
                false,
            ),
            // The broker has what is left out from the target.
            (set("provider", json!({"aws": {}})), true),
            (
                set("provider", json!({"aws": {"region": "eu-west-1"}})),
                true,
            ),
            (set("provider", json!({"aws": {"region": "EU"}})), false),
            (
                set("provider", json!({"aws": {"account": "123456789012"}})),
                false,
            ),
            (set("other", json!(1)), false),
            (releases(0), false),
            (releases(1), true),
            (releases(20), true),
            (releases(21), false),
        ] {
            let parsed = parse(std::slice::from_ref(&need));
            assert_eq!(parsed.is_ok(), taken, "{need}");
        }
    }

    /// A sample of the kind after that of `last`, or of the first. The match names every kind,
    /// so a new one does not compile until it has its place here.
    fn sample_after(last: Option<&Access>) -> Option<Value> {
        let Some(last) = last else {
            return Some(
                json!({"kind": "ssh", "target": "pi", "user": "deploy", "public_key": "key"}),
            );
        };
        Some(match last {
            Access::Ssh { .. } => json!({"kind": "api", "secret": "home-api"}),
            Access::Api { .. } => json!({"kind": "commit_signing"}),
            Access::CommitSigning {} => {
                json!({"kind": "github_token", "repositories": ["example/service"]})
            }
            Access::GithubToken(_) => json!({"kind": "release", "repository": "example/service",
                "tag": "v1.2.3", "commit": "1".repeat(40)}),
            Access::Release { .. } => json!({"kind": "release_permission",
                "repository": "example/service", "count": 2}),
            Access::ReleasePermission { .. } => json!({"kind": "operation","target": "cluster",
                "provider": {"nomad": {"namespace": "default", "region": "global"}},
                "repository": "example/service", "project": "1".repeat(32), "transport": "http",
                "method": "PUT", "path": "/v1/jobs", "digest": "1".repeat(64),
                "generation": "2".repeat(32), "deployment": false, "logs": false}),
            Access::Operation(_) => operation(|_| {}).get("access")?.clone(),
            Access::Permission(_) => json!({"kind": "trusted_app", "app": "desk-app",
                "role": "launcher", "public_key": "key", "proof": "proof"}),
            Access::TrustedApp(_) => json!({"kind": "call", "app": "1".repeat(32),
                "project": "2".repeat(32), "project_label": "service",
                "repository": "example/service", "session": "3".repeat(32),
                "generation": "4".repeat(32), "digest": "5".repeat(64),
                "action": {"kind": "github", "method": "POST",
                    "path": "/repos/example/service/issues", "right": "issues:write"}}),
            Access::Call(_) => return None,
        })
    }

    #[test]
    fn a_need_can_name_each_kind_of_access() {
        let mut last = None;
        while let Some(sample) = sample_after(last.as_ref()) {
            let access: Access = serde_json::from_value(sample.clone()).unwrap();
            let need = json!({"access": sample, "secs": 3600});
            let need: Need = serde_json::from_value(need).unwrap();
            assert_eq!(need.access, access);
            last = Some(access);
        }
    }

    #[test]
    fn refuses_an_unknown_field_of_each_kind_by_its_name() {
        let permission = operation(|_| {}).get("access").unwrap().clone();
        for access in [
            json!({"kind": "ssh", "target": "pi", "user": "deploy", "public_key": "key"}),
            json!({"kind": "api", "secret": "home-api", "methods": ["GET"], "path_prefix": null}),
            json!({"kind": "commit_signing"}),
            json!({"kind": "github_token", "repositories": ["example/service"]}),
            json!({"kind": "release", "repository": "example/service", "tag": "v1.2.3",
                "commit": "1".repeat(40)}),
            json!({"kind": "release_permission", "repository": "example/service", "count": 2}),
            permission,
        ] {
            let mut need = json!({"access": access, "secs": 3600});
            parse(std::slice::from_ref(&need)).unwrap();
            let fields = need.get_mut("access").and_then(Value::as_object_mut);
            fields.unwrap().insert("method".to_owned(), json!(["POST"]));
            let refused = parse(&[need]).unwrap_err().to_string();
            assert!(refused.contains("`method`"), "{access}: {refused}");
        }
    }

    #[test]
    fn answers_keep_their_form_on_the_wire() {
        let id = "a".repeat(32);
        for (answer, wire) in [
            (
                Answer::Allowed { until: Some(7) },
                json!({"answer": "allowed", "until": 7}),
            ),
            (
                Answer::Allowed { until: None },
                json!({"answer": "allowed"}),
            ),
            (
                Answer::Pending {
                    id: id.parse().unwrap(),
                },
                json!({"answer": "pending", "id": id}),
            ),
            (Answer::NeedsApproval, json!({"answer": "needs_approval"})),
            (
                Answer::Impossible {
                    reason: "unknown target".to_owned(),
                    misnamed: false,
                },
                json!({"answer": "impossible", "reason": "unknown target"}),
            ),
            (
                Answer::Impossible {
                    reason: "unknown operation".to_owned(),
                    misnamed: true,
                },
                json!({"answer": "impossible", "reason": "unknown operation", "misnamed": true}),
            ),
        ] {
            assert_eq!(serde_json::to_value(&answer).unwrap(), wire);
            assert_eq!(serde_json::from_value::<Answer>(wire).unwrap(), answer);
        }
    }
}
