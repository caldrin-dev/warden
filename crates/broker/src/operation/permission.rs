//! The type of permission that a call needs: an action, and what it is done to. An
//! automatic approval rule covers one of these in one [`Place`], never one call. A provider's
//! adapter names it from the call.
//!
//! What the owner is told that a call or a rule can do comes from the action and its place alone,
//! so that no two pages differ. Both are stored with the request, because its query is not.

use std::borrow::Cow;
use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use warden_broker_proto::operation::{OperationAccess, Provider};
use warden_broker_proto::permissions::OperationPermission;

use super::{aws, nomad, tailscale};

/// An action and the one thing that the call names for it, such as a job. `None` for an
/// action on whatever there is, whose [`Reach`] says where.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Permission {
    pub action: Action,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
}

/// What a call does. A saved rule holds it by its serialized name, which therefore never
/// changes its meaning: an action that comes to cover more is a new one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    Aws(aws::Call),
    Cloudflare {
        method: String,
        path: String,
        account: String,
        group: String,
    },
    Nomad(nomad::Action),
    Tailscale(tailscale::Action),
}

/// How the owner is told of a [`Warning`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Severity {
    /// In red.
    Danger,
    /// As a change, with the badge for that.
    Change,
    /// As a plain line, and never as harmless.
    Note,
}

/// One thing that a call or any number of them can do, which the owner is told first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    pub severity: Severity,
    pub text: Cow<'static, str>,
}

impl Warning {
    pub(super) fn new(severity: Severity, text: impl Into<Cow<'static, str>>) -> Self {
        let text = text.into();
        Self { severity, text }
    }
}

/// What an action does, as a verb without a subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Words {
    /// What one call does. It names nothing of the call, as it is also said where only the
    /// action is known.
    pub call: &'static str,
    /// The same of a call whose body names a job, before the name of that job.
    pub job: Option<&'static str>,
    /// What a rule allows any number of times: the words before what the rule names, and those
    /// after it.
    pub rule: (&'static str, &'static str),
}

/// Where an action takes effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// In the namespace and the region that the call names, and in no other.
    Namespace,
    /// In the namespace that the call names, in every region that has the object.
    EveryRegion,
    /// In whichever namespace of the region holds the object, which the provider finds by its
    /// ID. The namespace that the call names does not limit it.
    ById,
    /// As [`Self::ById`], and the region that the call names does not always limit it either.
    ByIdInAnyRegion,
    /// What it acts on belongs to no namespace.
    Cluster,
    /// On whatever the role of the target can reach, in the region that the call is signed for.
    Role,
    /// In the tailnet of the target. The token of a call works in no other.
    Tailnet,
    /// In whichever tailnet the credential in the call is for, which can be another than that of
    /// the target.
    OfCredential,
    /// Warden cannot tell.
    Unknown,
}

/// Where a rule applies: only what limits its calls, or `None`. What a call names without
/// being held to it is left out, so that the rule does not look narrower than it is.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Place {
    /// The AWS account of the role that the calls are made with.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account: Option<String>,
    /// The name of that role.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
    /// That of the target, which the token of a call is for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tailnet: Option<String>,
}

impl Place {
    /// The role that limits the calls, as `role` and its name. Only a damaged place of calls to AWS
    /// has none.
    pub(crate) fn role(&self) -> String {
        let role = self.role.as_deref();
        role.map_or_else(|| "unknown role".to_owned(), |name| format!("role {name}"))
    }

    /// The account of [`Self::role`], in the same way.
    pub(crate) fn account(&self) -> String {
        let account = self.account.as_deref();
        account.map_or_else(
            || "unknown AWS account".to_owned(),
            |id| format!("AWS account {id}"),
        )
    }
}

impl Action {
    /// The action that was stored with a request. One that this version cannot read, or that is of
    /// another provider than the call, is unknown to it, and never taken for one that only reads.
    #[must_use]
    pub fn of(call: &OperationAccess) -> Self {
        let stored = Self::deserialize(&call.action).ok();
        let stored = stored.filter(|action| action.is_of(&call.provider));
        stored.unwrap_or_else(|| {
            let (method, path) = (call.method.clone(), call.path.clone());
            match call.provider {
                Provider::Aws { .. } => Self::Aws(aws::Call::unreadable(&method, &path)),
                Provider::Nomad { .. } => Self::Nomad(nomad::Action::Unclassified { method, path }),
                Provider::Cloudflare { ref account } => Self::Cloudflare {
                    method,
                    path,
                    account: account.clone(),
                    group: "unknown".into(),
                },
                Provider::Tailscale { .. } => {
                    Self::Tailscale(tailscale::Action::Unclassified { method, path })
                }
            }
        })
    }

    const fn is_of(&self, provider: &Provider) -> bool {
        matches!(
            (self, provider),
            (Self::Aws(_), Provider::Aws { .. })
                | (Self::Cloudflare { .. }, Provider::Cloudflare { .. })
                | (Self::Nomad(_), Provider::Nomad { .. })
                | (Self::Tailscale(_), Provider::Tailscale { .. })
        )
    }

    /// What is stored of it with a request, for [`Self::of`].
    #[must_use]
    pub fn stored(&self) -> serde_json::Value {
        // An action always has a JSON form. Without one, it would read as unknown.
        serde_json::to_value(self).unwrap_or_default()
    }

    /// Where a rule for this action applies, if its first call names what `provider` has.
    #[must_use]
    pub fn place(&self, provider: &Provider) -> Place {
        let (namespace, region) = match provider {
            Provider::Nomad { namespace, region } => (namespace, region),
            Provider::Aws {
                account,
                role,
                region,
            } => {
                return Place {
                    account: Some(account.clone()),
                    role: Some(role.clone()),
                    region: Some(region.clone()),
                    ..Place::default()
                };
            }
            Provider::Cloudflare { .. } => return Place::default(),
            Provider::Tailscale { tailnet } => {
                return Place {
                    tailnet: Some(tailnet.clone()),
                    ..Place::default()
                };
            }
        };
        let reach = self.reach();
        // Both are kept for a call that warden does not know: they can only narrow the rule.
        let namespaced = matches!(
            reach,
            Reach::Namespace | Reach::EveryRegion | Reach::Unknown
        );
        let regional = !matches!(reach, Reach::ByIdInAnyRegion | Reach::EveryRegion);
        Place {
            namespace: namespaced.then(|| namespace.clone()),
            region: regional.then(|| region.clone()),
            ..Place::default()
        }
    }

    #[must_use]
    pub const fn words(&self) -> Words {
        match self {
            Self::Nomad(action) => action.words(),
            Self::Aws(_) => Words {
                call: "call",
                job: None,
                rule: ("make any", "call"),
            },
            Self::Cloudflare { .. } => Words {
                call: "call the Cloudflare API",
                job: None,
                rule: ("call the Cloudflare API", ""),
            },
            Self::Tailscale(action) => action.words(),
        }
    }

    /// What one call does, and the name that ends these words if the call registers or plans
    /// `job`, or is of an operation of AWS. The name can be the agent's text.
    #[must_use]
    pub fn does<'a>(&self, job: Option<&'a str>) -> (&'static str, Option<Cow<'a, str>>) {
        let words = self.words();
        if let Self::Aws(call) = self {
            return (words.call, Some(call.name().into()));
        }
        match (words.job, job) {
            (Some(said), Some(job)) => (said, Some(job.into())),
            _ => (words.call, None),
        }
    }

    /// The method and path of an action that warden does not know. Every operation of AWS has its
    /// [`name`](aws::Call::name) instead.
    #[must_use]
    pub fn unclassified(&self) -> Option<(&str, &str)> {
        match self {
            Self::Nomad(action) => action.unclassified(),
            Self::Aws(_) => None,
            Self::Cloudflare { method, path, .. } => Some((method, path)),
            Self::Tailscale(action) => action.unclassified(),
        }
    }

    /// What one call in `place` or any number of them can do, the worst first. Empty for an action
    /// that only reads and returns no stored secret. Its answer can still have links that work for
    /// whoever has them, as [`Self::note`] then says. Never empty for AWS, as an answer there can
    /// have a secret that nothing marks.
    #[must_use]
    pub fn warnings(&self, place: &Place) -> Vec<Warning> {
        let danger = match self {
            Self::Aws(call) => return call.warnings(place),
            Self::Nomad(action) => action.danger(),
            Self::Cloudflare { .. } => Some(
                "The client receives the response, including any secrets. A rule permits every accepted query, header and body for this method, path and permission. Token changes can grant lasting access. Worker uploads can publish code.",
            ),
            Self::Tailscale(action) => action.danger(),
        };
        let danger = danger.map(|text| Warning::new(Severity::Danger, text));
        danger.into_iter().collect()
    }

    /// What an action that only reads tells of others, if the owner should think of that. It is
    /// no warning.
    #[must_use]
    pub const fn note(&self) -> Option<&'static str> {
        match self {
            Self::Aws(_) | Self::Nomad(_) | Self::Cloudflare { .. } => None,
            Self::Tailscale(action) => action.note(),
        }
    }

    /// What else there is to know of any call of this action in `place`, or of a rule for it on
    /// `resource`: what its credential allows, what its token has beyond what the action takes, that
    /// the provider may refuse it, or what a new credential can do. The page of one call says it of
    /// that call.
    #[must_use]
    pub fn more(&self, place: &Place, resource: Option<&str>) -> Option<String> {
        match self {
            Self::Nomad(_) => None,
            Self::Aws(call) => call.allows(place),
            Self::Tailscale(action) => action.more(resource),
            Self::Cloudflare { account, group, .. } => Some(format!(
                "Cloudflare account {account} with permission {group}."
            )),
        }
    }

    /// Whether what the page of a call says that it does quotes the body, which can be long.
    /// Nomad's words quote nothing that the line of the call or the name of the job has not.
    #[must_use]
    pub const fn quotes_body(&self) -> bool {
        match self {
            Self::Aws(_) | Self::Nomad(_) | Self::Cloudflare { .. } => false,
            Self::Tailscale(action) => action.quotes_body(),
        }
    }

    #[must_use]
    pub const fn reach(&self) -> Reach {
        match self {
            Self::Nomad(action) => action.reach(),
            Self::Tailscale(tailscale::Action::LogIn) => Reach::OfCredential,
            Self::Tailscale(_) => Reach::Tailnet,
            Self::Aws(_) => Reach::Role,
            Self::Cloudflare { .. } => Reach::Cluster,
        }
    }
}

impl Permission {
    /// The permission that an agent asks for ahead of any call, as a call that needs it has it, and
    /// where such a call is. What limits a call to AWS also depends on its target, which this does
    /// not read: `aws::asked_at` says what a rule holds.
    ///
    /// # Errors
    /// Why no call can need it, for the agent.
    pub fn asked(wanted: &OperationPermission) -> Result<(Self, Place), Cow<'static, str>> {
        if matches!(wanted.provider, Provider::Aws { .. }) {
            return aws::asked(wanted).map_err(Cow::Owned);
        }
        let asked = Self::of_action(wanted)?;
        let place = asked.action.place(&wanted.provider);
        Ok((asked, place))
    }

    /// [`Self::asked`], for a provider whose actions the agent names as they are stored.
    fn of_action(wanted: &OperationPermission) -> Result<Self, &'static str> {
        static OF_NOMAD: LazyLock<String> = LazyLock::new(|| {
            let names = nomad::Action::names();
            format!("warden does not know this action. Those of Nomad are: {names}")
        });
        static OF_TAILSCALE: LazyLock<String> = LazyLock::new(|| {
            let names = tailscale::Action::names();
            format!("warden does not know this action. Those of Tailscale are: {names}")
        });
        let action = Action::deserialize(&wanted.action).map_err(|_| match wanted.provider {
            Provider::Nomad { .. } => OF_NOMAD.as_str(),
            Provider::Tailscale { .. } => OF_TAILSCALE.as_str(),
            Provider::Cloudflare { .. } => "unknown Cloudflare operation",
            Provider::Aws { .. } => OTHER_PROVIDER,
        })?;
        let (resource, provider) = (wanted.resource.as_deref(), &wanted.provider);
        match &action {
            Action::Aws(_) => return Err(OTHER_PROVIDER),
            Action::Nomad(known) => known.check(resource, provider)?,
            Action::Tailscale(known) => known.check(resource, provider)?,
            Action::Cloudflare {
                method,
                path,
                account,
                group,
            } => {
                if !matches!(provider,Provider::Cloudflare{account:id} if id==account)
                    || resource.is_some()
                    || !(super::cloudflare::r2::permission(method, path)
                        .is_some_and(|(_, g)| g == group)
                        || warden_broker_proto::cloudflare::lookup(method, path)
                            .is_some_and(|r| r.accepts(group)))
                {
                    return Err("invalid Cloudflare account, route or permission");
                }
            }
        }
        if wanted.logs && !matches!(action, Action::Nomad(nomad::Action::DeployJob)) {
            return Err("only a deployment returns the log of a task");
        }
        Ok(Self {
            action,
            resource: wanted.resource.clone(),
        })
    }
}

/// Why an agent is refused calls of one provider at another.
const OTHER_PROVIDER: &str = "this action is of another provider than these calls go to";

/// The region of a call that names none, unless the target says another.
const USUAL_REGION: &str = "global";

/// What an agent asks for ahead, in one line, as [`summary`] is for a call. The region is named
/// if it is not the usual one, and the log if the agent gets one. `found` is what approving it saves
/// or saved. Without it nothing says what limits calls to AWS, so the line warns of the whole role.
#[must_use]
pub fn summary_ahead(wanted: &OperationPermission, found: Option<(&Permission, &Place)>) -> String {
    let is_found = found.is_some();
    let asked = match found {
        Some((permission, place)) => Ok((permission.clone(), place.clone())),
        None => Permission::asked(wanted),
    };
    let Ok((Permission { action, resource }, place)) = asked else {
        return wanted.kind();
    };
    if let Action::Aws(operation) = &action {
        let with = match operation.has_whole_role() {
            true => WHOLE,
            false if is_found => "as",
            false => "with up to the whole",
        };
        let (name, at) = named_at(operation, &place, with);
        let new = if operation.is_known() {
            ""
        } else {
            ", which warden does not know"
        };
        return format!("{} to make any call of {name}{new}, {at}", wanted.kind());
    }
    let (before, after) = action.words().rule;
    let mut line = format!("{} to {before}", wanted.kind());
    let call = action
        .unclassified()
        .map(|(method, path)| format!("{method} {path}"));
    let namespace = place.namespace.map(|name| format!("in namespace {name}"));
    for part in [call, resource, Some(after.to_owned()), namespace]
        .into_iter()
        .flatten()
        .filter(|part| !part.is_empty())
    {
        line.push(' ');
        line.push_str(&part);
    }
    if let Some(region) = place.region.filter(|region| region != USUAL_REGION) {
        line.push_str(", region ");
        line.push_str(&region);
    }
    if wanted.logs {
        line.push_str(", and read one log of each deployment");
    }
    line
}

/// How a call is made that nothing but the role limits.
const WHOLE: &str = "with the whole";

/// The name of `operation` for one line, cut short if it is long, and `with` which role and where
/// such a call in `place` is made.
fn named_at(operation: &aws::Call, place: &Place, with: &str) -> (String, String) {
    let account = place.account.as_deref().unwrap_or("unknown");
    let (role, region) = (place.role(), operation.region(place.region.as_deref()));
    let shortened = operation.shortened_name().map(|start| format!("{start}…"));
    let name = shortened.unwrap_or_else(|| operation.name());
    let at = format!("{with} {role} of account {account} in {region}");
    (name, at)
}

/// The call in one line, for the notification, the audit log and the lists. A phone cuts it
/// short, so what the call does comes before the names that the agent chose.
#[must_use]
pub fn summary(call: &OperationAccess) -> String {
    let action = Action::of(call);
    if let Action::Aws(operation) = &action {
        let with = if operation.has_whole_role() {
            WHOLE
        } else {
            "as"
        };
        let (name, place) = named_at(operation, &action.place(&call.provider), with);
        let does = if !operation.is_known() {
            format!("send, {place}, a call that warden does not know: {name}")
        } else if operation.is_unsigned() {
            format!("call {name}, which AWS takes without a credential, {place}")
        } else {
            format!("call {name} {place}")
        };
        return format!("{} to {does}: {}", call.kind(), call.line());
    }
    let (does, job) = action.does(call.job.as_deref());
    let job = job.map_or_else(String::new, |job| format!(" {job}"));
    format!("{} to {does}{job}: {}", call.kind(), call.line())
}
