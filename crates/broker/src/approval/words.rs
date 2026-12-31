//! What the owner is told of a request, in the words that the pages and an
//! [approver device](crate::approver::display) share, without the markup of either.

use std::fmt;

use warden_broker_proto::github_permissions::{Level, PermissionSet};
use warden_broker_proto::github_token::AutomaticCaller;
use warden_broker_proto::launch::call::CallAction;
use warden_broker_proto::operation::OperationAccess;
use warden_broker_proto::{Access, UnixUser};

use crate::operation::permission::Reach;

/// What a request asks to be allowed to do, after the name of its agent.
pub(crate) struct Asks<'a> {
    pub(crate) before: &'a str,
    /// Where the call of a trusted app goes, and the word before what it is of. A commit goes to
    /// nobody: Warden signs it itself.
    pub(crate) to: Option<(To<'a>, &'static str)>,
    /// What the request names, which the pages emphasise.
    pub(crate) name: Option<&'a str>,
    pub(crate) after: [&'static str; 2],
}

/// Where the call of a trusted app goes.
#[derive(Clone, Copy)]
pub(crate) enum To<'a> {
    /// A provider that Warden calls by its own word for it.
    Provider(&'a str),
    /// A target or a service, which the pages emphasise like what the request names.
    Named(&'a str),
}

impl fmt::Display for Asks<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.before)?;
        if let Some((To::Provider(to) | To::Named(to), word)) = self.to {
            f.write_str(to)?;
            f.write_str(word)?;
        }
        f.write_str(self.name.unwrap_or_default())?;
        self.after.iter().try_for_each(|words| f.write_str(words))
    }
}

/// See [`Asks`]. `is_unmerged` is whether a release is of a commit that is not on the default
/// branch.
pub(crate) fn asks(access: &Access, is_unmerged: bool) -> Asks<'_> {
    let (before, name, after) = match access {
        Access::Ssh { target, .. } => (" to run commands on ", Some(target.as_str()), ["", ""]),
        Access::Api { .. } => (" to make API calls", None, ["", ""]),
        Access::GithubToken(_) => (" to get GitHub tokens", None, ["", ""]),
        Access::CommitSigning {} => (" to sign commits", None, ["", ""]),
        Access::Release { .. } if is_unmerged => (" to release unmerged code", None, ["", ""]),
        Access::Release { .. } => (" to publish a release", None, ["", ""]),
        Access::ReleasePermission { .. } => {
            (" to make releases without asking you", None, ["", ""])
        }
        Access::Permission(permission) => (
            " to send calls to ",
            Some(permission.target.as_str()),
            ["", ""],
        ),
        Access::Operation(call) => {
            let before = if call.deployment {
                " to make one deployment on "
            } else {
                " to send one call to "
            };
            (before, Some(call.target.as_str()), ["", ""])
        }
        Access::Call(call) => {
            let before = match call.action {
                CallAction::Github { .. }
                | CallAction::Fetch {}
                | CallAction::PushRefs {}
                | CallAction::Push { .. }
                | CallAction::Api { .. } => " to send one call to ",
                CallAction::Ssh { .. } => " to run one command on ",
                CallAction::Commit {} => " to sign one commit for ",
            };
            (before, Some(call.repository.as_str()), ["", ""])
        }
        Access::TrustedApp(asked) => (
            " to have ",
            Some(asked.app.as_str()),
            [" trusted as ", asked.role.words()],
        ),
    };
    let to = match access {
        Access::Call(call) => {
            let provider = call.action.provider_name();
            match call.action {
                CallAction::Github { .. }
                | CallAction::Fetch {}
                | CallAction::PushRefs {}
                | CallAction::Push { .. } => Some((To::Provider(provider), " on ")),
                CallAction::Api { .. } | CallAction::Ssh { .. } => {
                    Some((To::Named(provider), " for "))
                }
                CallAction::Commit {} => None,
            }
        }
        _ => None,
    };
    Asks {
        before,
        to,
        name,
        after,
    }
}

/// `ssh user@target (host:port)`: an account and the address it is reached at.
pub(crate) fn ssh_line(user: &UnixUser, target: &str, host: &str, port: u16) -> String {
    format!("ssh {user}@{target} ({})", host_and_port(host, port))
}

/// Where an SSH target is reached. An IPv6 address has brackets, as its colons are not that of the
/// port.
pub(crate) fn host_and_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// What SSH access can modify.
pub(crate) const SSH_MODIFIES: &str = "files and services";

/// How SSH goes through the relay, after the account.
pub(crate) const VIA_RELAY: &str = " via the warden relay";

/// What the end of a grant for certificates does not stop.
pub(crate) const CERTIFICATES_LAST: &str =
    "Issued certificates stay valid until expiry. Open sessions can continue.";

/// The worst of commit signing.
pub(crate) const SIGNS_WITHOUT_ASKING: &str = "Signs without asking, until it ends or is revoked";

/// What warden signs under a grant for commit signing.
pub(crate) const SIGNS_ANYTHING: &str =
    "warden signs anything this agent commits during the grant, and records each one. ";

/// What a signature does and does not mean.
pub(crate) const SIGNATURE_MEANING: &str = "A signature means warden signed the commit for this \
                                            agent, not that you reviewed the change.";

/// What the end of a grant for GitHub tokens does and does not stop.
pub(crate) const REVOKING_TOKENS: &str = "Once the grant is revoked or expires, it issues no new \
                                          token. A token already issued cannot be recalled: it \
                                          works until it expires, at most 1 hour after it was \
                                          issued.";

/// The worst that a GitHub token can do to the code of its repositories.
pub(crate) enum TokenReach {
    ReadOnly,
    /// It can change what these permissions name.
    Modify(String),
    PushAndMerge,
}

/// The names of what `set` can write.
pub(crate) fn written_by(set: &PermissionSet) -> Vec<String> {
    set.iter()
        .filter(|permission| permission.level() >= Level::Write)
        .map(|permission| permission.name().to_owned())
        .collect()
}

/// See [`TokenReach`].
pub(crate) fn token_reach(set: &PermissionSet) -> TokenReach {
    let writes = written_by(set);
    let has = |name: &str| writes.iter().any(|written| written == name);
    if writes.is_empty() {
        TokenReach::ReadOnly
    } else if has("contents") && has("pull_requests") {
        TokenReach::PushAndMerge
    } else {
        TokenReach::Modify(writes.join(", "))
    }
}

/// The tool that filed a request by itself.
pub(crate) const fn filed_by(caller: AutomaticCaller) -> &'static str {
    match caller {
        AutomaticCaller::GitCredential => "the git credential helper",
        AutomaticCaller::GhWrapper => "the gh wrapper",
    }
}

/// The worst of a deployment that gives the agent a log too.
pub(crate) const LOG_DANGER: &str = "The log can contain secrets.";

/// What the owner is told of [`Reach::OfCredential`], under the tailnet of the target.
pub(crate) const OTHER_TAILNET: &str = "The credential can be for another tailnet.";

/// What may not limit a call although its namespace, region or tailnet is named.
pub(crate) const fn unchecked(reach: Reach) -> Option<&'static str> {
    match reach {
        Reach::ById => Some("Nomad finds it by ID and does not check this namespace."),
        Reach::ByIdInAnyRegion => {
            Some("Nomad finds it by ID and does not check this namespace, nor always the region.")
        }
        Reach::OfCredential => Some(OTHER_TAILNET),
        Reach::Unknown => Some("Warden cannot tell whether that limits it."),
        Reach::Namespace | Reach::EveryRegion | Reach::Cluster | Reach::Role | Reach::Tailnet => {
            None
        }
    }
}

/// The method and path of the registration that follows the plan of a deployment.
pub(crate) const REGISTRATION: &str = "PUT /v1/jobs";

/// How much approving a single call allows.
pub(crate) const ONE_CALL: &str = "One call";

/// How much approving a call allows, where the other kinds have a window.
pub(crate) const fn extent(call: &OperationAccess) -> &'static str {
    if call.deployment {
        "One deployment, up to 5 minutes from approval"
    } else {
        ONE_CALL
    }
}

/// Of the log that a deployment returns, after its task.
pub(crate) const LOG_EXTENT: &str = ", up to 1 MiB, from the first allocation that Nomad lists. \
                                     That one may not have the task.";

/// Of a launcher that is a whole device: who can ask, and what that says of the request.
pub(crate) const DEVICE_WIDE: [&str; 2] = [
    "Any process on this device can ask for this",
    "The project and the repository are what that process says.",
];

/// What a permission asked ahead covers, and that a part of it cannot be approved.
pub(crate) const COVERS_ALL: [&str; 2] = [
    "Approval covers all such calls, whatever else they say.",
    " You cannot approve just one, as none is made yet.",
];
