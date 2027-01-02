//! How dangerous an operation is, from what AWS says of its actions and its answer, and from a
//! curated list. Neither is complete, so an operation in no other group is not thereby harmless.

use std::sync::LazyLock;

use serde::{Deserialize, Serialize};
use warden_broker_proto::aws::catalog::{self, Action, Operation};
use warden_broker_proto::json;

/// `service:Operation`, group and reason on each line, sorted. The service is the endpoint
/// prefix, and the group is `permissions`, `secret`, `code` or `deletes`. The last is for one whose
/// name does not say that it can have something deleted, later or for good. A test checks every line.
/// Another one fails for an operation whose name looks like it returns a credential, unless it is
/// here or in `danger-waived.tsv`.
pub(super) const LIST: &str = include_str!("danger.tsv");

/// Why an operation is in the group `secret` if the list does not say it. `danger-waived.tsv` is
/// only about names, so it does not take this away.
const MARKED: &str = "Its answer has fields that AWS marks as sensitive.";

/// Sorted by the operation, as [`LIST`] is, which a test checks.
static CURATED: LazyLock<Vec<(&str, Warning)>> =
    LazyLock::new(|| LIST.lines().filter_map(line).collect());

/// What the owner is warned of, the worst first. A saved rule holds these by their serialized names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Group {
    /// AWS takes the call without a signature, so nothing of the target limits it.
    Unsigned,
    /// AWS limits the call only by the role.
    WholeRole,
    /// It can create access that lives outside warden.
    Permissions,
    /// The session receives a secret.
    Secret,
    /// It can run anything that the machine or function it acts on may do.
    Code,
    /// It changes something, or warden cannot tell that it does not.
    Change {
        /// By its name or by the list.
        deletes: bool,
    },
    /// It is in no other group: it returns data from the account to the session. That can still
    /// be a secret.
    Read,
}

impl Group {
    /// As it is stored.
    pub(super) const fn json(self) -> &'static str {
        match self {
            Self::Unsigned => r#""unsigned""#,
            Self::WholeRole => r#""whole_role""#,
            Self::Permissions => r#""permissions""#,
            Self::Secret => r#""secret""#,
            Self::Code => r#""code""#,
            Self::Change { deletes: false } => r#"{"change":{"deletes":false}}"#,
            Self::Change { deletes: true } => r#"{"change":{"deletes":true}}"#,
            Self::Read => r#""read""#,
        }
    }
}

/// One group that an operation is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(test, derive(Serialize))]
pub struct Warning {
    pub group: Group,
    /// What the curated list says of the operation, or that AWS marks its answer.
    pub reason: Option<&'static str>,
}

impl Warning {
    /// As an approval is bound to it.
    pub(super) fn to_json(&self) -> serde_json::Result<String> {
        let Self { group, reason } = self;
        let (group, reason) = (group.json(), json::optional(*reason)?);
        Ok(format!(r#"{{"group":{group},"reason":{reason}}}"#))
    }
}

impl From<Group> for Warning {
    fn from(group: Group) -> Self {
        Self {
            group,
            reason: None,
        }
    }
}

/// Every group of `operation` of the service with the endpoint prefix `prefix`, in order. `whole`
/// says that it is sent with the whole role, which means nothing for one that AWS takes without a
/// signature. If the APIs of the prefix differ on the operation, it is as dangerous as all of them
/// together.
pub(super) fn of(prefix: &str, operation: &str, whole: bool) -> Vec<Warning> {
    let service = catalog::service(prefix);
    let entries = service.map_or(&[][..], |service| catalog::operations(service, operation));
    let actions = || entries.iter().flat_map(|entry| entry.actions);
    let is_known = !entries.is_empty() && entries.iter().all(|entry| !entry.actions.is_empty());
    let deletes = deletes(operation);
    let writes = !is_known || says_change(operation, entries);
    let of_access = service.is_some_and(|service| decides_access(service.iam));

    let name = format!("{prefix}:{operation}");
    let start = CURATED.partition_point(|(listed, _)| *listed < name.as_str());
    let listed = CURATED.iter().skip(start);
    let listed = listed.take_while(|(listed, _)| *listed == name);
    let mut found: Vec<Warning> = listed.map(|(_, warning)| *warning).collect();
    // The list has a reason for it, so it says more than the actions do.
    let is_listed = found.iter().any(|w| w.group == Group::Permissions);
    if !is_listed && ((writes && of_access) || actions().any(gives_access)) {
        found.push(Group::Permissions.into());
    }
    let is_listed = found.iter().any(|w| w.group == Group::Secret);
    if !is_listed && entries.iter().any(|entry| entry.sensitive_output) {
        found.push(Warning {
            group: Group::Secret,
            reason: Some(MARKED),
        });
    }
    if entries.iter().any(|entry| entry.unsigned) {
        found.push(Group::Unsigned.into());
    } else if whole {
        found.push(Group::WholeRole.into());
    }
    let is_listed = found
        .iter()
        .any(|w| matches!(w.group, Group::Change { .. }));
    if writes && !is_listed {
        found.push(Group::Change { deletes }.into());
    }
    if found.is_empty() {
        found.push(Group::Read.into());
    }
    found.sort_unstable();
    found
}

/// Whether the name or an action of `operation` says that it changes something. Any other can be in
/// the group of changes only because warden cannot tell.
pub(super) fn surely_changes(prefix: &str, operation: &str) -> bool {
    let entries =
        catalog::service(prefix).map_or(&[][..], |service| catalog::operations(service, operation));
    says_change(operation, entries)
}

/// [`surely_changes`], for an operation that has these `entries` in the catalog.
fn says_change(operation: &str, entries: &[Operation]) -> bool {
    let mut actions = entries.iter().flat_map(|entry| entry.actions);
    deletes(operation) || changes(operation) || actions.any(|action| action.write)
}

/// Whether `action` can give someone access. AWS marks `iam:PassRole` only as a write.
fn gives_access(action: &Action) -> bool {
    let service = action.name.split_once(':').map(|(service, _)| service);
    action.permissions
        || action.name == "iam:PassRole"
        || (action.write && service.is_some_and(decides_access))
}

/// Whether the service that IAM calls `iam` is one of those that decide who has access.
fn decides_access(iam: &str) -> bool {
    matches!(iam, "iam" | "sts" | "sso" | "organizations")
}

/// Whether the name `operation` says that it changes or runs something. AWS marks some of these as
/// reads.
pub(super) fn changes(operation: &str) -> bool {
    let verbs = [
        "Accept",
        "Add",
        "Apply",
        "Associate",
        "Attach",
        "Cancel",
        "Create",
        "Delete",
        "Deregister",
        "Detach",
        "Disable",
        "Disassociate",
        "Enable",
        "Execute",
        "Grant",
        "Import",
        "Invoke",
        "Modify",
        "Publish",
        "Put",
        "Reboot",
        "Register",
        "Reject",
        "Remove",
        "Reset",
        "Restore",
        "Revoke",
        "Rotate",
        "Run",
        "Send",
        "Set",
        "Start",
        "Stop",
        "Terminate",
        "Update",
    ];
    verbs.iter().any(|verb| operation.starts_with(verb))
}

/// Whether `operation`, a name or a method and path, says that it deletes.
fn deletes(operation: &str) -> bool {
    let name = ["Batch", "Admin"]
        .iter()
        .find_map(|before| operation.strip_prefix(before))
        .unwrap_or(operation);
    let verbs = ["Delete", "Terminate", "Remove", "Deregister", "Purge"];
    // `StartRemoteDelete` and `DetachAndDeleteS3AccessPoint` delete. Other names with the word are
    // about deleting: `UpdateFirewallDeleteProtection`.
    let has_word = |word: &str| {
        let mut after = operation.split(word).skip(1);
        after.any(|rest| !rest.starts_with(|c: char| c.is_ascii_lowercase()))
    };
    verbs.iter().any(|verb| name.starts_with(verb))
        || (operation.starts_with("Start") && has_word("Delete"))
        || has_word("AndDelete")
        || operation.starts_with("DELETE ")
        || (operation.starts_with("Schedule") && operation.ends_with("Deletion"))
}

/// The operation of a line of the list, and its warning.
pub(super) fn line(text: &'static str) -> Option<(&'static str, Warning)> {
    let (name, rest) = text.split_once('\t')?;
    let (group, reason) = rest.split_once('\t')?;
    let group = match group {
        "permissions" => Group::Permissions,
        "secret" => Group::Secret,
        "code" => Group::Code,
        "deletes" => Group::Change { deletes: true },
        _ => return None,
    };
    let reason = Some(reason).filter(|text| !text.is_empty() && !text.contains('\t'))?;
    let warning = Warning {
        group,
        reason: Some(reason),
    };
    Some((name, warning))
}
