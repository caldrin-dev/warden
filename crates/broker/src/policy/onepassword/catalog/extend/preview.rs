//! What the operator reads of each entry before it is added.

use warden_broker_proto::aws::RoleArn;

use super::super::super::{aws, cloudflare};
use super::super::edit::Refused;
use super::super::{Entry, issuer, tailscale};
use super::shown;
use crate::operation::aws::is_listed_unsigned;

/// A policy field of an entry for the operator to read, a CA as its fingerprints.
pub(in super::super) fn policy_line(label: &str, value: &str) -> Result<String, String> {
    if label != "ca_pem" {
        return Ok(format!("{label}: {}", value.escape_debug()));
    }
    let found = crate::ca_fingerprints(value).map_err(|why| format!("`ca_pem` {why}"))?;
    let found = found.join(", ");
    Ok(format!("ca_pem, SHA-256 of each certificate: {found}"))
}

/// What the AWS target `entry` brings, or what keeps it from being told.
fn aws_brings(entry: &Entry) -> Result<String, String> {
    let field = |label: &str| entry.policy.get(label).map_or("", String::as_str);
    let role: RoleArn = field("role_arn")
        .parse()
        .map_err(|_| "`role_arn` names no role that warden can log in to".to_owned())?;
    let listed = field("whole_role").split_ascii_whitespace();
    let (unsigned, whole): (Vec<_>, Vec<_>) = listed.partition(|entry| is_listed_unsigned(entry));
    let warned = |what: &str, operations: &[&str]| {
        if operations.is_empty() {
            return String::new();
        }
        format!(
            "WARNING: {what}: {}. ",
            operations.join(", ").escape_debug()
        )
    };
    let whole = warned("`whole_role` has these sent with the whole role", &whole);
    let unsigned = warned(
        "AWS takes these without a credential whatever `whole_role` says",
        &unsigned,
    );
    Ok(format!(
        "Calls to AWS can then be approved, as the role {} in the account {}. What that role may do \
         is the most that a signed call can do. AWS takes a few operations without a credential, \
         such as sts:AssumeRoleWithWebIdentity: neither the role nor warden limits such a call, and \
         its approval says so. Calls go to the regions {} and to AWS's global services. {whole}{unsigned}A \
         signed call that warden cannot limit to its own actions has the whole role too, and its \
         approval says so. No native controller can use this target, and `max_window` and \
         `sensitive` change nothing for it. Every enrolled agent sees the target's name, account, \
         role and regions, unless `list` hides them.",
        role.name(),
        role.account(),
        field("regions").escape_debug(),
    ))
}

/// Everything that the catalog records of the entry `id`, and what it brings, for the operator
/// to review. `signer` is the ID of the issuer's key.
pub(super) fn described(id: &str, entry: &Entry, signer: Option<&str>) -> Result<String, Refused> {
    let unusable = |why: String| Refused(format!("{}: {why}", shown(id, entry)));
    let role;
    let (what, brings) = match entry.kind.as_str() {
        aws::TARGET => {
            role = aws_brings(entry).map_err(unusable)?;
            ("the AWS target", role.as_str())
        }
        issuer::TAG => (
            "warden's own issuer",
            "WARNING: its key signs as warden. Whoever can change the key, or the files published \
             under that URL, can pose as warden to every service that trusts it.",
        ),
        cloudflare::TAG => (
            "the Cloudflare account",
            "WARNING: the issuer can create API tokens with account-wide privileges. Approval rules for a method and path cover every query and body.",
        ),
        tailscale::TAG => (
            "the Tailscale target",
            "Calls to Tailscale's API can then be approved, with at most what the parent identity \
             holds. Every enrolled agent sees the target's name and that limit.",
        ),
        _ => (
            "the Nomad management target",
            "Calls to that cluster can then be approved. warden holds management rights there.",
        ),
    };
    let mut lines = vec![
        format!("adds {what} \"{}\"", entry.name.escape_debug()),
        format!("1Password item: {id}, in vault {}", entry.vault),
    ];
    for (label, value) in &entry.policy {
        lines.push(policy_line(label, value).map_err(unusable)?);
    }
    for (slot, (field, _)) in &entry.slots {
        lines.push(format!("{slot}: the value of field {field}"));
    }
    if let Some(signer) = signer {
        lines.push(format!(
            "key ID now, which the revision does not cover: {signer}"
        ));
    }
    lines.push(brings.to_owned());
    Ok(lines.join("\n  "))
}
