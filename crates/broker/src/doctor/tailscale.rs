//! Whether warden can sign in to each tailnet as its parent identity, and what that identity
//! may give a call.

use warden_broker_proto::doctor::Check;

use crate::issuer::Issuer;
use crate::policy::{PolicyError, SecretBackend, TailscaleTarget};
use crate::requests::Clock;
use crate::tailscale::{Api, Ceiling, Refusal};

const NAME: &str = "tailscale.parent";
/// What doctor did, for the report.
pub(super) const EFFECTS: &str =
    "Asked Tailscale for a token of each tailnet's parent identity, and what that identity holds.";

const SETUP: &str = "See \"Tailscale target\" in docs/1password-items.md.";

/// One check for each tailnet of `backend`. It makes no identity.
pub(super) async fn ask(backend: &dyn SecretBackend, clock: &dyn Clock) -> Vec<Check> {
    let targets = match backend.list_tailscale().await {
        Ok(targets) => targets,
        Err(e) => {
            return vec![Check::could_not_check(
                NAME,
                format!("The Tailscale targets could not be read: {e}."),
                "Make sure that 1Password Connect answers, then run doctor again.",
            )];
        }
    };
    if targets.is_empty() {
        return Vec::new();
    }
    let issuer = backend.issuer().await;
    let mut checks = Vec::new();
    for (name, target) in targets {
        let what = format!("{name} (tailnet {})", target.tailnet);
        checks.push(match &issuer {
            Ok(issuer) => parent(&what, &target, issuer, clock).await,
            Err(PolicyError::Unavailable(detail)) => Check::could_not_check(
                NAME,
                format!("{what}: warden's own issuer could not be read: {detail}."),
                "Make sure that 1Password Connect answers, then run doctor again.",
            ),
            Err(_) => Check::fail(
                NAME,
                format!(
                    "{what}: there is no usable item tagged `warden:issuer`, so warden cannot sign \
                     in to Tailscale."
                ),
                "Add or correct the item: see \"Issuer\" in docs/1password-items.md.",
            ),
        });
    }
    checks
}

/// Sign in as the parent of `target`, which the report calls `what`, and read what it holds.
async fn parent(what: &str, target: &TailscaleTarget, issuer: &Issuer, clock: &dyn Clock) -> Check {
    let api = Api::new(target, issuer, clock);
    let token = match api.parent().await {
        Ok(token) => token,
        Err(Refusal(Some(status), _)) => {
            return Check::fail(
                NAME,
                format!(
                    "{what}: Tailscale refused warden's pass for the parent identity, with status \
                     {status}."
                ),
                format!(
                    "Compare the identity's client ID, issuer and subject with the item, and see \
                     that `issuer.files` passes. {SETUP}"
                ),
            );
        }
        Err(Refusal(None, _)) => return no_answer(what),
    };
    match api.read(&token, &target.parent).await {
        Ok(ceiling) if ceiling.makes_identities() => match ceiling.broadest() {
            None => Check::pass(NAME, format!("{what}: {}", held(&ceiling))),
            Some(broadest) => Check::could_not_check(
                NAME,
                format!(
                    "{what}: {} The scope `{broadest}` also covers the identities, which are \
                     warden's own, so a call that warden does not know gets nothing of it.",
                    held(&ceiling)
                ),
                format!(
                    "At Tailscale, give the parent identity the scopes that calls may need one by \
                     one instead of `{broadest}`, and `federated_keys`. {SETUP}"
                ),
            ),
        },
        // It cannot read itself without that scope either.
        Ok(_) | Err(Refusal(Some(403), _)) => Check::could_not_check(
            NAME,
            format!(
                "{what}: the parent identity does not hold the scope `federated_keys`, so warden \
                 can sign in and send no call."
            ),
            format!("Give the parent identity that scope at Tailscale. {SETUP}"),
        ),
        Err(Refusal(Some(status), _)) => Check::fail(
            NAME,
            format!(
                "{what}: Tailscale refused to say what the parent identity holds, with status \
                 {status}."
            ),
            format!("See that the parent identity still exists at Tailscale. {SETUP}"),
        ),
        Err(Refusal(None, _)) => no_answer(what),
    }
}

/// What a call can be given. Each name was checked when it was read.
fn held(ceiling: &Ceiling) -> String {
    let list = |names: &std::collections::BTreeSet<String>| {
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        names.join(", ")
    };
    let tags = if ceiling.tags.is_empty() {
        "no tag".to_owned()
    } else {
        format!("the tags {}", list(&ceiling.tags))
    };
    format!(
        "warden signs in. The most that a call can be given: the scopes {}, and {tags}.",
        list(&ceiling.scopes)
    )
}

fn no_answer(what: &str) -> Check {
    Check::could_not_check(
        NAME,
        format!("{what}: Tailscale gave no answer that warden can use."),
        "Make sure that warden can reach api.tailscale.com on port 443, then run doctor again. The \
         log says more.",
    )
}
