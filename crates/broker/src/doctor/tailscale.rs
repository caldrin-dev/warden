//! Whether warden can sign in to each tailnet as its parent identity, what that identity may
//! give a call, and whether calls left identities of their own there.

use warden_broker_proto::doctor::Check;

use crate::issuer::Issuer;
use crate::policy::{PolicyError, SecretBackend, TailscaleTarget};
use crate::requests::Clock;
use crate::tailscale::{Api, Ceiling, LEFT_SECS, Listing, Refusal};

const NAME: &str = "tailscale.parent";
const LEFT: &str = "tailscale.children";
/// What doctor did, for the report.
pub(super) const EFFECTS: &str = "Asked Tailscale for a token of each tailnet's parent identity, \
     what that identity holds, and which identities there are.";

const SETUP: &str = "See \"Tailscale target\" in docs/1password-items.md.";

/// The checks for each tailnet of `backend`. They make and delete no identity.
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
        checks.extend(match &issuer {
            Ok(issuer) => tailnet(&what, &target, issuer, clock).await,
            Err(PolicyError::Unavailable(detail)) => vec![Check::could_not_check(
                NAME,
                format!("{what}: warden's own issuer could not be read: {detail}."),
                "Make sure that 1Password Connect answers, then run doctor again.",
            )],
            Err(_) => vec![Check::fail(
                NAME,
                format!(
                    "{what}: there is no usable item tagged `warden:issuer`, so warden cannot sign \
                     in to Tailscale."
                ),
                "Add or correct the item: see \"Issuer\" in docs/1password-items.md.",
            )],
        });
    }
    checks
}

/// Sign in as the parent of `target`, which the report calls `what`, and read what it holds and
/// which identities of calls are left.
async fn tailnet(
    what: &str,
    target: &TailscaleTarget,
    issuer: &Issuer,
    clock: &dyn Clock,
) -> Vec<Check> {
    let api = Api::new(target, issuer, clock);
    let token = match api.parent().await {
        Ok(token) => token,
        Err(Refusal {
            status: Some(status),
            ..
        }) => {
            return vec![Check::fail(
                NAME,
                format!(
                    "{what}: Tailscale refused warden's pass for the parent identity, with status \
                     {status}."
                ),
                format!(
                    "Compare the identity's client ID, issuer and subject with the item, and see \
                     that `issuer.files` passes. {SETUP}"
                ),
            )];
        }
        Err(Refusal { status: None, .. }) => return vec![no_answer(NAME, what)],
    };
    let held = api.read(&token, &target.parent).await;
    // Without that scope there is no list either, and no call was ever sent.
    let lists = held.as_ref().is_ok_and(Ceiling::makes_identities);
    let mut checks = vec![parent(what, held)];
    if lists {
        checks.push(left(what, api.children(&token).await, clock.now()));
    }
    checks
}

/// Whether identities of calls are left in a tailnet, which its `listing` says.
fn left(what: &str, listing: Result<Listing, Refusal>, now: i64) -> Check {
    let listing = match listing {
        Ok(listing) => listing,
        Err(Refusal {
            status: Some(status),
            ..
        }) => {
            return Check::could_not_check(
                LEFT,
                format!("{what}: Tailscale refused to list the identities, with status {status}."),
                "Run doctor again. Until warden can list them, it cannot delete one that a call \
                 left.",
            );
        }
        Err(Refusal { status: None, .. }) => return no_answer(LEFT, what),
    };
    let (old, new): (Vec<_>, Vec<_>) = listing
        .children
        .iter()
        .partition(|child| now.saturating_sub(child.created) >= LEFT_SECS);
    let ids: Vec<&str> = old.iter().map(|child| child.id.as_str()).collect();
    let (count, ids) = (ids.len(), ids.join(", "));
    let left = match count {
        0 => String::new(),
        1 => format!("Calls left 1 identity, whose token may still work: {ids}."),
        _ => format!("Calls left {count} identities, whose tokens may still work: {ids}."),
    };
    if listing.skipped > 0 {
        let unread = format!(
            "{what}: warden cannot read {} of the identities, which can be ones that it made for \
             calls. It deletes none of those. {left}",
            listing.skipped
        );
        return Check::could_not_check(
            LEFT,
            unread.trim_end(),
            "At Tailscale, look for federated identities whose description starts with `warden-`, \
             and delete those older than an hour.",
        );
    }
    if count > 0 {
        return Check::could_not_check(
            LEFT,
            format!("{what}: {left}"),
            "The broker deletes them every ten minutes while it runs. If they stay, its log says \
             why. You can delete them at Tailscale.",
        );
    }
    let under_way = match new.len() {
        0 => String::new(),
        count => format!(" Younger than ten minutes, as those of calls under way are: {count}."),
    };
    Check::pass(
        LEFT,
        format!("{what}: no call left an identity.{under_way}"),
    )
}

/// What a call can be given, as Tailscale says in `held`.
fn parent(what: &str, held: Result<Ceiling, Refusal>) -> Check {
    match held {
        Ok(ceiling) if ceiling.makes_identities() => match ceiling.broadest() {
            None => Check::pass(NAME, format!("{what}: {}", most(&ceiling))),
            Some(broadest) => Check::could_not_check(
                NAME,
                format!(
                    "{what}: {} The scope `{broadest}` also covers the identities, which are \
                     warden's own, so a call that warden does not know gets nothing of it.",
                    most(&ceiling)
                ),
                format!(
                    "At Tailscale, give the parent identity the scopes that calls may need one by \
                     one instead of `{broadest}`, and `federated_keys`. {SETUP}"
                ),
            ),
        },
        // It cannot read itself without that scope either.
        Ok(_)
        | Err(Refusal {
            status: Some(403), ..
        }) => Check::could_not_check(
            NAME,
            format!(
                "{what}: the parent identity does not hold the scope `federated_keys`, so warden \
                 can sign in and send no call."
            ),
            format!("Give the parent identity that scope at Tailscale. {SETUP}"),
        ),
        Err(Refusal {
            status: Some(status),
            ..
        }) => Check::fail(
            NAME,
            format!(
                "{what}: Tailscale refused to say what the parent identity holds, with status \
                 {status}."
            ),
            format!("See that the parent identity still exists at Tailscale. {SETUP}"),
        ),
        Err(Refusal { status: None, .. }) => no_answer(NAME, what),
    }
}

/// The most that a call can be given. Each name was checked when it was read.
fn most(ceiling: &Ceiling) -> String {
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

fn no_answer(check: &'static str, what: &str) -> Check {
    Check::could_not_check(
        check,
        format!("{what}: Tailscale gave no answer that warden can use."),
        "Make sure that warden can reach api.tailscale.com on port 443, then run doctor again. The \
         log says more.",
    )
}
