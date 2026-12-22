//! Doctor's check of the SSH target and API secret items in 1Password.

use warden_broker_proto::doctor::Check;

use crate::policy::ItemsProbe;

const NAME: &str = "connect.items";

/// The check; `None` when Connect could not be asked.
pub(super) fn check(probe: Option<ItemsProbe>) -> Check {
    let Some(probe) = probe else {
        return Check::could_not_check(
            NAME,
            "Not checked: Connect or the vault is not usable.",
            "Fix Connect first, then run doctor again.",
        );
    };
    let unread = (!probe.unread.is_empty())
        .then(|| format!("Connect could not answer for: {}", probe.unread.join("; ")));
    if !probe.problems.is_empty() {
        let mut detail = probe.problems.join("; ");
        if let Some(unread) = unread {
            detail = format!("{detail}. {unread}");
        }
        return Check::fail(
            NAME,
            detail,
            "Fix each field in 1Password: the rules are in docs/1password-items.md.",
        );
    }
    if let Some(unread) = unread {
        return Check::could_not_check(
            NAME,
            unread,
            "Check Connect's logs, then run doctor again.",
        );
    }
    Check::pass(
        NAME,
        format!(
            "{} SSH target item(s) and {} API secret item(s), all valid.",
            probe.targets, probe.api_secrets
        ),
    )
}

#[cfg(test)]
mod tests {
    use warden_broker_proto::doctor::Status;

    use super::check;
    use crate::policy::ItemsProbe;

    fn probe(problems: &[&str], unread: &[&str]) -> ItemsProbe {
        let owned = |texts: &[&str]| texts.iter().map(|t| (*t).to_owned()).collect();
        ItemsProbe {
            targets: 1,
            api_secrets: 2,
            problems: owned(problems),
            unread: owned(unread),
        }
    }

    #[test]
    fn each_answer_has_its_own_status() {
        for (answer, expected) in [
            (None, Status::CouldNotCheck),
            (Some(probe(&[], &[])), Status::Pass),
            (Some(probe(&["bad"], &[])), Status::Fail),
            (Some(probe(&[], &["down"])), Status::CouldNotCheck),
            (Some(probe(&["bad"], &["down"])), Status::Fail),
        ] {
            assert_eq!(check(answer.clone()).status, expected, "{answer:?}");
        }
    }

    #[test]
    fn a_failure_also_says_what_was_not_read() {
        let detail = check(Some(probe(&["bad one", "bad two"], &["down"]))).detail;
        for part in ["bad one", "bad two", "down"] {
            assert!(detail.contains(part), "{detail}");
        }
    }
}
