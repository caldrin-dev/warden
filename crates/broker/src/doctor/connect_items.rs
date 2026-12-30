//! Doctor's checks of SSH, API and Nomad items in 1Password.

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
    let withdrawn = match probe.withdrawn {
        0 => ".".to_owned(),
        n => format!(". Ignored {n} warden item(s) that Connect reports as archived or deleted."),
    };
    if !probe.problems.is_empty() {
        let mut detail = probe.problems.join("; ");
        if let Some(unread) = unread {
            detail = format!("{detail}. {unread}");
        }
        return Check::fail(
            NAME,
            format!("{detail}{withdrawn}"),
            "Fix each item in 1Password: the rules are in docs/1password-items.md.",
        );
    }
    if let Some(unread) = unread {
        return Check::could_not_check(
            NAME,
            format!("{unread}{withdrawn}"),
            "Check Connect's logs, then run doctor again.",
        );
    }
    let aws = if probe.aws_issuer {
        format!(", one AWS issuer and {} AWS target(s)", probe.aws_targets)
    } else {
        String::new()
    };
    let issuer = if probe.issuer.is_some() {
        ", warden's own issuer"
    } else {
        ""
    };
    let cloudflare = match probe.cloudflare {
        0 => String::new(),
        n => format!(", {n} Cloudflare issuer(s)"),
    };
    let tailscale = match probe.tailscale {
        0 => String::new(),
        n => format!(", {n} Tailscale target(s)"),
    };
    Check::pass(
        NAME,
        format!(
            "{} SSH target item(s) and {} API secret item(s), {} Nomad target(s){tailscale}{cloudflare}{aws}{issuer}, all valid{withdrawn}",
            probe.targets, probe.api_secrets, probe.nomad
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
            nomad: 0,
            tailscale: 0,
            cloudflare: 0,
            aws_targets: 0,
            aws_issuer: false,
            issuer: None,
            problems: owned(problems),
            unread: owned(unread),
            withdrawn: 0,
        }
    }

    #[test]
    fn every_answer_says_how_many_items_were_ignored() {
        for (problems, unread) in [(&[][..], &[][..]), (&["bad"], &[]), (&[], &["down"])] {
            let mut answer = probe(problems, unread);
            assert!(!check(Some(answer.clone())).detail.contains("Ignored"));
            answer.withdrawn = 3;
            let detail = check(Some(answer)).detail;
            assert!(detail.contains("Ignored 3 warden item(s)"), "{detail}");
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
