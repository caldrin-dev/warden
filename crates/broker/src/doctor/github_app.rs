//! Doctor's check of the GitHub App. Having none is fine: GitHub tokens are optional,
//! and the check says what is missing for whoever wants them.

use warden_broker_proto::doctor::Check;
use warden_broker_proto::github_permissions::Permission;

use crate::policy::GithubAppProbe;

const NAME: &str = "github-app";

/// Which backend's words to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Backend {
    OnePassword,
    Local,
}

impl Backend {
    const fn how_to_add(self) -> &'static str {
        match self {
            Self::OnePassword => {
                "To mint GitHub tokens for agents, tag one item per owner warden:github-app, with the \
                 fields owner, app_id, installation_id and private_key (the App's RSA key as PEM), and \
                 optionally default_permissions and extra_permissions: see \
                 docs/1password-items.md."
            }
            Self::Local => {
                "GitHub tokens need the 1Password backend: the local backend cannot hold the \
                 App's key (docs/local-backend.md)."
            }
        }
    }
}

/// What is said of `sensitive`, the sensitive permissions in the default set of the App
/// item `whose`; nothing for none. The owner may choose them, so the check still passes.
fn warning(whose: &str, sensitive: &[Permission]) -> String {
    if sensitive.is_empty() {
        return String::new();
    }
    let names: Vec<String> = sensitive.iter().map(ToString::to_string).collect();
    format!(
        " Warning: default_permissions{whose} holds sensitive permissions, which every new \
         request then asks for: {}.",
        names.join(", ")
    )
}

/// The check; `None` when the backend could not be asked.
pub(super) fn check(probe: Option<GithubAppProbe>, backend: Backend) -> Check {
    match probe {
        None => Check::could_not_check(
            NAME,
            "Not checked: Connect or the vault is not usable.",
            "Fix Connect first, then run doctor again.",
        ),
        Some(GithubAppProbe::Accounts(apps)) => {
            let accounts = apps
                .iter()
                .map(|app| {
                    format!(
                        "{} (App {}, installation {})",
                        app.owner, app.policy.app_id, app.policy.installation_id
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            let warnings: String = apps
                .iter()
                .map(|app| warning(&format!(" of {}", app.owner), &app.sensitive_defaults))
                .collect();
            Check::pass(
                NAME,
                format!(
                    "GitHub Apps load for {accounts}. Loading them does not show that GitHub \
                     accepts them.{warnings}"
                ),
            )
        }
        Some(GithubAppProbe::Loaded {
            app_id,
            installation_id,
            sensitive_defaults,
        }) => Check::pass(
            NAME,
            format!(
                "The GitHub App loads: App {app_id}, installation {installation_id}. Loading \
                 it does not show that GitHub accepts it.{}",
                warning("", &sensitive_defaults)
            ),
        ),
        Some(GithubAppProbe::NotConfigured) => Check::pass(
            NAME,
            format!(
                "No GitHub App: GitHub tokens are off. {}",
                backend.how_to_add()
            ),
        ),
        Some(GithubAppProbe::Invalid(reason)) => Check::fail(NAME, reason, backend.how_to_add()),
        Some(GithubAppProbe::Unknown(reason)) => Check::could_not_check(
            NAME,
            reason,
            "Fix what the message names, then run doctor again.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use warden_broker_proto::doctor::Status;

    use super::{Backend, check};
    use crate::policy::{AccountProbe, GithubAppProbe, GithubTokenPolicy};

    fn status(probe: Option<GithubAppProbe>, backend: Backend) -> Status {
        check(probe, backend).status
    }

    #[test]
    fn doctor_reports_github_app_states() {
        let loaded = GithubAppProbe::Loaded {
            app_id: "123".to_owned(),
            installation_id: 456,
            sensitive_defaults: Vec::new(),
        };
        let report = check(Some(loaded), Backend::OnePassword);
        assert_eq!(report.status, Status::Pass);
        assert!(report.detail.contains("123") && report.detail.contains("456"));
        assert!(!report.detail.contains("Warning"), "{}", report.detail);

        for backend in [Backend::OnePassword, Backend::Local] {
            assert_eq!(status(None, backend), Status::CouldNotCheck);
            assert_eq!(
                status(Some(GithubAppProbe::NotConfigured), backend),
                Status::Pass
            );
            assert_eq!(
                status(Some(GithubAppProbe::Invalid("bad".to_owned())), backend),
                Status::Fail
            );
            assert_eq!(
                status(Some(GithubAppProbe::Unknown("out".to_owned())), backend),
                Status::CouldNotCheck
            );
        }
    }

    /// The owner chose them, so doctor says what they mean and does not fail.
    #[test]
    fn doctor_warns_of_sensitive_permissions_in_the_default() {
        let sensitive = vec!["workflows:write".parse().unwrap()];
        let loaded = GithubAppProbe::Loaded {
            app_id: "123".to_owned(),
            installation_id: 456,
            sensitive_defaults: sensitive.clone(),
        };
        let account = |owner: &str, sensitive_defaults| AccountProbe {
            owner: owner.to_owned(),
            policy: GithubTokenPolicy {
                app_id: "123".to_owned(),
                installation_id: 456,
            },
            sensitive_defaults,
        };
        let accounts = GithubAppProbe::Accounts(vec![
            account("example-owner", Vec::new()),
            account("example-org", sensitive),
        ]);
        for (probe, whose) in [(loaded, ""), (accounts, " of example-org")] {
            let report = check(Some(probe), Backend::OnePassword);
            assert_eq!(report.status, Status::Pass);
            let says = format!("Warning: default_permissions{whose} holds sensitive permissions");
            assert_eq!(report.detail.matches("Warning").count(), 1);
            assert!(report.detail.contains(&says), "{}", report.detail);
            assert!(report.detail.contains("workflows:write"));
        }
    }
}
