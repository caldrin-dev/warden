//! The doctor check of git's signing setup: if git signs through warden, that the
//! program it runs is there and will still be after an upgrade, that the other settings
//! are right, and that commits will work now.

use warden_broker_proto::doctor::Check;

use super::FIX_EARLIER;
use crate::client::CallError;
use crate::exe_path::{self, Problem};
use crate::setup_git::{current_value, is_repositorys};

/// The name of the check of git's signing setup.
pub const GIT_SIGNING: &str = "git.signing";

/// Git's settings for signing, each unset if `None`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GitSigning {
    /// `gpg.ssh.program`.
    pub program: Option<String>,
    /// `gpg.format`.
    pub format: Option<String>,
    /// `user.signingkey`.
    pub key: Option<String>,
    /// `commit.gpgsign`.
    pub sign_commits: Option<String>,
    /// Whether the current repository's own configuration sets one of these, so that
    /// setting them globally would not reach it.
    pub local: bool,
    /// What is wrong with the path of `program`, if it is a warden.
    pub problem: Option<Problem>,
}

/// What the broker says about signing for this agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningState {
    /// Whether this agent has an active grant.
    pub grant_active: bool,
    /// The broker's public key. Only an agent with an active grant can ask.
    pub public_key: Option<String>,
}

/// How git is set up to sign here.
pub fn live_setup() -> GitSigning {
    let value = |name: &str| current_value(name).ok().flatten();
    let mut git = GitSigning {
        program: value("gpg.ssh.program"),
        format: value("gpg.format"),
        key: value("user.signingkey"),
        sign_commits: value("commit.gpgsign"),
        local: [
            "gpg.ssh.program",
            "gpg.format",
            "user.signingkey",
            "commit.gpgsign",
        ]
        .iter()
        .any(|name| is_repositorys(name).unwrap_or_default()),
        problem: None,
    };
    if through_warden(&git) {
        git.problem = git.program.as_deref().and_then(exe_path::problem);
    }
    git
}

/// Whether git is set to sign through warden.
pub fn through_warden(git: &GitSigning) -> bool {
    git.program.as_deref().is_some_and(|program| {
        std::path::Path::new(program)
            .file_name()
            .is_some_and(|name| name == "warden")
    })
}

/// The check of git's signing setup: if it goes through warden, that all of it is
/// right, and that commits will work now. `state` is `None` when the broker was not
/// asked.
pub fn git_signing_check(
    git: &GitSigning,
    state: Option<Result<SigningState, CallError>>,
) -> Check {
    let setup = if git.local {
        "Run `warden setup git --local` in this repository."
    } else {
        "Run `warden setup git`."
    };
    if !through_warden(git) {
        return Check::pass(
            GIT_SIGNING,
            "Git does not sign through warden here; `warden setup git` would set that up.",
        );
    }
    if let Some(problem) = git.problem.as_ref().filter(|problem| problem.fixable) {
        return Check::fail(
            GIT_SIGNING,
            format!("gpg.ssh.program is {}.", problem.detail),
            setup,
        );
    }
    if git.format.as_deref() != Some("ssh") {
        return Check::fail(GIT_SIGNING, "gpg.format is not ssh.", setup);
    }
    if git.sign_commits.as_deref() != Some("true") {
        return Check::fail(GIT_SIGNING, "commit.gpgsign is not on.", setup);
    }
    let state = match state {
        None => {
            return Check::could_not_check(
                GIT_SIGNING,
                "Not checked: the credential is not available.",
                FIX_EARLIER,
            );
        }
        Some(Err(CallError::Unavailable(reason) | CallError::CallStopped(reason))) => {
            return Check::could_not_check(
                GIT_SIGNING,
                reason,
                "Get the broker answering, then run doctor again. Commits fail until it does.",
            );
        }
        Some(Err(e)) => {
            return Check::fail(
                GIT_SIGNING,
                e.to_string(),
                "Ask the owner whether commit signing is configured on the broker.",
            );
        }
        Some(Ok(state)) => state,
    };
    let Some(public_key) = state.public_key.filter(|_| state.grant_active) else {
        return Check::fail(
            GIT_SIGNING,
            "This agent has no active commit signing grant, so `git commit` fails.",
            "Ask the owner: warden request signing --goal \"<why this agent commits>\"",
        );
    };
    if git.key.as_deref() != Some(format!("key::{public_key}").as_str()) {
        return Check::fail(
            GIT_SIGNING,
            "user.signingkey is not the key the broker signs with, so commits fail.",
            setup,
        );
    }
    let note = git.problem.as_ref().map_or_else(String::new, |problem| {
        format!(
            " gpg.ssh.program is {}: run `warden setup git` again after each upgrade.",
            problem.detail
        )
    });
    Check::pass(
        GIT_SIGNING,
        format!("Git signs through warden, and this agent has an active grant.{note}"),
    )
}

#[cfg(test)]
mod tests {
    use warden_broker_proto::doctor::Status;

    use super::{GitSigning, Problem, SigningState, git_signing_check};

    fn set_up(fixable: bool, local: bool) -> GitSigning {
        GitSigning {
            program: Some("/opt/warden-1.0.0/warden".to_owned()),
            format: Some("ssh".to_owned()),
            key: Some("key::ssh-ed25519 AAAA".to_owned()),
            sign_commits: Some("true".to_owned()),
            local,
            problem: Some(Problem {
                detail: "/opt/warden-1.0.0/warden, a versioned path".to_owned(),
                fixable,
            }),
        }
    }

    #[test]
    fn a_path_setup_would_correct_fails_and_names_the_scope_to_run_it_in() {
        for (local, action) in [
            (false, "Run `warden setup git`."),
            (true, "Run `warden setup git --local` in this repository."),
        ] {
            let check = git_signing_check(&set_up(true, local), None);
            assert_eq!(check.status, Status::Fail);
            assert!(check.detail.contains("/opt/warden-1.0.0/warden"));
            assert_eq!(check.action.as_deref(), Some(action));
        }
    }

    #[test]
    fn a_versioned_path_with_nothing_better_passes_with_a_note() {
        let state = SigningState {
            grant_active: true,
            public_key: Some("ssh-ed25519 AAAA".to_owned()),
        };
        let check = git_signing_check(&set_up(false, false), Some(Ok(state)));
        assert_eq!(check.status, Status::Pass);
        assert!(
            check.detail.contains("again after each upgrade"),
            "{}",
            check.detail
        );
    }
}
