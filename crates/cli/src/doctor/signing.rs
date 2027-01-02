//! The doctor check of git's signing setup: if git signs through warden, that the
//! program it runs is there and will still be after an upgrade, that the other settings
//! are right, and that commits will work now.

use warden_broker_proto::doctor::Check;

use super::FIX_EARLIER;
use super::github::{Entry, READ_GIT, Source, places, signing_entries};
use crate::client::CallError;
use crate::exe_path::{self, Problem};
use crate::git_settings::{Host, Scope, is_warden};
use crate::setup_git::{FORMAT, KEY, PROGRAM, SIGN_COMMITS, finished_key, wrote_key};

/// The name of the check of git's signing setup.
pub(crate) const GIT_SIGNING: &str = "git.signing";

/// Git's settings for signing, each unset if `None`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct GitSigning {
    /// Why git's configuration could not be read, which leaves the rest unset.
    pub unreadable: Option<String>,
    /// `gpg.ssh.program`.
    pub program: Option<String>,
    /// `gpg.format`.
    pub format: Option<String>,
    /// `user.signingkey`.
    pub key: Option<String>,
    /// `commit.gpgsign`, `true` or `false` however it is written.
    pub sign_commits: Option<String>,
    /// Whether the current repository's own configuration sets one of these, so that
    /// setting them globally would not reach it.
    pub local: bool,
    /// Whether `program` is a warden, so that git is set to sign through it.
    pub through_warden: bool,
    /// What is wrong with the path of `program`, if it is a warden.
    pub problem: Option<Problem>,
    /// Those of these settings that git reads after the ones setup writes, so that running
    /// it again would not change what git goes by.
    pub later: Vec<Entry>,
    /// The warden that git would run if it did not read `program` after it.
    pub overridden: Option<Entry>,
    /// The entries of `program`, `format` and `sign_commits` that keep git from signing
    /// every commit through warden.
    pub unfit: Vec<Entry>,
    /// Whether warden was set up in the current repository itself, by its program or its
    /// record there. Where it was not, the repository's own settings are someone's choice
    /// over a global setup.
    pub set_up_here: bool,
}

impl GitSigning {
    /// The setting `name`, when setup cannot change what git goes by.
    fn out_of_reach(&self, name: &str) -> Option<&Entry> {
        self.later.iter().find(|entry| entry.key == name)
    }

    /// The command that sets git up, where the settings are.
    const fn setup(&self) -> &'static str {
        if self.local {
            "`warden setup git --local`"
        } else {
            "`warden setup git`"
        }
    }

    /// What corrects the setting `name`: setup, unless git reads another value after it.
    fn action(&self, name: &str) -> String {
        match self.out_of_reach(name) {
            Some(entry) => later_action(&[entry]),
            None if self.local => format!("Run {} in this repository.", self.setup()),
            None => format!("Run {}.", self.setup()),
        }
    }

    /// Where the setting `name` that is not as warden needs it is, to end a sentence with.
    fn unfit_place(&self, name: &str) -> String {
        self.unfit
            .iter()
            .find(|entry| entry.key == name)
            .map_or_else(String::new, |entry| {
                format!(": git reads {}", entry.place())
            })
    }

    /// Those of [`Self::unfit`] that the current repository chose over a global setup.
    fn chosen_here(&self) -> Vec<&Entry> {
        self.unfit
            .iter()
            .filter(|entry| !self.set_up_here && entry.source.is_repository())
            .collect()
    }
}

/// What the owner does about entries that git reads after those setup writes.
pub(crate) fn later_action(entries: &[&Entry]) -> String {
    format!(
        "Remove or change {}: git reads that after what `warden setup git` writes, so running it \
         again changes nothing. Then run doctor again.",
        places(entries)
    )
}

/// What the broker says about signing for this agent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SigningState {
    /// Whether this agent has an active grant.
    pub grant_active: bool,
    /// The broker's public key. Only an agent with an active grant can ask.
    pub public_key: Option<String>,
}

/// The value that git goes by: the last one it reads.
pub(crate) fn in_force<'a>(entries: &'a [Entry], name: &str) -> Option<&'a Entry> {
    entries.iter().rfind(|entry| entry.key == name)
}

/// Whether git signs every commit where it reads `found`, with whatever program.
pub(crate) fn signs_commits(found: &[Entry]) -> bool {
    in_force(found, SIGN_COMMITS).is_some_and(|entry| entry.value == "true")
}

/// Whether `entry` counts for what `scope` has git do: the current repository's do not for
/// the global configuration, which is for every other repository too.
pub(crate) fn covers(scope: Scope, entry: &Entry) -> bool {
    scope == Scope::Local || !entry.source.is_repository()
}

/// The settings of `found`, all that git reads, that it goes by instead of `wanted`, now
/// that setup has written those to `scope`: the current repository's do not matter to a
/// global setup, which [`own_choices`] has.
pub(crate) fn not_in_force<'a>(
    found: &'a [Entry],
    scope: Scope,
    wanted: &[(&str, String)],
) -> Vec<&'a Entry> {
    wanted
        .iter()
        .filter_map(|(name, value)| {
            found
                .iter()
                .rfind(|entry| entry.key == *name && covers(scope, entry))
                .filter(|entry| entry.value != *value)
        })
        .collect()
}

/// Whether `program` is a warden, by its name or by a record of setup among `found`.
pub(crate) fn is_wardens_program(found: &[Entry], program: &str) -> bool {
    is_warden(program)
        || found
            .iter()
            .any(|entry| entry.key == wrote_key(PROGRAM) && entry.value == program)
}

/// The current repository's own settings that git goes by instead of `wanted`, which a
/// global setup wrote. Another warden is none: git signs through warden with it.
pub(crate) fn own_choices<'a>(found: &'a [Entry], wanted: &[(&str, String)]) -> Vec<&'a Entry> {
    wanted
        .iter()
        .filter_map(|(name, value)| {
            in_force(found, name).filter(|entry| {
                entry.source.is_repository()
                    && entry.value != *value
                    && !(entry.key == PROGRAM && is_wardens_program(found, &entry.value))
            })
        })
        .collect()
}

/// How git is set up to sign on the machine `on`.
pub(crate) fn live_setup(on: &dyn Host) -> GitSigning {
    read_setup(on).unwrap_or_else(|reason| GitSigning {
        unreadable: Some(reason),
        ..GitSigning::default()
    })
}

fn read_setup(on: &dyn Host) -> Result<GitSigning, String> {
    let found = signing_entries(on, &[])?;
    let used: Vec<&Entry> = [PROGRAM, FORMAT, KEY, SIGN_COMMITS]
        .into_iter()
        .filter_map(|name| in_force(&found, name))
        .collect();
    let local = used.iter().any(|entry| entry.source.is_repository());
    let (scope, target) = if local {
        (Scope::Local, Source::Local)
    } else {
        (Scope::Global, Source::Global)
    };
    // Those of the file that setup writes to, without what it includes.
    let own = if used.iter().any(|entry| entry.source == target) {
        signing_entries(on, &[scope.flag()])?
    } else {
        Vec::new()
    };
    // Setup replaces a value where it is in its file, so one that an include puts in force
    // over it stays in force.
    let is_later = |entry: &Entry| {
        entry.source > target
            || (entry.source == target
                && in_force(&own, &entry.key).is_some_and(|own| own.origin != entry.origin))
    };
    let value = |name: &str| in_force(&found, name).map(|entry| entry.value.clone());
    let is_wardens =
        |entry: &Entry| entry.key == PROGRAM && is_wardens_program(&found, &entry.value);
    let through_warden = in_force(&found, PROGRAM).is_some_and(is_wardens);
    let warden = found.iter().rfind(|entry| is_wardens(entry));
    let unfit = used.iter().filter(|entry| match entry.key.as_str() {
        PROGRAM => !is_wardens(entry),
        FORMAT => entry.value != "ssh",
        SIGN_COMMITS => entry.value != "true",
        _ => false,
    });
    let unfit = unfit.map(|&entry| entry.clone()).collect();
    let mut git = GitSigning {
        unreadable: None,
        program: value(PROGRAM),
        format: value(FORMAT),
        key: value(KEY),
        sign_commits: value(SIGN_COMMITS),
        local,
        through_warden,
        problem: None,
        later: used
            .into_iter()
            .filter(|entry| is_later(entry))
            .cloned()
            .collect(),
        overridden: None,
        unfit,
        set_up_here: found.iter().any(|entry| {
            entry.source.is_repository()
                && (is_wardens(entry) || entry.key == finished_key(PROGRAM))
        }),
    };
    if through_warden {
        git.problem = git.program.as_deref().and_then(exe_path::problem);
    } else {
        git.overridden = warden.cloned();
    }
    Ok(git)
}

/// The check when git signs with another program than warden, or none. That is a choice,
/// but not where this repository was set up to sign through warden and another setting of
/// it keeps git from doing so.
fn not_through_warden(git: &GitSigning) -> Check {
    if let Some(warden) = &git.overridden {
        let detail = format!(
            "Git does not sign through warden here{}, after warden's, {}.",
            git.unfit_place(PROGRAM),
            places(&[warden])
        );
        return if git.set_up_here {
            Check::fail(GIT_SIGNING, detail, git.action(PROGRAM))
        } else {
            Check::pass(GIT_SIGNING, detail)
        };
    }
    if git.set_up_here {
        let action = git.out_of_reach(PROGRAM).map_or_else(
            || {
                "Run `warden setup git --local` in this repository, or `warden setup git --local \
                 --undo` if it is not to sign through warden."
                    .to_owned()
            },
            |entry| later_action(&[entry]),
        );
        return Check::fail(
            GIT_SIGNING,
            format!(
                "Git does not sign through warden here{}, though warden was set up in this \
                 repository.",
                git.unfit_place(PROGRAM)
            ),
            action,
        );
    }
    let first = git.out_of_reach(PROGRAM).map_or_else(String::new, |entry| {
        format!(", once {} is removed", places(&[entry]))
    });
    Check::pass(
        GIT_SIGNING,
        format!(
            "Git does not sign through warden here; {} would set that up{first}.",
            git.setup()
        ),
    )
}

/// The check of git's signing setup: if it goes through warden, that all of it is
/// right, and that commits will work now. `state` is `None` when the broker was not
/// asked.
pub(crate) fn git_signing_check(
    git: &GitSigning,
    state: Option<Result<SigningState, CallError>>,
) -> Check {
    if let Some(reason) = &git.unreadable {
        return Check::could_not_check(GIT_SIGNING, reason.clone(), READ_GIT);
    }
    if !git.through_warden {
        return not_through_warden(git);
    }
    let chosen = git.chosen_here();
    if !chosen.is_empty() {
        return Check::pass(
            GIT_SIGNING,
            format!(
                "Git does not sign every commit through warden here: this repository sets its own \
                 {}, over a global setup of warden.",
                places(&chosen)
            ),
        );
    }
    if let Some(problem) = git.problem.as_ref().filter(|problem| problem.fixable) {
        return Check::fail(
            GIT_SIGNING,
            format!("gpg.ssh.program is {}.", problem.detail),
            git.action(PROGRAM),
        );
    }
    if git.format.as_deref() != Some("ssh") {
        return Check::fail(
            GIT_SIGNING,
            format!("gpg.format is not ssh{}.", git.unfit_place(FORMAT)),
            git.action(FORMAT),
        );
    }
    if git.sign_commits.as_deref() != Some("true") {
        return Check::fail(
            GIT_SIGNING,
            format!("commit.gpgsign is not on{}.", git.unfit_place(SIGN_COMMITS)),
            git.action(SIGN_COMMITS),
        );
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
            git.action(KEY),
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
            through_warden: true,
            problem: Some(Problem {
                detail: "/opt/warden-1.0.0/warden, a versioned path".to_owned(),
                fixable,
            }),
            ..GitSigning::default()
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

    #[test]
    fn a_configuration_git_cannot_read_is_not_a_verdict() {
        let git = GitSigning {
            unreadable: Some("git could not read its configuration (exit 128)".to_owned()),
            ..GitSigning::default()
        };
        assert_eq!(git_signing_check(&git, None).status, Status::CouldNotCheck);
    }
}
