//! The doctor check of GitHub tokens: if git takes its GitHub credential from
//! warden, that it takes it from this warden alone, and whether this agent has a
//! grant.
//!
//! Git asks one list of helpers for a `https://github.com` URL: the generic
//! `credential.helper` values and those of every `credential.<url>.helper` whose
//! URL matches, in the order git reads its configuration, an empty value dropping
//! all before it (gitcredentials(7)). Git matches with the URL's path, and drops the
//! path only afterwards unless `credential.useHttpPath` is set, so an entry for one
//! repository or owner is asked too, and sent `store` with the token. Which entries
//! apply is left to git itself; when git cannot say, the check could not run.

mod config;

use std::fmt::Write as _;
use std::path::Path;
use std::process::Command;

use warden_broker_proto::doctor::Check;
use warden_broker_proto::{GrantAccess, GrantView};

pub(crate) use self::config::{Entry, Source, includes, signer_entries, signing_entries};
use super::FIX_EARLIER;
use crate::client::CallError;
use crate::exe_path::{self, Problem};
use crate::git_settings::{Scope, is_warden};
use crate::setup_github::local::GH_WITH_TOKEN;
use crate::setup_github::{USE_HTTP_PATH_KEY, Wrapper, helper_program, installed_wrapper};

/// The check's name.
pub(crate) const NAME: &str = "github.token";

/// What the owner does when git's configuration could not be read.
pub(crate) const READ_GIT: &str = "Check that `git config --list` runs and reads the configuration, then \
                        run doctor again.";

/// What the owner does when git's setup for warden is wrong: in the repository's own
/// configuration when that is where it is set, as git reads it after the global one.
const fn setup_action(local: bool) -> &'static str {
    if local {
        "Run `warden setup github --local` in this repository."
    } else {
        "Run `warden setup github`."
    }
}

/// What the owner does about entries that git reads after the file setup writes to.
fn remove_action(entries: &[&Entry]) -> String {
    let others = if entries.iter().any(|entry| entry.is_for_other_hosts()) {
        " Logins to other hosts may depend on it: first set the same for each of those hosts, under \
         `credential.https://<host>`."
    } else {
        ""
    };
    format!(
        "Remove {}: git reads that after what `warden setup github` writes, so running it again \
         changes nothing.{others} Then run doctor again.",
        places(entries)
    )
}

/// What the owner does about `left`, the entries still [`in_the_way`] after setup wrote its
/// settings to `scope`, at the end of the file where it could.
pub(crate) fn leftover_action(left: &[Entry], scope: Scope) -> String {
    let (movable, later): (Vec<&Entry>, Vec<&Entry>) =
        left.iter().partition(|entry| is_in(entry, scope));
    let mut actions = Vec::new();
    if !movable.is_empty() {
        actions.push(format!(
            "Move {} above the `[credential \"https://github.com\"]` section that names warden, \
             or the `include` that reads it: setup could not move that section, which holds \
             something else too. Then run doctor again.",
            places(&movable)
        ));
    }
    if !later.is_empty() {
        actions.push(remove_action(&later));
    }
    actions.join(" ")
}

/// Whether `entry` is in the file that a setup of `scope` writes to, or in one it includes.
pub(crate) fn is_in(entry: &Entry, scope: Scope) -> bool {
    entry.source
        == match scope {
            Scope::Global => Source::Global,
            Scope::Local => Source::Local,
        }
}

/// Each of `entries` and where it is, once.
pub(crate) fn places(entries: &[&Entry]) -> String {
    let mut places: Vec<String> = Vec::new();
    for entry in entries {
        let place = entry.place();
        if !places.contains(&place) {
            places.push(place);
        }
    }
    places.join(", ")
}

/// How git is set up to get GitHub credentials.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct GithubSetup {
    /// The helpers git asks for some `https://github.com` URL, in order.
    pub helpers: Vec<Entry>,
    /// This program's path as `warden setup github` writes it, if it can tell.
    pub this_program: Option<String>,
    /// The values of `useHttpPath` for some `https://github.com` URL, in order. Git goes
    /// by the last one that applies to a URL, however specific the others are.
    pub use_http_path_entries: Vec<Entry>,
    /// What is wrong with the path of a warden that git asks, and the entry naming it.
    pub problem: Option<(Problem, Entry)>,
    /// Whether `~/.local/bin/gh` is the wrapper `warden setup github` writes.
    pub wrapper: bool,
    /// What that wrapper runs that is gone or, for warden, versioned.
    pub wrapper_problem: Option<String>,
}

impl GithubSetup {
    /// The helpers git asks: an empty value drops those before it, so what counts
    /// follows the last.
    fn used(&self) -> &[Entry] {
        &self.helpers[self.first_used()..]
    }

    fn first_used(&self) -> usize {
        self.helpers
            .iter()
            .rposition(|helper| helper.value.is_empty())
            .map_or(0, |last| last + 1)
    }

    /// Whether `helper` runs this warden, or another one.
    fn runs_warden(&self, helper: &Entry) -> bool {
        matches!(
            kind(&helper.value, self.this_program.as_deref()),
            Kind::This | Kind::OtherWarden
        )
    }

    /// Which of `helpers` keep git from asking this warden alone: the others that it asks,
    /// or the empty value after which it asks none.
    fn others(&self) -> Vec<usize> {
        let first = self.first_used();
        if first == self.helpers.len() {
            return first.checked_sub(1).into_iter().collect();
        }
        let this = self.this_program.as_deref();
        (first..self.helpers.len())
            .filter(|&at| kind(&self.helpers[at].value, this) != Kind::This)
            .collect()
    }

    /// The entries that keep git from sending the repository to the helper for some URL:
    /// each `false` that no later entry overrides wherever it applies.
    fn without_path(&self) -> Vec<&Entry> {
        let entries = &self.use_http_path_entries;
        entries
            .iter()
            .enumerate()
            .filter(|(at, entry)| {
                entry.value != "true"
                    && !entries[at + 1..]
                        .iter()
                        .any(|later| later.is_for_all_of_github() || later.key == entry.key)
            })
            .map(|(_, entry)| entry)
            .collect()
    }

    /// Whether git sends the repository to the helper for every `https://github.com` URL.
    fn sends_path(&self) -> bool {
        self.without_path().is_empty()
            && self
                .use_http_path_entries
                .iter()
                .any(|entry| entry.value == "true" && entry.is_for_all_of_github())
    }

    /// Whether the current repository's own configuration has a say.
    fn is_local(&self) -> bool {
        self.helpers
            .iter()
            .chain(&self.use_http_path_entries)
            .any(|entry| entry.source.is_repository())
    }

    /// Whether git asks warden in this repository and not in others.
    fn local_only(&self) -> bool {
        let mut wardens = self.helpers.iter().filter(|h| self.runs_warden(h));
        wardens.clone().next().is_some() && wardens.all(|h| h.source.is_repository())
    }

    /// The part of git's configuration that the setup named by [`setup_action`] writes.
    fn target(&self) -> Source {
        if self.is_local() {
            Source::Local
        } else {
            Source::Global
        }
    }

    /// What corrects the helpers git asks: setup, or removing those it leaves in force.
    fn helpers_action(&self) -> String {
        let others = self.others().into_iter().map(|at| &self.helpers[at]);
        self.action_for(others.collect())
    }

    /// What has git send the repository: setup, or removing the values it leaves in force.
    fn use_http_path_action(&self) -> String {
        self.action_for(self.without_path())
    }

    /// What corrects `wrong`. Running setup again does, as it puts its settings after the
    /// others of the file it writes to, unless git reads one from a later part.
    fn action_for(&self, mut wrong: Vec<&Entry>) -> String {
        let target = self.target();
        wrong.retain(|entry| entry.source > target);
        if wrong.is_empty() {
            setup_action(self.is_local()).to_owned()
        } else {
            remove_action(&wrong)
        }
    }
}

/// How git is set up here, as `configure` points it.
fn setup_with(configure: impl Fn(&mut Command)) -> Result<GithubSetup, String> {
    Ok(GithubSetup {
        helpers: config::helpers(&configure)?,
        this_program: crate::setup_github::this_program(),
        use_http_path_entries: config::use_http_path_entries(&configure)?,
        ..GithubSetup::default()
    })
}

/// The entries that keep git from taking its GitHub credential from this warden alone, or
/// from sending it the repository, now that setup has written to `scope`: those of the
/// current repository do not matter to a global setup.
pub(crate) fn in_the_way(scope: Scope) -> Result<Vec<Entry>, String> {
    let mut setup = setup_with(|_| {})?;
    if scope == Scope::Global {
        setup.helpers.retain(|e| !e.source.is_repository());
        setup
            .use_http_path_entries
            .retain(|e| !e.source.is_repository());
    }
    let helpers = setup.others().into_iter().map(|at| &setup.helpers[at]);
    Ok(helpers.chain(setup.without_path()).cloned().collect())
}

/// The helpers that run a warden for GitHub, in the file that `scope` names or in another
/// that git reads as part of it.
pub(crate) fn wardens_helpers(scope: Scope) -> Result<Vec<Entry>, String> {
    let mut helpers = config::helpers(&|_: &mut Command| {})?;
    helpers.retain(|helper| {
        is_in(helper, scope)
            && helper_program(&helper.value).is_some_and(|program| is_warden(&program))
    });
    Ok(helpers)
}

/// How git and `gh` are set up here, or why that could not be told.
pub(crate) fn live_setup() -> Result<GithubSetup, String> {
    let mut setup = setup_with(|_| {})?;
    let problem = setup.used().iter().find_map(|helper| {
        let program = helper_program(&helper.value).filter(|program| is_warden(program))?;
        Some((exe_path::problem(&program)?, helper.clone()))
    });
    setup.problem = problem;
    if let Some(wrapper) = installed_wrapper() {
        setup.wrapper = true;
        setup.wrapper_problem = wrapper_problem(&wrapper);
    }
    Ok(setup)
}

/// What is wrong with the programs `wrapper` runs, if running setup again corrects it.
fn wrapper_problem(wrapper: &Wrapper) -> Option<String> {
    let warden = wrapper
        .warden
        .as_deref()
        .and_then(exe_path::problem)
        .filter(|problem| problem.fixable)
        .map(|problem| problem.detail);
    let runs = warden.or_else(|| {
        let gh = wrapper.gh.as_deref()?;
        exe_path::is_gone(Path::new(gh)).then(|| format!("{gh}, which no longer exists"))
    })?;
    Some(format!("{} runs {runs}.", wrapper.path.display()))
}

/// Whether `grants` hold a GitHub token grant.
pub(crate) fn has_grant(grants: &[GrantView]) -> bool {
    grants
        .iter()
        .any(|grant| matches!(grant.access, GrantAccess::GithubToken(_)))
}

/// What a helper value is to this check.
#[derive(Debug, PartialEq, Eq)]
enum Kind {
    /// This program.
    This,
    /// Another program called `warden`.
    OtherWarden,
    /// A value naming warden in a form this check cannot read.
    Unreadable,
    /// Anything else, an empty value included.
    Other,
}

/// Whether two paths name the same program: the same text, or the same file once
/// symlinks are resolved. A helper written by `warden setup github` names the path
/// warden was started from, which doctor may not have been.
fn same_program(a: &str, b: &str) -> bool {
    a == b
        || matches!(
            (std::fs::canonicalize(a), std::fs::canonicalize(b)),
            (Ok(a), Ok(b)) if a == b
        )
}

fn kind(value: &str, this_program: Option<&str>) -> Kind {
    match helper_program(value) {
        Some(program) if this_program.is_some_and(|this| same_program(&program, this)) => {
            Kind::This
        }
        Some(program) if is_warden(&program) => Kind::OtherWarden,
        None if value.contains("warden") => Kind::Unreadable,
        Some(_) | None => Kind::Other,
    }
}

/// Whether git takes its GitHub credential from a warden, among others or not.
pub(crate) fn through_warden(setup: &GithubSetup) -> bool {
    setup.helpers.iter().any(|helper| setup.runs_warden(helper))
}

/// The failure when the helpers git asks are not this warden alone.
fn not_alone(setup: &GithubSetup) -> Check {
    let action = setup.helpers_action();
    if let [only] = setup.used()
        && setup.runs_warden(only)
    {
        return Check::fail(
            NAME,
            format!("{} runs another warden than this one.", only.place()),
            action,
        );
    }
    let others: Vec<&Entry> = setup
        .others()
        .into_iter()
        .map(|at| &setup.helpers[at])
        .collect();
    let detail = if setup.used().is_empty() {
        format!(
            "Git asks no credential helper for some https://github.com URLs: an empty value comes \
             after warden's, {}.",
            places(&others)
        )
    } else if setup.used().len() == others.len() {
        format!(
            "Git asks other credential helpers for https://github.com URLs, and not warden: {}.",
            places(&others)
        )
    } else {
        format!(
            "Git asks other credential helpers for https://github.com URLs as well as warden's, \
             and hands them the token to store: {}.",
            places(&others)
        )
    };
    Check::fail(NAME, detail, action)
}

/// What a passing check says besides: a path that the next upgrade breaks, and how to
/// run `gh` where only this repository is set up.
fn notes(setup: &GithubSetup) -> String {
    let mut notes = String::new();
    if let Some((problem, _)) = &setup.problem {
        let _ = write!(
            notes,
            " The credential helper is {}: run setup again after each upgrade.",
            problem.detail
        );
    }
    if setup.local_only() {
        notes.push_str(" That is set up for this repository only.");
        if !setup.wrapper {
            let _ = write!(notes, " Run gh here as `{GH_WITH_TOKEN}`.");
        }
    }
    notes
}

/// The failure for a path recorded by an earlier setup that running it again corrects:
/// git's credential helper first, then what the `gh` wrapper runs.
fn stale_path(setup: &GithubSetup) -> Option<Check> {
    if let Some((problem, helper)) = setup.problem.as_ref().filter(|(p, _)| p.fixable) {
        return Some(Check::fail(
            NAME,
            format!("Git's credential helper is {}.", problem.detail),
            if helper.source > Source::Local {
                remove_action(&[helper])
            } else {
                setup_action(helper.source.is_repository()).to_owned()
            },
        ));
    }
    let problem = setup.wrapper_problem.as_deref()?;
    Some(Check::fail(
        NAME,
        problem,
        "Run `warden setup github`, or delete that file if you no longer want gh to use warden.",
    ))
}

/// The check: `setup` is how git asks for GitHub credentials, or why that could not
/// be told; `scoped` is whether the broker says it scopes GitHub grants to
/// repositories, `None` when it could not be asked; `grant` is whether this agent
/// has an active grant, `None` when the broker was not asked.
pub(crate) fn check(
    setup: &Result<GithubSetup, String>,
    scoped: Option<bool>,
    grant: Option<Result<bool, CallError>>,
) -> Check {
    let setup = match setup {
        Ok(setup) => setup,
        Err(reason) => return Check::could_not_check(NAME, reason.clone(), READ_GIT),
    };
    let this = setup.this_program.as_deref();
    let used = setup.used();
    if let Some(odd) = used
        .iter()
        .find(|helper| kind(&helper.value, this) == Kind::Unreadable)
    {
        return Check::could_not_check(
            NAME,
            format!(
                "{} names warden in a form this check cannot read, so it cannot tell which \
                 helpers git asks.",
                odd.place()
            ),
            setup.helpers_action(),
        );
    }
    if let Some(stale) = stale_path(setup) {
        return stale;
    }
    if !through_warden(setup) {
        return Check::pass(
            NAME,
            "Git does not take GitHub credentials from warden here; `warden setup github` would \
             set that up, or `warden setup github --local` for this repository only.",
        );
    }
    if !matches!(used, [only] if kind(&only.value, this) == Kind::This) {
        return not_alone(setup);
    }
    if !setup.sends_path() {
        let wrong = setup.without_path();
        let why = if wrong.is_empty() {
            format!("{USE_HTTP_PATH_KEY} is not true")
        } else {
            format!("false: {}", places(&wrong))
        };
        return Check::fail(
            NAME,
            format!("git does not send the repository to warden ({why})"),
            setup.use_http_path_action(),
        );
    }
    if scoped == Some(false) {
        return Check::fail(
            NAME,
            "The broker does not support repository-scoped grants, so git and gh get no GitHub \
             token from it.",
            "Upgrade the broker, then run doctor again.",
        );
    }
    // Said only when the broker answered: a failed info call says nothing about scoping.
    let support = if scoped == Some(true) {
        ", the broker supports repository-scoped grants"
    } else {
        ""
    };
    let notes = notes(setup);
    match grant {
        None => Check::could_not_check(
            NAME,
            "Not checked: the credential is not available.",
            FIX_EARLIER,
        ),
        Some(Err(CallError::Unavailable(reason) | CallError::CallStopped(reason))) => {
            Check::could_not_check(
                NAME,
                reason,
                "Get the broker answering, then run doctor again. git and gh get no GitHub \
                 token until it does.",
            )
        }
        Some(Err(e)) => Check::fail(
            NAME,
            e.to_string(),
            "Ask the owner whether GitHub tokens are configured on the broker.",
        ),
        Some(Ok(true)) => Check::pass(
            NAME,
            format!(
                "Git takes GitHub tokens from warden{support}, and this agent has an active \
                 grant.{notes}"
            ),
        ),
        Some(Ok(false)) => Check::pass(
            NAME,
            format!(
                "Git takes GitHub tokens from warden{support}. This agent has no active grant \
                 yet: the first git or gh call to a repository asks the owner for one and waits.{notes}"
            ),
        ),
    }
}

#[cfg(test)]
mod tests;
