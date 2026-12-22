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

use std::fmt::Write as _;
use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use warden_broker_proto::doctor::Check;
use warden_broker_proto::{GrantAccess, GrantView};

use super::FIX_EARLIER;
use crate::client::CallError;
use crate::exe_path::{self, Problem};
use crate::setup_git::Scope;
use crate::setup_github::local::GH_WITH_TOKEN;
use crate::setup_github::{USE_HTTP_PATH_KEY, Wrapper, helper_program, installed_wrapper};

/// The check's name.
pub const NAME: &str = "github.token";

/// The host git asks about.
const GITHUB_HOST: &str = "github.com";

/// What the owner does when git's configuration could not be read.
const READ_GIT: &str = "Check that `git config --list` runs and reads the configuration, then \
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

/// One credential helper entry of git's configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Helper {
    /// Its key, such as `credential.helper` or `credential.https://github.com.helper`.
    pub key: String,
    /// Its value: the helper, or empty to drop the helpers before it.
    pub value: String,
}

/// How git is set up to get GitHub credentials.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GithubSetup {
    /// The helpers git asks for some `https://github.com` URL, in order.
    pub helpers: Vec<Helper>,
    /// This program's path as `warden setup github` writes it, if it can tell.
    pub this_program: Option<String>,
    /// Whether `credential.https://github.com.useHttpPath` is true, so that git sends
    /// the repository to the helper.
    pub use_http_path: bool,
    /// Those of `helpers` that are in the current repository's own configuration.
    pub local_helpers: Vec<Helper>,
    /// Whether the current repository's own configuration sets `useHttpPath`.
    pub local_use_http_path: bool,
    /// What is wrong with the path of a warden that git asks, and whether the
    /// repository's own configuration names it.
    pub problem: Option<(Problem, bool)>,
    /// Whether `~/.local/bin/gh` is the wrapper `warden setup github` writes.
    pub wrapper: bool,
    /// What that wrapper runs that is gone or, for warden, versioned.
    pub wrapper_problem: Option<String>,
}

impl GithubSetup {
    /// The helpers git asks: an empty value drops those before it, so what counts
    /// follows the last.
    fn used(&self) -> &[Helper] {
        self.helpers
            .iter()
            .rposition(|helper| helper.value.is_empty())
            .map_or(&self.helpers[..], |last| &self.helpers[last + 1..])
    }

    /// Whether the current repository's own configuration has a say.
    fn is_local(&self) -> bool {
        self.local_use_http_path || !self.local_helpers.is_empty()
    }

    /// Whether git asks warden in this repository and not in others.
    fn local_only(&self) -> bool {
        let this = self.this_program.as_deref();
        // Git reads the global configuration first.
        let elsewhere = self.helpers.len().saturating_sub(self.local_helpers.len());
        names_warden(&self.local_helpers, this) && !names_warden(&self.helpers[..elsewhere], this)
    }
}

/// Run `git` with `args`, set up by `configure`, with `stdin` as its input. `None`
/// if it could not run.
fn git(
    configure: &impl Fn(&mut Command),
    args: &[&str],
    stdin: Option<&[u8]>,
) -> Option<std::process::Output> {
    let mut cmd = Command::new("git");
    configure(&mut cmd);
    let mut child = cmd
        .args(args)
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(input) = stdin {
        child.stdin.take()?.write_all(input).ok()?;
    }
    child.wait_with_output().ok()
}

/// The fixed reason for git failing to read its configuration.
fn unreadable(code: Option<i32>) -> String {
    match code {
        Some(code) => format!("git could not read its configuration (exit {code})"),
        None => "git could not read its configuration (stopped by a signal)".to_owned(),
    }
}

/// Every `credential.*helper` entry of git's configuration, or with `scope`, an option
/// of `git config`, of that file of it, in the order git reads them. Only git's "nothing
/// matches" (exit 1) means none.
fn helper_entries(
    configure: &impl Fn(&mut Command),
    scope: Option<&str>,
) -> Result<Vec<Helper>, String> {
    let mut args = vec!["config"];
    args.extend(scope);
    args.extend(["--null", "--get-regexp", r"^credential\.(.*\.)?helper$"]);
    let out = git(configure, &args, None).ok_or_else(|| "git could not be run".to_owned())?;
    match out.status.code() {
        Some(0) => {}
        Some(1) => return Ok(Vec::new()),
        code => return Err(unreadable(code)),
    }
    Ok(out
        .stdout
        .split(|b| *b == 0)
        .filter(|entry| !entry.is_empty())
        .map(|entry| {
            let entry = String::from_utf8_lossy(entry);
            let (key, value) = entry.split_once('\n').unwrap_or((&entry, ""));
            Helper {
                key: key.to_owned(),
                value: value.to_owned(),
            }
        })
        .collect())
}

/// The section to give git for `pattern`, and the `https://github.com` URL that
/// `pattern` matches if any does: the pattern's own user and path on github.com. A
/// pattern without a scheme is a partial URL, which matches any scheme; it is
/// written as an https one.
fn probe(pattern: &str) -> (String, String) {
    let (section, rest) = match pattern.split_once("://") {
        Some((_, rest)) => (pattern.to_owned(), rest),
        None => (format!("https://{pattern}"), pattern),
    };
    let (authority, path) = rest.find('/').map_or((rest, ""), |at| rest.split_at(at));
    let user = authority
        .rsplit_once('@')
        .map_or_else(String::new, |(user, _)| format!("{user}@"));
    (section, format!("https://{user}{GITHUB_HOST}{path}"))
}

/// Whether git applies `credential.<pattern>.*` to some `https://github.com` URL,
/// as git's own URL matching says.
fn pattern_matches(pattern: &str, configure: &impl Fn(&mut Command)) -> Result<bool, String> {
    let (section, url) = probe(pattern);
    let section = section.replace('\\', r"\\").replace('"', "\\\"");
    let config = format!("[credential \"{section}\"]\n\thelper = x\n");
    let args = [
        "config",
        "--file",
        "-",
        "--get-urlmatch",
        "credential.helper",
        &url,
    ];
    let out = git(configure, &args, Some(config.as_bytes()))
        .ok_or_else(|| "git could not be run".to_owned())?;
    match out.status.code() {
        Some(0) => Ok(out.stdout == b"x\n"),
        Some(1) => Ok(false),
        code => Err(unreadable(code)),
    }
}

/// The entries git asks for some GitHub URL, in order: the generic ones and those
/// whose URL `matches`.
fn github_helpers(
    entries: Vec<Helper>,
    matches: impl Fn(&str) -> Result<bool, String>,
) -> Result<Vec<Helper>, String> {
    let mut helpers = Vec::new();
    for helper in entries {
        let pattern = helper
            .key
            .strip_prefix("credential.")
            .and_then(|rest| rest.strip_suffix(".helper"));
        let applies = match pattern {
            _ if helper.key == "credential.helper" => true,
            Some(pattern) => matches(pattern)?,
            None => false,
        };
        if applies {
            helpers.push(helper);
        }
    }
    Ok(helpers)
}

/// Whether git reads [`USE_HTTP_PATH_KEY`] as true for `https://github.com`, the way
/// it resolves the setting: a generic value counts, and a `github.com` one wins.
fn use_http_path(configure: &impl Fn(&mut Command)) -> Result<bool, String> {
    let args = [
        "config",
        "--type=bool",
        "--get-urlmatch",
        "credential.useHttpPath",
        "https://github.com",
    ];
    let out = git(configure, &args, None).ok_or_else(|| "git could not be run".to_owned())?;
    match out.status.code() {
        Some(0) => Ok(out.stdout == b"true\n"),
        // 1: the key is not set.
        Some(1) => Ok(false),
        code => Err(unreadable(code)),
    }
}

/// How git is set up here, as `configure` points it.
fn setup_with(configure: impl Fn(&mut Command)) -> Result<GithubSetup, String> {
    let matches = |pattern: &str| pattern_matches(pattern, &configure);
    let entries = helper_entries(&configure, None)?;
    let local = Some(Scope::Local.flag());
    // Git fails for the local file outside a repository, which then sets nothing. What
    // it cannot read inside one has failed the line above already.
    let local_entries = helper_entries(&configure, local).unwrap_or_default();
    let local_path = [
        "config",
        Scope::Local.flag(),
        "--get-all",
        USE_HTTP_PATH_KEY,
    ];
    Ok(GithubSetup {
        helpers: github_helpers(entries, matches)?,
        this_program: crate::setup_github::this_program(),
        use_http_path: use_http_path(&configure)?,
        local_helpers: github_helpers(local_entries, matches)?,
        local_use_http_path: git(&configure, &local_path, None)
            .is_some_and(|out| out.status.success()),
        ..GithubSetup::default()
    })
}

/// How git and `gh` are set up here, or why that could not be told.
pub fn live_setup() -> Result<GithubSetup, String> {
    let mut setup = setup_with(|_| {})?;
    let problem = setup.used().iter().find_map(|helper| {
        let program = helper_program(&helper.value).filter(|program| is_warden(program))?;
        Some((
            exe_path::problem(&program)?,
            setup.local_helpers.contains(helper),
        ))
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
pub fn has_grant(grants: &[GrantView]) -> bool {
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

/// Whether `program` is called `warden`.
fn is_warden(program: &str) -> bool {
    Path::new(program)
        .file_name()
        .is_some_and(|name| name == "warden")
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
pub fn through_warden(setup: &GithubSetup) -> bool {
    names_warden(&setup.helpers, setup.this_program.as_deref())
}

/// Whether one of `helpers` runs a warden.
fn names_warden(helpers: &[Helper], this: Option<&str>) -> bool {
    helpers
        .iter()
        .any(|helper| matches!(kind(&helper.value, this), Kind::This | Kind::OtherWarden))
}

/// The failure for `used`, the helpers that count, when they are not this warden
/// alone, with `action` to correct it.
fn not_alone(used: &[Helper], this: Option<&str>, action: &str) -> Check {
    if let [only] = used
        && kind(&only.value, this) == Kind::OtherWarden
    {
        return Check::fail(
            NAME,
            format!("{} runs another warden than this one.", only.key),
            action,
        );
    }
    let others: Vec<&str> = used
        .iter()
        .filter(|helper| kind(&helper.value, this) != Kind::This)
        .map(|helper| helper.key.as_str())
        .collect();
    let detail = if others.is_empty() {
        "Git asks no credential helper for some https://github.com URLs: an empty value comes \
         after warden's."
            .to_owned()
    } else {
        format!(
            "Git asks other credential helpers for https://github.com URLs as well as warden's, \
             and hands them the token to store: {}.",
            others.join(", ")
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
    if let Some((problem, local)) = setup.problem.as_ref().filter(|(p, _)| p.fixable) {
        return Some(Check::fail(
            NAME,
            format!("Git's credential helper is {}.", problem.detail),
            setup_action(*local),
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
pub fn check(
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
    let action = setup_action(setup.is_local());
    if let Some(odd) = used
        .iter()
        .find(|helper| kind(&helper.value, this) == Kind::Unreadable)
    {
        return Check::could_not_check(
            NAME,
            format!(
                "{} names warden in a form this check cannot read, so it cannot tell which \
                 helpers git asks.",
                odd.key
            ),
            action,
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
        return not_alone(used, this, action);
    }
    if !setup.use_http_path {
        return Check::fail(
            NAME,
            format!("git does not send the repository to warden ({USE_HTTP_PATH_KEY} is not true)"),
            action,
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
