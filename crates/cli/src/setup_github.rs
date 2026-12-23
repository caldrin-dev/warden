//! `warden setup github`: have git and `gh` take GitHub tokens from warden.
//!
//! In git's global configuration, `credential.https://github.com.helper` becomes
//! an empty value, which drops the helpers configured before it, then
//! `!<this program> git-credential`; `credential.https://github.com.useHttpPath` becomes
//! `true`, so that git sends the repository. And `~/.local/bin/gh` becomes a script that
//! sets `GH_TOKEN` from `warden github token`, told `gh`'s arguments so that it can
//! tell the repository, and runs the real `gh`, the first one
//! on `PATH` at setup that is not this script. A `~/.local/bin/gh` this command did
//! not write is never replaced. Everything is checked before anything changes,
//! and every change is printed.
//!
//! With `--local` only the two git settings are written, and only to the current
//! repository's configuration: see [`local`].

use std::ffi::OsStr;
use std::fs;
use std::io::Read as _;
use std::os::unix::fs::{DirBuilderExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use warden_broker_proto::output::{eprintln, println};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
pub use warden_agent_hook::context::helper_program;

use crate::agent;
use crate::setup_git::Scope;

pub mod local;

/// The git setting this sets.
const HELPER_KEY: &str = "credential.https://github.com.helper";

/// The git setting that makes git send the repository to the helper, so that the
/// token is for that repository.
pub const USE_HTTP_PATH_KEY: &str = "credential.https://github.com.useHttpPath";

/// The line that marks a `gh` wrapper as written by this command.
const MARKER: &str = "# Written by `warden setup github`, which may replace it.";

/// The most of an existing `gh` read to look for [`MARKER`], in bytes.
const MAX_WRAPPER_BYTES: u64 = 64 * 1024;

/// `value` quoted for a POSIX shell: in single quotes, each `'` as `'\''`.
pub fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', r"'\''"))
}

/// The helper value git runs, through the shell, with the operation appended.
fn helper_value(exe: &str) -> String {
    format!("!{} git-credential", shell_quote(exe))
}

/// This program, as the helper and the wrapper name it.
fn this_exe() -> Result<(String, Option<String>)> {
    let exe = crate::exe_path::stable_exe()?;
    Ok((printable(&exe.path, "this program")?, exe.notice()))
}

/// This program's path as `warden setup github` writes it, if it can tell.
pub fn this_program() -> Option<String> {
    this_exe().ok().map(|(exe, _)| exe)
}

/// The `gh` wrapper running `real_gh` with a token from `exe`.
fn wrapper_script(exe: &str, real_gh: &str) -> String {
    format!(
        "#!/bin/sh\n{MARKER}\n# Gives gh a GitHub token from warden: see `warden setup github`.\n\
         GH_TOKEN=\"$({} github token --gh-args -- \"$@\")\" || exit $?\nexport GH_TOKEN\nexec {} \"$@\"\n",
        shell_quote(exe),
        shell_quote(real_gh)
    )
}

/// Whether `contents` are a wrapper this command wrote.
pub(crate) fn is_ours(contents: &[u8]) -> bool {
    contents
        .split(|b| *b == b'\n')
        .any(|line| line == MARKER.as_bytes())
}

/// What is at `path` now.
#[derive(Debug, PartialEq, Eq)]
enum Existing {
    Nothing,
    Ours,
    Foreign,
}

fn existing(path: &Path) -> Result<Existing> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Existing::Nothing),
        Err(e) => return Err(e).with_context(|| format!("cannot inspect {}", path.display())),
    };
    if !meta.is_file() {
        return Ok(Existing::Foreign);
    }
    let mut contents = Vec::new();
    fs::File::open(path)
        .and_then(|f| f.take(MAX_WRAPPER_BYTES).read_to_end(&mut contents))
        .with_context(|| format!("cannot read {}", path.display()))?;
    Ok(if is_ours(&contents) {
        Existing::Ours
    } else {
        Existing::Foreign
    })
}

/// A `gh` wrapper this command wrote, and the programs it runs, each `None` when the
/// script does not name it as this command writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wrapper {
    pub path: PathBuf,
    pub warden: Option<String>,
    pub gh: Option<String>,
}

/// Where the wrapper goes in `home`.
fn wrapper_path(home: &Path) -> PathBuf {
    home.join(".local/bin/gh")
}

/// The wrapper this command wrote on this machine, if there is one.
pub fn installed_wrapper() -> Option<Wrapper> {
    let path = wrapper_path(&dirs::home_dir()?);
    if !matches!(existing(&path), Ok(Existing::Ours)) {
        return None;
    }
    let mut script = String::new();
    fs::File::open(&path)
        .ok()?
        .take(MAX_WRAPPER_BYTES)
        .read_to_string(&mut script)
        .ok()?;
    let (warden, gh) = wrapper_programs(&script);
    Some(Wrapper { path, warden, gh })
}

/// The warden and the `gh` that `script`, a wrapper of this or an older version, runs.
fn wrapper_programs(script: &str) -> (Option<String>, Option<String>) {
    let between = |start: &str, end: &str| {
        script.lines().find_map(|line| {
            let (quoted, _) = line.strip_prefix(start)?.split_once(end)?;
            // Quoted as in a helper value.
            helper_program(&format!("!{quoted} git-credential"))
        })
    };
    (
        between("GH_TOKEN=\"$(", " github token"),
        between("exec ", " \"$@\""),
    )
}

/// Whether `path` is an executable regular file, following symlinks.
pub(crate) fn is_executable(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

/// The first `gh` in `path_var` that is not `wrapper` and not a wrapper this
/// command wrote, with the index of its directory. Relative and empty entries,
/// which depend on the directory `gh` runs in, are skipped.
fn find_real_gh(path_var: &OsStr, wrapper: &Path) -> Option<(usize, PathBuf)> {
    let wrapper = fs::canonicalize(wrapper).ok();
    std::env::split_paths(path_var)
        .enumerate()
        .filter(|(_, dir)| dir.is_absolute())
        .map(|(index, dir)| (index, dir.join("gh")))
        .find(|(_, gh)| {
            is_executable(gh)
                && (wrapper.is_none() || fs::canonicalize(gh).ok() != wrapper)
                && !matches!(existing(gh), Ok(Existing::Ours))
        })
}

/// The index in `path_var` of `dir`, compared as written and as resolved.
fn position(path_var: &OsStr, dir: &Path) -> Option<usize> {
    let resolved = fs::canonicalize(dir).ok();
    std::env::split_paths(path_var).position(|entry| {
        entry == dir || (resolved.is_some() && fs::canonicalize(&entry).ok() == resolved)
    })
}

fn git_config(scope: Scope, args: &[&str]) -> Result<Output> {
    git_config_with(&|_| {}, scope, args)
}

/// [`git_config`], with `configure` setting up the command first.
fn git_config_with(
    configure: &impl Fn(&mut Command),
    scope: Scope,
    args: &[&str],
) -> Result<Output> {
    let mut cmd = Command::new("git");
    configure(&mut cmd);
    cmd.arg("config")
        .arg(scope.flag())
        .args(args)
        .output()
        .context("cannot run git")
}

fn check_git(out: &Output, what: &str) -> Result<()> {
    ensure!(
        out.status.success(),
        "git config {what} failed: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(())
}

/// The values of `key` in git's configuration of `scope`, in order.
fn values(scope: Scope, key: &str) -> Result<Vec<String>> {
    values_with(&|_| {}, scope, &[], key)
}

/// The values of [`USE_HTTP_PATH_KEY`] in git's configuration of `scope`, in order, each
/// `true` or `false` however it is written.
fn use_http_path_values(configure: &impl Fn(&mut Command), scope: Scope) -> Result<Vec<String>> {
    values_with(configure, scope, &["--type=bool"], USE_HTTP_PATH_KEY)
}

/// [`values`], printed by git as `kind` says, with `configure` setting up the command.
fn values_with(
    configure: &impl Fn(&mut Command),
    scope: Scope,
    kind: &[&str],
    key: &str,
) -> Result<Vec<String>> {
    let what = format!("--get-all {key}");
    let args = [kind, &["--null", "--get-all", key]].concat();
    let out = git_config_with(configure, scope, &args)?;
    // 1: the key is not set.
    if out.status.code() == Some(1) {
        return Ok(Vec::new());
    }
    check_git(&out, &what)?;
    let text = String::from_utf8(out.stdout)
        .with_context(|| format!("git config {what}: a value is not valid UTF-8"))?;
    Ok(text.split_terminator('\0').map(ToOwned::to_owned).collect())
}

/// Replace `old`, the values of `key` in `scope`, by `wanted`, printing `old`. The first of
/// `wanted` takes the place of `old` in one write, so that stopping there loses no more.
fn replace_values(scope: Scope, key: &str, old: &[String], wanted: &[String]) -> Result<()> {
    for value in old {
        println!("{key}: was {value:?}");
    }
    let Some((first, rest)) = wanted.split_first() else {
        return unset_values(scope, key, old);
    };
    check_git(
        &git_config(scope, &["--replace-all", key, first])?,
        &format!("--replace-all {key}"),
    )?;
    for value in rest {
        add_value(scope, key, value)?;
    }
    Ok(())
}

/// Remove `old`, all the values of `key` in `scope`, if there are any.
fn unset_values(scope: Scope, key: &str, old: &[String]) -> Result<()> {
    if old.is_empty() {
        return Ok(());
    }
    check_git(
        &git_config(scope, &["--unset-all", key])?,
        &format!("--unset-all {key}"),
    )
}

/// Add `value` to `key` in `scope`, after those it has there.
fn add_value(scope: Scope, key: &str, value: &str) -> Result<()> {
    check_git(
        &git_config(scope, &["--add", key, value])?,
        &format!("--add {key}"),
    )
}

/// Make [`HELPER_KEY`] in `scope` exactly `before`, then an empty value, then `helper`,
/// saying what changed. The empty value makes git ignore those of `before`.
fn set_helper(scope: Scope, before: Vec<String>, helper: &str) -> Result<()> {
    let mut wanted = before;
    wanted.extend([String::new(), helper.to_owned()]);
    let old = values(scope, HELPER_KEY)?;
    if old == wanted {
        println!("{HELPER_KEY}: already set");
        return Ok(());
    }
    replace_values(scope, HELPER_KEY, &old, &wanted)?;
    println!("{HELPER_KEY} = \"\" (git consults no helper configured before it for GitHub)");
    println!("{HELPER_KEY} = {helper}");
    Ok(())
}

/// Make [`USE_HTTP_PATH_KEY`] `true` in git's global configuration, saying that it was
/// `before`. With it git sends the repository path, which the helper needs to scope a token.
fn set_use_http_path(configure: &impl Fn(&mut Command), before: &[String]) -> Result<()> {
    let scope = Scope::Global;
    for old in before {
        println!("{USE_HTTP_PATH_KEY}: was {old}");
    }
    check_git(
        &git_config_with(
            configure,
            scope,
            &["--replace-all", USE_HTTP_PATH_KEY, "true"],
        )?,
        &format!("--replace-all {USE_HTTP_PATH_KEY}"),
    )?;
    println!("{USE_HTTP_PATH_KEY} = true");
    Ok(())
}

/// Refuse to call a setup done that git does not follow, now that `scope` is written. An
/// entry that git reads after warden's still has its say, and may serve other hosts, so
/// setup does not touch it: it moves its own settings after it where it can.
fn ensure_in_force(scope: Scope) -> Result<()> {
    use crate::doctor::github::{in_the_way, is_in, leftover_action};
    let check = || {
        in_the_way(scope)
            .map_err(|reason| anyhow!("the settings were written, but not checked: {reason}"))
    };
    let mut left = check()?;
    if left.iter().any(|entry| is_in(entry, scope)) {
        write_again_at_the_end(scope)?;
        left = check()?;
        if !left.iter().any(|entry| is_in(entry, scope)) {
            println!(
                "{HELPER_KEY} and {USE_HTTP_PATH_KEY}: moved to the end of the file, as git goes \
                 by what it reads last"
            );
        }
    }
    ensure!(
        left.is_empty(),
        "the settings above were written, but git does not take its GitHub credential from this \
         warden alone. {}",
        leftover_action(&left, scope)
    );
    Ok(())
}

/// Remove both settings from `scope` and add them again with the same values. Git drops a
/// section left empty and adds a new one at the end of the file, but keeps one that holds
/// another setting or a comment where it is. The helper is never there without
/// `useHttpPath`, as [`local::undo`] relies on.
fn write_again_at_the_end(scope: Scope) -> Result<()> {
    let helpers = values(scope, HELPER_KEY)?;
    let paths = use_http_path_values(&|_| {}, scope)?;
    for (key, values) in [(HELPER_KEY, &helpers), (USE_HTTP_PATH_KEY, &paths)] {
        replace_values(scope, key, values, &[])?;
    }
    for (key, values) in [(USE_HTTP_PATH_KEY, &paths), (HELPER_KEY, &helpers)] {
        for value in values {
            add_value(scope, key, value)?;
        }
    }
    Ok(())
}

/// Write `script` to `path` (0755) through a file beside it, so that `gh` never
/// runs half a script.
fn write_wrapper(path: &Path, script: &str) -> Result<()> {
    let (_, temp) = agent::temp_beside(path)?;
    let written = agent::write_temp(&temp, script.as_bytes())
        .and_then(|()| {
            fs::set_permissions(&temp, fs::Permissions::from_mode(0o755))
                .with_context(|| format!("cannot make {} executable", temp.display()))
        })
        .and_then(|()| replace_if_ours(&temp, path));
    if written.is_err() {
        // Best effort: the error that matters is the one returned.
        let _ = fs::remove_file(&temp);
    }
    written
}

/// Rename `temp` to `path`, looking at `path` again first: a file that appeared
/// since the first look and is not ours is never replaced. Where nothing is, the
/// rename refuses to replace anything that appears in the meantime.
fn replace_if_ours(temp: &Path, path: &Path) -> Result<()> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    let flags = match existing(path)? {
        Existing::Nothing => RenameFlags::NOREPLACE,
        Existing::Ours => RenameFlags::empty(),
        Existing::Foreign => bail!(
            "{} appeared meanwhile and was not written by warden, so it was left as it is",
            path.display()
        ),
    };
    renameat_with(CWD, temp, CWD, path, flags)
        .map_err(std::io::Error::from)
        .with_context(|| format!("cannot write {}", path.display()))
}

/// A path for a shell script or git's configuration: UTF-8, no control characters.
fn printable(path: &Path, what: &str) -> Result<String> {
    let text = path
        .to_str()
        .ok_or_else(|| anyhow!("the path of {what} is not valid UTF-8"))?;
    ensure!(
        !text.chars().any(char::is_control),
        "the path of {what} holds a control character"
    );
    Ok(text.to_owned())
}

/// Set git and `gh` up.
///
/// # Errors
/// If `~/.local/bin/gh` exists and this command did not write it, or this program
/// cannot be located, nothing is changed. If git refuses a value or the wrapper
/// cannot be written, the message says so; what was changed before stays changed. If
/// another entry of git's configuration keeps it from asking warden alone, everything is
/// written and the message names the entry.
pub fn run() -> Result<()> {
    write()?;
    ensure_in_force(Scope::Global)
}

/// Write git's settings and the wrapper.
fn write() -> Result<()> {
    let (exe, notice) = this_exe()?;
    let home = dirs::home_dir().context("cannot determine the home directory")?;
    let wrapper = wrapper_path(&home);
    let bin = home.join(".local/bin");
    if existing(&wrapper)? == Existing::Foreign {
        bail!(
            "{} exists and was not written by warden, so nothing was changed. Move it away, \
             then run `warden setup github` again",
            wrapper.display()
        );
    }
    let path_var = std::env::var_os("PATH").unwrap_or_default();
    let real_gh = find_real_gh(&path_var, &wrapper)
        .map(|(index, gh)| printable(&gh, "gh").map(|text| (index, text)))
        .transpose()?;

    // Git refuses a value that is not a boolean, so this comes before any change.
    let use_http_path =
        use_http_path_values(&|_| {}, Scope::Global).context("nothing was changed")?;

    set_helper(Scope::Global, Vec::new(), &helper_value(&exe))?;
    set_use_http_path(&|_| {}, &use_http_path)?;
    if let Some(notice) = notice {
        println!("{notice}");
    }

    let Some((gh_index, real_gh)) = real_gh else {
        println!(
            "gh: not found on PATH, so no wrapper was written. Install gh, then run `warden \
             setup github` again"
        );
        return Ok(());
    };
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o755)
        .create(&bin)
        .with_context(|| format!("cannot create {}", bin.display()))?;
    write_wrapper(&wrapper, &wrapper_script(&exe, &real_gh))?;
    println!(
        "{}: written; it runs {real_gh} with a token from warden",
        wrapper.display()
    );
    if position(&path_var, &bin).is_none_or(|index| index > gh_index) {
        eprintln!(
            "warden: warning: {} is not before {real_gh} on PATH, so plain `gh` runs without a \
             token from warden. Put it first, for example in your shell profile: export \
             PATH=\"$HOME/.local/bin:$PATH\"",
            bin.display()
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;

    use super::{
        Existing, MARKER, USE_HTTP_PATH_KEY, existing, find_real_gh, helper_program, helper_value,
        is_ours, position, set_use_http_path, shell_quote, wrapper_programs, wrapper_script,
        write_wrapper,
    };

    #[test]
    fn values_are_quoted_for_the_shell() {
        assert_eq!(shell_quote("/opt/bin/warden"), "'/opt/bin/warden'");
        assert_eq!(shell_quote("/a b/it's"), r"'/a b/it'\''s'");
        assert_eq!(
            helper_value("/opt/my bin/warden"),
            "!'/opt/my bin/warden' git-credential"
        );
    }

    #[test]
    fn a_helper_value_gives_back_its_program() {
        for exe in ["/opt/bin/warden", "/a b/it's", "/x'", "'", "/a''b"] {
            assert_eq!(
                helper_program(&helper_value(exe)).as_deref(),
                Some(exe),
                "{exe}"
            );
        }
        for (value, program) in [
            ("!/opt/bin/warden git-credential", "/opt/bin/warden"),
            ("!warden git-credential", "warden"),
            ("/opt/bin/warden git-credential", "/opt/bin/warden"),
        ] {
            assert_eq!(helper_program(value).as_deref(), Some(program), "{value}");
        }
        for other in [
            "osxkeychain",
            "",
            "warden git-credential",
            "!'/opt/bin/warden' git-credential --x",
            "'/opt/bin/warden' git-credential",
            "!'/opt/bin/warden'x git-credential",
            "!'/opt/bin/warden git-credential",
            "!/opt/my bin/warden git-credential",
            "!$(evil)/warden git-credential",
            "!/opt/bin/warden;x git-credential",
        ] {
            assert_eq!(helper_program(other), None, "{other}");
        }
    }

    #[test]
    fn the_wrapper_passes_gh_arguments_to_warden() {
        let script = wrapper_script("/opt/bin/warden", "/usr/bin/gh");
        assert!(
            script.contains("github token --gh-args -- \"$@\")\" || exit $?\n"),
            "{script}"
        );
        assert!(script.ends_with("exec '/usr/bin/gh' \"$@\"\n"), "{script}");
        assert!(is_ours(script.as_bytes()));
    }

    #[test]
    fn setup_sets_use_http_path() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("gitconfig");
        let isolated = |cmd: &mut std::process::Command| {
            cmd.env("GIT_CONFIG_GLOBAL", &file)
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .current_dir(dir.path());
        };
        let read = || {
            let mut cmd = std::process::Command::new("git");
            isolated(&mut cmd);
            let out = cmd
                .args(["config", "--global", "--get", USE_HTTP_PATH_KEY])
                .output()
                .unwrap();
            String::from_utf8(out.stdout).unwrap()
        };
        assert_eq!(read(), "");
        set_use_http_path(&isolated, &[]).unwrap();
        assert_eq!(read(), "true\n");
        // Again, and over a value of another kind.
        set_use_http_path(&isolated, &[]).unwrap();
        assert_eq!(read(), "true\n");
        fs::write(
            &file,
            "[credential \"https://github.com\"]\n\tuseHttpPath = false\n",
        )
        .unwrap();
        set_use_http_path(&isolated, &[]).unwrap();
        assert_eq!(read(), "true\n");
    }

    #[test]
    fn a_wrapper_gives_back_the_programs_it_runs() {
        let current = wrapper_script("/a b/it's/warden", "/usr/bin/gh");
        // As written before the wrapper passed on gh's arguments.
        let older = current.replace(" --gh-args -- \"$@\"", "");
        assert_ne!(current, older);
        for script in [current, older] {
            assert_eq!(
                wrapper_programs(&script),
                (
                    Some("/a b/it's/warden".to_owned()),
                    Some("/usr/bin/gh".to_owned())
                ),
                "{script}"
            );
        }
        assert_eq!(
            wrapper_programs("#!/bin/sh\nexec gh \"$1\"\n"),
            (None, None)
        );
    }

    #[test]
    fn the_wrapper_sets_the_token_or_stops_and_carries_the_marker() {
        let script = wrapper_script("/opt/bin/warden", "/usr/bin/gh");
        assert!(script.starts_with("#!/bin/sh\n"), "{script}");
        assert!(
            script.contains(
                "GH_TOKEN=\"$('/opt/bin/warden' github token --gh-args -- \"$@\")\" || exit $?\n"
            ),
            "{script}"
        );
        assert!(script.contains("export GH_TOKEN\n"), "{script}");
        assert!(script.ends_with("exec '/usr/bin/gh' \"$@\"\n"), "{script}");
        assert!(is_ours(script.as_bytes()));
        assert!(!is_ours(b"#!/bin/sh\nexec gh \"$@\"\n"));
        let quoted = format!("echo '{MARKER}'\n");
        assert!(
            !is_ours(quoted.as_bytes()),
            "the marker must be a line of its own"
        );
    }

    fn executable(path: &std::path::Path, contents: &str) {
        fs::write(path, contents).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn the_real_gh_is_the_first_on_path_that_is_not_a_wrapper() {
        let root = tempfile::tempdir().unwrap();
        let (mine, theirs, other, plain) = (
            root.path().join("mine"),
            root.path().join("theirs"),
            root.path().join("other"),
            root.path().join("plain"),
        );
        for dir in [&mine, &theirs, &other, &plain] {
            fs::create_dir(dir).unwrap();
        }
        let wrapper = mine.join("gh");
        executable(&wrapper, &wrapper_script("/w", "/g"));
        // Another wrapper of ours elsewhere, a gh that cannot run, then the real one.
        executable(&theirs.join("gh"), &wrapper_script("/w", "/g"));
        fs::write(other.join("gh"), "not executable").unwrap();
        executable(&plain.join("gh"), "#!/bin/sh\n");
        let path = std::env::join_paths(
            ["", "relative", mine.to_str().unwrap()]
                .into_iter()
                .chain([&theirs, &other, &plain].map(|d| d.to_str().unwrap())),
        )
        .unwrap();
        assert_eq!(find_real_gh(&path, &wrapper), Some((5, plain.join("gh"))));
        assert_eq!(position(&path, &mine), Some(2));
        assert_eq!(position(&path, &root.path().join("absent")), None);
        let none = std::env::join_paths([mine.to_str().unwrap()]).unwrap();
        assert_eq!(find_real_gh(&none, &wrapper), None);
    }

    #[test]
    fn the_wrapper_never_replaces_a_file_that_is_not_ours() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("gh");
        write_wrapper(&path, &wrapper_script("/w", "/g")).unwrap();
        assert_eq!(existing(&path).unwrap(), Existing::Ours);
        write_wrapper(&path, &wrapper_script("/w2", "/g")).unwrap();
        assert!(fs::read_to_string(&path).unwrap().contains("'/w2'"));
        fs::write(&path, "#!/bin/sh\necho mine\n").unwrap();
        assert!(write_wrapper(&path, &wrapper_script("/w", "/g")).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "#!/bin/sh\necho mine\n");
        let names: Vec<_> = fs::read_dir(root.path()).unwrap().flatten().collect();
        assert_eq!(names.len(), 1, "no temporary file left: {names:?}");
    }

    #[test]
    fn only_a_regular_file_with_the_marker_is_ours() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("gh");
        assert_eq!(existing(&path).unwrap(), Existing::Nothing);
        fs::write(&path, wrapper_script("/w", "/g")).unwrap();
        assert_eq!(existing(&path).unwrap(), Existing::Ours);
        fs::write(&path, "#!/bin/sh\n").unwrap();
        assert_eq!(existing(&path).unwrap(), Existing::Foreign);
        fs::remove_file(&path).unwrap();
        let target = root.path().join("target");
        fs::write(&target, wrapper_script("/w", "/g")).unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert_eq!(
            existing(&path).unwrap(),
            Existing::Foreign,
            "a symlink is not ours"
        );
    }
}
