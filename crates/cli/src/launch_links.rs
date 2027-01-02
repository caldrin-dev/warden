//! This program under the name of an enrolled tool: `aws …` is then `warden launch … -- aws …`, with
//! the goal of `WARDEN_GOAL`. `warden setup launch-links` makes the links that start it so.

use std::ffi::{OsStr, OsString};
use std::fmt::Write as _;
use std::io::ErrorKind;
use std::path::Path;

use anyhow::{Context as _, Result, ensure};
use clap::Parser as _;
use warden_broker_proto::Goal;
use warden_broker_proto::output;

use crate::cli::{Cli, Cmd};
use crate::{EXIT_ERROR, EXIT_USAGE, Exit, exe_path, launch, tell};

/// The name of this program. A name that starts with it, in any case, is never one of a tool: most
/// file systems of macOS start it by any of them.
const PROGRAM: &str = "warden";
const GOAL: &str = "WARDEN_GOAL";

/// The tool that this program was started as by `program`, its first argument.
pub(crate) fn tool(program: Option<&OsStr>) -> Option<String> {
    let name = Path::new(program?).file_name()?.to_str()?;
    let is_own = name.to_ascii_lowercase().starts_with(PROGRAM);
    (!is_own).then(|| name.to_owned())
}

/// The launch of `tool` with `args`.
///
/// # Errors
/// If the current directory is not enrolled for it, or the session gives no goal.
pub(crate) fn launch(tool: &str, args: Vec<OsString>) -> Result<Cmd> {
    let tools = launch::enrolled_tools()
        .with_context(|| format!("warden runs {tool} here, and only in an enrolled checkout"))?;
    command(tool, args, &tools, std::env::var(GOAL).ok().as_deref())
}

fn command(tool: &str, args: Vec<OsString>, tools: &[String], goal: Option<&str>) -> Result<Cmd> {
    ensure!(
        tools.iter().any(|enrolled| enrolled == tool),
        Exit::new(
            EXIT_USAGE,
            format!(
                "this program was started as {tool:?}, and this checkout is enrolled for: {}",
                tools.join(", ")
            )
        )
    );
    let goal = goal.unwrap_or_default().parse::<Goal>().map_err(|why| {
        let message =
            format!("set {GOAL} to what this session does and why, which the owner reads: {why}");
        Exit::new(EXIT_USAGE, message)
    })?;
    let start = [PROGRAM, "launch", &format!("--goal={goal}"), "--", tool].map(OsString::from);
    let cli = Cli::try_parse_from(start.into_iter().chain(args))
        .map_err(|why| Exit::new(EXIT_USAGE, why.to_string()))?;
    Ok(cli.command)
}

/// `warden setup launch-links`: one link in `folder` for each tool of the checkout.
pub(crate) fn run(folder: &Path) -> Result<()> {
    let tools = launch::enrolled_tools()
        .context("run this in the root of a checkout that is enrolled for warden launch")?;
    ensure!(folder.is_dir(), "{} is no folder", folder.display());
    let exe = exe_path::stable_exe()?;
    if let Some(notice) = exe.notice() {
        tell(&format!("warden: {notice}"));
    }
    let (mut made, mut left) = (String::new(), Vec::new());
    for tool in tools {
        match link(folder, &tool, &exe.path) {
            Ok(()) => {
                let _ = writeln!(made, "linked {}", folder.join(&tool).display());
            }
            Err(why) => left.push(format!("{why:#}")),
        }
    }
    output::report(format_args!("{}", made.trim_end()))?;
    ensure!(left.is_empty(), Exit::new(EXIT_ERROR, left.join("; ")));
    Ok(())
}

/// Have `tool` in `folder` start `exe`. Only a link to a program of this name is replaced.
fn link(folder: &Path, tool: &str, exe: &Path) -> Result<()> {
    ensure!(
        !tool.is_empty() && !tool.contains('/') && !tool.starts_with(['.', '-']),
        "{tool:?} cannot be the name of a link"
    );
    ensure!(
        !tool.starts_with(PROGRAM),
        "{tool:?} is a name of this program itself"
    );
    let path = folder.join(tool);
    match std::fs::read_link(&path) {
        Ok(target) => {
            ensure!(
                target.file_name() == Some(PROGRAM.as_ref()),
                "{} is a link to something else, so it was left alone",
                path.display()
            );
            // The new one takes its place in one step, so the name never starts anything else.
            let new = folder.join(format!(".{tool}.{}", std::process::id()));
            std::os::unix::fs::symlink(exe, &new)?;
            Ok(std::fs::rename(&new, &path)?)
        }
        Err(why) if why.kind() == ErrorKind::NotFound => {
            Ok(std::os::unix::fs::symlink(exe, &path)?)
        }
        Err(_) => anyhow::bail!(
            "{} is there already and is no link of warden, so it was left alone",
            path.display()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn started(tool: &str, args: &[&str], goal: Option<&str>) -> Result<String, String> {
        let args = args.iter().map(OsString::from).collect();
        let tools = ["aws".to_owned(), "nomad".to_owned()];
        match command(tool, args, &tools, goal) {
            Ok(command) => Ok(format!("{command:?}")),
            Err(why) => {
                let exit = why.downcast::<Exit>().unwrap();
                assert_eq!(exit.code, EXIT_USAGE);
                Err(exit.message)
            }
        }
    }

    #[test]
    fn started_under_a_tools_name_it_launches_that_tool() {
        for (program, name) in [
            ("/usr/local/bin/aws", Some("aws")),
            ("aws", Some("aws")),
            ("/usr/local/bin/warden", None),
            ("warden-0.47", None),
            ("Warden", None),
            // No tool is enrolled so here, which refuses it.
            ("AWS", Some("AWS")),
        ] {
            assert_eq!(tool(Some(program.as_ref())).as_deref(), name, "{program}");
        }
        assert_eq!(tool(None), None);
        // What looks like an option of warden is the tool's.
        let args = ["--goal", "--profile", "build", "ec2"];
        let cmd = started("aws", &args, Some("List the instances")).unwrap();
        let asked = Cli::try_parse_from([
            "warden",
            "launch",
            "--goal",
            "List the instances",
            "--",
            "aws",
            "--goal",
            "--profile",
            "build",
            "ec2",
        ]);
        assert_eq!(cmd, format!("{:?}", asked.unwrap().command));
    }

    #[test]
    fn without_a_goal_it_exits_64_naming_the_variable() {
        for goal in [None, Some(""), Some("two\nlines")] {
            let said = started("aws", &[], goal).unwrap_err();
            assert!(said.contains(GOAL), "{said}");
        }
    }

    #[test]
    fn a_name_that_is_no_enrolled_tool_is_refused() {
        let said = started("other", &[], Some("List the instances")).unwrap_err();
        assert!(said.contains("aws, nomad"), "{said}");
    }

    #[test]
    fn only_a_link_of_warden_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let at = |name: &str| dir.path().join(name);
        let exe = Path::new("/opt/new/warden");
        std::fs::write(at("file"), "own").unwrap();
        for (name, target) in [("old", "/opt/old/warden"), ("other", "/opt/other")] {
            std::os::unix::fs::symlink(target, at(name)).unwrap();
        }
        for (name, is_linked) in [
            ("aws", true),
            ("old", true),
            ("file", false),
            ("other", false),
            ("../aws", false),
            ("warden", false),
        ] {
            assert_eq!(link(dir.path(), name, exe).is_ok(), is_linked, "{name}");
        }
        for name in ["aws", "old"] {
            assert_eq!(std::fs::read_link(at(name)).unwrap(), exe);
        }
        assert_eq!(std::fs::read_to_string(at("file")).unwrap(), "own");
        let other = std::fs::read_link(at("other")).unwrap();
        assert_eq!(other, Path::new("/opt/other"));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 4);
    }
}
