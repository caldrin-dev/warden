use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt as _;
use std::os::unix::process::ExitStatusExt as _;
use std::path::Path;
use std::process::ExitStatus;

use super::{find_on_path, look, run_with};
use crate::{EXIT_ERROR, Exit};

const REMOVE: &str = "claude plugin marketplace remove warden --scope user";
const ADD: &str = "claude plugin marketplace add caldrin-dev/warden#v1.2.3 --scope user";
const INSTALL: &str = "claude plugin install warden@warden --scope user";
const UPDATE: &str = "claude plugin update warden@warden --scope user";
const DISABLE: &str = "claude plugin disable warden@warden --scope user";

const WANTED: &str =
    r#"[{"name":"warden","source":"github","repo":"caldrin-dev/warden","ref":"v1.2.3"}]"#;
const OLDER: &str =
    r#"[{"name":"warden","source":"github","repo":"caldrin-dev/warden","ref":"v1.2.2"}]"#;
const FOLDER: &str = r#"[{"name":"warden","source":"directory","path":"/srv/claude-plugin"}]"#;
const UNKNOWN: &str = r#"[{"name":"warden","source":"new"}]"#;

const ENABLED: &str = r#"[{"id":"warden@warden","scope":"user","enabled":true}]"#;
const DISABLED: &str = r#"[{"id":"warden@warden","scope":"user","enabled":false}]"#;

/// A `claude` that lists these marketplaces and plugins, or fails to.
struct Fake {
    marketplaces: Result<&'static str, &'static str>,
    plugins: Result<&'static str, &'static str>,
    /// How each command ends, from the first. The ones after these succeed.
    ends: Vec<io::Result<ExitStatus>>,
}

/// How a run ended, what it printed and the commands it ran.
struct Outcome {
    result: anyhow::Result<()>,
    printed: String,
    ran: Vec<String>,
}

impl Fake {
    fn new(marketplaces: &'static str, plugins: &'static str) -> Self {
        Self {
            marketplaces: Ok(marketplaces),
            plugins: Ok(plugins),
            ends: Vec::new(),
        }
    }

    /// The same, where the command at `index` ends with `end`.
    fn ending(mut self, index: usize, end: io::Result<ExitStatus>) -> Self {
        self.ends = (0..index).map(|_| Ok(exited(0))).collect();
        self.ends.push(end);
        self
    }

    /// Runs version 1.2.3.
    fn run(self, dry_run: bool, github: bool) -> Outcome {
        let mut ends = self.ends.into_iter();
        let (mut out, mut ran) = (Vec::new(), Vec::new());
        let result = run_with(
            dry_run,
            github,
            "1.2.3",
            true,
            &mut out,
            &mut |args| {
                let listed = if args == look::MARKETPLACES {
                    self.marketplaces
                } else {
                    assert_eq!(args, look::PLUGINS);
                    self.plugins
                };
                listed
                    .map(|json| json.as_bytes().to_vec())
                    .map_err(str::to_owned)
            },
            &mut |args| {
                ran.push(format!("claude {}", args.join(" ")));
                ends.next().unwrap_or_else(|| Ok(exited(0)))
            },
        );
        Outcome {
            result,
            printed: String::from_utf8(out).unwrap(),
            ran,
        }
    }
}

/// An exit status with `code`, as a wait status encodes it.
fn exited(code: i32) -> ExitStatus {
    ExitStatus::from_raw(code << 8)
}

/// The code and message of the [`Exit`] that `result` is.
fn exit(result: anyhow::Result<()>) -> (u8, String) {
    let exit = result.unwrap_err().downcast::<Exit>().expect("an Exit");
    (exit.code, exit.message)
}

/// The message of the refusal that `fake` leads to, with nothing run or printed,
/// and the same with `--dry-run`.
fn refusal(fake: impl Fn() -> Fake, github: bool) -> String {
    let [message, dry] = [false, true].map(|dry_run| {
        let outcome = fake().run(dry_run, github);
        assert!(outcome.ran.is_empty(), "{:?}", outcome.ran);
        assert_eq!(outcome.printed, "");
        let (code, message) = exit(outcome.result);
        assert_eq!(code, EXIT_ERROR);
        message
    });
    assert_eq!(message, dry);
    assert!(message.contains("nothing was changed"), "{message}");
    message
}

#[test]
fn runs_the_commands_that_the_present_source_needs() {
    let plain: &[&str] = &[ADD, INSTALL, UPDATE];
    let replace: &[&str] = &[REMOVE, ADD, INSTALL];
    let replace_disabled: &[&str] = &[REMOVE, ADD, INSTALL, DISABLE];
    for (marketplaces, plugins, github, expected) in [
        ("[]", "[]", false, plain),
        ("[]", "[]", true, plain),
        ("[]", DISABLED, false, &[ADD, UPDATE]),
        (WANTED, ENABLED, false, plain),
        (WANTED, "[]", false, plain),
        (WANTED, DISABLED, false, &[ADD, UPDATE]),
        (WANTED, DISABLED, true, &[ADD, UPDATE]),
        (OLDER, ENABLED, false, replace),
        (OLDER, "[]", false, replace),
        (OLDER, DISABLED, false, replace_disabled),
        (OLDER, DISABLED, true, replace_disabled),
        (FOLDER, ENABLED, true, replace),
        (FOLDER, DISABLED, true, replace_disabled),
        (UNKNOWN, ENABLED, true, replace),
        (UNKNOWN, DISABLED, true, replace_disabled),
    ] {
        let case = format!("{marketplaces} {plugins} {github}");
        let printed = expected.join("\n") + "\n";

        let outcome = Fake::new(marketplaces, plugins).run(false, github);
        outcome.result.unwrap();
        assert_eq!(outcome.ran, expected, "{case}");
        assert_eq!(outcome.printed, printed, "{case}");

        let dry = Fake::new(marketplaces, plugins).run(true, github);
        dry.result.unwrap();
        assert!(dry.ran.is_empty(), "{case}");
        assert_eq!(dry.printed, printed, "{case}");
    }
}

#[test]
fn leaves_a_plugin_that_follows_a_local_folder() {
    let message = refusal(|| Fake::new(FOLDER, ENABLED), false);
    for part in [
        "follows the local folder /srv/claude-plugin,",
        "`claude plugin update warden@warden`",
        "`warden setup claude --github`",
        "release tag v1.2.3",
    ] {
        assert!(message.contains(part), "{message}");
    }
}

#[test]
fn a_local_folder_cannot_reach_the_terminal_raw() {
    let listed = r#"[{"name":"warden","source":"directory","path":"/srv/a\u001b[2J\nb\u202e"}]"#;
    let message = refusal(|| Fake::new(listed, ENABLED), false);
    assert!(message.contains("/srv/a?[2J?b?,"), "{message:?}");
}

#[test]
fn leaves_a_plugin_from_an_unknown_kind_of_source() {
    let message = refusal(|| Fake::new(UNKNOWN, ENABLED), false);
    assert!(message.contains("does not know"), "{message}");
    assert!(
        message.contains("`warden setup claude --github`"),
        "{message}"
    );
}

#[test]
fn stops_if_the_marketplaces_cannot_be_read_also_with_github() {
    for github in [false, true] {
        for marketplaces in [Err("it failed: exit status: 1"), Ok("warden")] {
            let fake = || Fake {
                marketplaces,
                ..Fake::new("[]", ENABLED)
            };
            let message = refusal(fake, github);
            assert!(
                message.starts_with("could not tell where the Claude Code plugin comes from"),
                "{message}"
            );
        }
    }
}

#[test]
fn changes_nothing_if_it_cannot_tell_whether_the_plugin_is_enabled() {
    for (marketplaces, github) in [
        ("[]", false),
        (WANTED, false),
        (OLDER, false),
        (OLDER, true),
        (FOLDER, true),
    ] {
        for plugins in [
            Err("it failed: exit status: 1"),
            Ok(r#"[{"id":"warden@warden","scope":"user"}]"#),
        ] {
            let fake = || Fake {
                plugins,
                ..Fake::new(marketplaces, "")
            };
            let message = refusal(fake, github);
            assert!(
                message.starts_with("could not tell whether the Claude Code plugin is enabled"),
                "{message}"
            );
        }
    }
}

#[test]
fn a_failure_with_nothing_removed_says_only_what_failed() {
    for (marketplaces, index, line) in [
        ("[]", 0, ADD),
        ("[]", 1, INSTALL),
        ("[]", 2, UPDATE),
        (OLDER, 0, REMOVE),
    ] {
        let outcome = Fake::new(marketplaces, ENABLED)
            .ending(index, Ok(exited(3)))
            .run(false, false);
        assert_eq!(outcome.ran.len(), index + 1);
        let (code, message) = exit(outcome.result);
        assert_eq!(code, 3);
        assert_eq!(message, format!("`{line}` failed: exit status: 3"));
    }
}

#[test]
fn a_failure_after_the_removal_says_how_to_get_the_plugin_back() {
    for (plugins, was_disabled) in [(ENABLED, false), (DISABLED, true)] {
        for index in [1, 2] {
            let outcome = Fake::new(OLDER, plugins)
                .ending(index, Ok(exited(3)))
                .run(false, false);
            assert_eq!(outcome.ran.len(), index + 1);
            let (code, message) = exit(outcome.result);
            assert_eq!(code, 3);
            assert!(message.contains("is now not installed"), "{message}");
            assert!(
                message.contains("Run `warden setup claude` again"),
                "{message}"
            );
            assert_eq!(message.contains("It was disabled"), was_disabled);
            assert_eq!(message.contains(DISABLE), was_disabled);
        }
    }
}

#[test]
fn a_failure_to_disable_again_says_that_the_plugin_is_enabled() {
    let outcome = Fake::new(OLDER, DISABLED)
        .ending(3, Ok(exited(1)))
        .run(false, false);
    let (_, message) = exit(outcome.result);
    assert!(message.contains("is now enabled"), "{message}");
    assert!(!message.contains("not installed"), "{message}");
}

#[test]
fn a_command_killed_by_a_signal_or_not_started_fails_with_the_error_status() {
    let not_started = || Err(io::Error::from(io::ErrorKind::PermissionDenied));
    for end in [Ok(ExitStatus::from_raw(9)), not_started()] {
        let outcome = Fake::new("[]", "[]").ending(0, end).run(false, false);
        assert_eq!(exit(outcome.result).0, EXIT_ERROR);
    }
    let outcome = Fake::new(OLDER, ENABLED)
        .ending(1, not_started())
        .run(false, false);
    let (_, message) = exit(outcome.result);
    assert!(message.contains("could not be run"), "{message}");
    assert!(message.contains("is now not installed"), "{message}");
}

#[test]
fn without_claude_prints_the_plugin_commands_and_succeeds() {
    for (dry_run, github) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut out = Vec::new();
        run_with(
            dry_run,
            github,
            "1.2.3",
            false,
            &mut out,
            &mut |_| panic!("looked without a claude"),
            &mut |_| panic!("ran without a claude"),
        )
        .unwrap();
        let out = String::from_utf8(out).unwrap();
        let commands: Vec<&str> = out.lines().filter(|line| line.starts_with('/')).collect();
        assert_eq!(
            commands,
            [
                "/plugin marketplace remove warden",
                "/plugin marketplace add caldrin-dev/warden#v1.2.3",
                "/plugin install warden@warden",
            ]
        );
    }
}

fn write_file(path: &Path, mode: u32) {
    fs::write(path, "#!/bin/sh\n").unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

#[test]
fn finds_the_first_executable_on_the_path() {
    let dir = tempfile::tempdir().unwrap();
    let (first, second, third) = (
        dir.path().join("a"),
        dir.path().join("b"),
        dir.path().join("c"),
    );
    for d in [&first, &second, &third] {
        fs::create_dir(d).unwrap();
    }
    // Not executable, then a directory of that name, then the one to find.
    write_file(&first.join("claude"), 0o644);
    fs::create_dir(second.join("claude")).unwrap();
    write_file(&third.join("claude"), 0o755);
    let path_var = std::env::join_paths([
        "relative",
        "",
        first.to_str().unwrap(),
        second.to_str().unwrap(),
        third.to_str().unwrap(),
    ])
    .unwrap();
    assert_eq!(
        find_on_path(&path_var, "claude"),
        Some(third.join("claude"))
    );
}

#[test]
fn skips_relative_path_entries() {
    let path_var = std::env::join_paths(["."]).unwrap();
    assert_eq!(find_on_path(&path_var, "claude"), None);
}
