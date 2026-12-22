//! `warden setup git --undo` after a setup that ran more than once with a signer chosen in
//! between, or after an undo that was killed or refused: what it says of the settings from
//! before warden is right, and complete.

use std::fs;
use std::process::Command;

use super::interrupted::stages;
use super::undo::{OLDER, all_in, append, file, run, run_on, succeeded, with_grant};
use super::{Machine, text};

const NAME: &str = "[user]\n\tname = someone\n";
const OWN_FORMAT: &str = "[commit]\n\tgpgsign = false\n[gpg]\n\tformat = openpgp\n";
const RESET: &str = "To reset ";

fn set(machine: &Machine, name: &str, value: &str) {
    machine.git_ok(&["config", "--global", name, value]);
}

/// The value git has for `name` in the global configuration, empty if none.
fn get(machine: &Machine, name: &str) -> String {
    let out = machine.git(&["config", "--global", "--get-all", name]);
    text(&out.stdout).trim().to_owned()
}

/// Runs the commands that an undo which said `said` gives to reset what it left.
fn reset(machine: &Machine, said: &str) {
    let line = said.lines().find(|line| line.starts_with(RESET));
    let (_, commands) = line.expect(said).split_once(": ").unwrap();
    let mut shell = Command::new("sh");
    machine.env(&mut shell);
    assert!(shell.args(["-c", commands]).status().unwrap().success());
}

/// The format and `commit.gpgsign` stay for the signer, and what they were before the first
/// setup is not lost by the second.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_setup_keeps_what_the_first_one_replaced() {
    let s = with_grant().await;
    let machine = &s.machine;
    for signer in ["gpg.program", "gpg.openpgp.program", "gpg.x509.program"] {
        let all_times: &[usize] = if signer == "gpg.program" {
            &[1, 2, 3]
        } else {
            &[2]
        };
        for &times in all_times {
            fs::write(file(machine, "--global"), OWN_FORMAT).unwrap();
            succeeded(&run(machine, &[]));
            set(machine, signer, "/opt/gpg");
            for _ in 1..times {
                succeeded(&run(machine, &[]));
            }
            let said = succeeded(&run(machine, &["--undo"]));
            assert_eq!(get(machine, "gpg.format"), "ssh", "{said}");
            assert_eq!(get(machine, "commit.gpgsign"), "true", "{said}");
            assert!(!said.contains("as it was before"), "{said}");
            reset(machine, &said);
            assert_eq!(get(machine, "gpg.format"), "openpgp", "{said}");
            assert_eq!(get(machine, "commit.gpgsign"), "false", "{said}");
        }
        // One from before warden needs nothing of warden's.
        fs::write(file(machine, "--global"), OWN_FORMAT).unwrap();
        set(machine, signer, "/opt/gpg");
        let before = all_in(machine, &file(machine, "--global"));
        succeeded(&run(machine, &[]));
        let said = succeeded(&run(machine, &["--undo"]));
        assert_eq!(all_in(machine, &file(machine, "--global")), before);
        assert!(!said.contains(RESET), "{said}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_second_setup_over_an_older_versions_keeps_the_resets() {
    let s = with_grant().await;
    let machine = &s.machine;
    for times in [0, 1, 2] {
        fs::write(file(machine, "--global"), OLDER).unwrap();
        append(
            &file(machine, "--global"),
            "[gpg]\n\tprogram = /opt/gpg\n[tag]\n\tgpgsign = false\n",
        );
        for _ in 0..times {
            succeeded(&run(machine, &[]));
        }
        let said = succeeded(&run(machine, &["--undo"]));
        assert_eq!(get(machine, "gpg.format"), "ssh", "{said}");
        assert_eq!(get(machine, "commit.gpgsign"), "true", "{said}");
        assert!(!said.contains("as it was before"), "{said}");
        reset(machine, &said);
        assert_eq!(get(machine, "gpg.format"), "", "{said}");
        assert_eq!(get(machine, "commit.gpgsign"), "", "{said}");
    }
}

/// Without the signer, nothing needs warden's format and `commit.gpgsign`, and every commit
/// would fail with them.
#[tokio::test(flavor = "multi_thread")]
async fn a_signer_that_is_gone_again_keeps_nothing() {
    let s = with_grant().await;
    let machine = &s.machine;
    let config = file(machine, "--global");
    for signer in ["gpg.program", "user.signingkey"] {
        fs::write(&config, OWN_FORMAT).unwrap();
        let before = all_in(machine, &config);
        succeeded(&run(machine, &[]));
        set(machine, signer, "/opt/mine");
        succeeded(&run(machine, &[]));
        machine.git_ok(&["config", "--global", "--unset-all", signer]);
        let said = succeeded(&run(machine, &["--undo"]));
        assert_eq!(all_in(machine, &config), before, "{said}");
        assert!(!said.contains(RESET), "{said}");
    }
}

/// A format of someone's own that a second setup replaced is put back, not left as warden's.
#[tokio::test(flavor = "multi_thread")]
async fn a_format_set_between_two_setups_comes_back() {
    let s = with_grant().await;
    let machine = &s.machine;
    for own in [NAME, OWN_FORMAT] {
        fs::write(file(machine, "--global"), own).unwrap();
        succeeded(&run(machine, &[]));
        set(machine, "gpg.program", "/opt/gpg");
        set(machine, "gpg.format", "openpgp");
        for _ in 0..2 {
            succeeded(&run(machine, &[]));
        }
        let said = succeeded(&run(machine, &["--undo"]));
        assert_eq!(get(machine, "gpg.format"), "openpgp", "{said}");
        assert_eq!(get(machine, "commit.gpgsign"), "true", "{said}");
    }
}

/// An undo that was killed says, when run again, what the first one had no time to say.
#[tokio::test(flavor = "multi_thread")]
async fn an_undo_run_again_still_gives_the_resets_and_names_the_included_signers() {
    let s = with_grant().await;
    let machine = &s.machine;
    let config = file(machine, "--global");
    let work = machine.root.path().join("home/work.inc");
    fs::write(&work, "[user]\n\tsigningkey = WORKKEY\n").unwrap();
    let include = format!(
        "[includeIf \"gitdir:~/work/\"]\n\tpath = {}\n",
        work.display()
    );
    for (start, older) in [(OWN_FORMAT, false), (OLDER, true)] {
        fs::write(&config, format!("{start}{include}")).unwrap();
        if !older {
            succeeded(&run(machine, &[]));
        }
        set(machine, "gpg.program", "/opt/gpg");
        let copy = machine.root.path().join("copy");
        fs::copy(&config, &copy).unwrap();
        let whole = succeeded(&run_on(machine, &copy, &["--undo"]));
        let line = |said: &str, start: &str| {
            let found = said.lines().find(|line| line.starts_with(start));
            found.map(ToOwned::to_owned)
        };
        let resets = line(&whole, RESET);
        assert!(resets.is_some(), "{whole}");

        let stages = stages(machine, &["--undo"]);
        let mut unfinished = 0;
        for (stage, contents) in stages.iter().enumerate() {
            fs::write(&copy, contents).unwrap();
            let said = succeeded(&run_on(machine, &copy, &["--undo"]));
            // By then all of it was said.
            if contents.contains("found = undone") || !contents.contains("[warden ") && stage > 0 {
                assert!(said.contains("nothing to undo"), "{stage}: {said}");
                continue;
            }
            unfinished += 1;
            assert_eq!(line(&said, RESET), resets, "{stage}: {said}\n{contents}");
            assert!(said.contains("WORKKEY") || said.contains("user.signingkey in "));
            assert!(said.contains("commit.gpgsign: left as "), "{stage}: {said}");
            if older {
                assert!(said.contains("was not recorded"), "{stage}: {said}");
            }
        }
        assert!(unfinished >= 3, "{stages:?}");
        fs::remove_dir_all(machine.root.path().join("shim")).unwrap();
    }
}

/// Another git command, or one that was killed, holds the file.
#[tokio::test(flavor = "multi_thread")]
async fn undo_says_nothing_was_removed_that_is_still_there() {
    let s = with_grant().await;
    let machine = &s.machine;
    let config = file(machine, "--global");
    let lock = config.with_file_name("gitconfig.lock");
    for older in [false, true] {
        for own in [NAME, OWN_FORMAT] {
            if older {
                fs::write(&config, OLDER).unwrap();
            } else {
                fs::write(&config, own).unwrap();
                succeeded(&run(machine, &[]));
            }
            let before = fs::read_to_string(&config).unwrap();
            fs::write(&lock, "").unwrap();
            let out = run(machine, &["--undo"]);
            fs::remove_file(&lock).unwrap();
            assert_eq!(out.status.code(), Some(1));
            assert_eq!(text(&out.stdout), "");
            assert_eq!(fs::read_to_string(&config).unwrap(), before);
            let said = succeeded(&run(machine, &["--undo"]));
            assert!(said.contains("gpg.ssh.program: removed"), "{said}");
        }
    }
}

/// What someone had there goes back as it was, whatever a shell makes of it, and a command
/// that is not safe to paste is not given.
#[tokio::test(flavor = "multi_thread")]
async fn the_reset_commands_are_quoted_for_the_shell() {
    let s = with_grant().await;
    let machine = &s.machine;
    for (format, is_offered) in [
        ("a'b\"c\\d $(touch pwned)", true),
        ("a\u{1b}[31m", false),
        ("a\nb", false),
    ] {
        fs::write(file(machine, "--global"), NAME).unwrap();
        set(machine, "gpg.format", format);
        succeeded(&run(machine, &[]));
        set(machine, "gpg.program", "/opt/gpg");
        let said = succeeded(&run(machine, &["--undo"]));
        assert!(said.contains(&format!("{format:?}")), "{said}");
        reset(machine, &said);
        let now = get(machine, "gpg.format");
        assert_eq!(now, if is_offered { format } else { "ssh" }, "{said}");
        assert_eq!(said.contains("no command"), !is_offered, "{said}");
    }
}

/// The commands for an included file name it so that they can be pasted, and undo says where
/// they would do nothing.
#[tokio::test(flavor = "multi_thread")]
async fn the_commands_for_an_included_file_work_or_are_said_not_to() {
    let s = with_grant().await;
    let machine = &s.machine;
    let config = file(machine, "--global");
    let home = config.parent().unwrap();
    let signs = |file: &str| {
        let args = [
            "config",
            "--file",
            file,
            "--includes",
            "--get",
            "commit.gpgsign",
        ];
        text(&machine.git(&args).stdout).trim() == "true"
    };
    for (name, is_offered) in [
        ("it's \"$(touch pwned)\" `x` \\ é", true),
        ("a\nb", false),
        ("a\u{1b}[31m", false),
    ] {
        let work = home.join(name);
        let mut quoted = work.to_str().unwrap().replace('\\', "\\\\");
        quoted = quoted.replace('"', "\\\"").replace('\n', "\\n");
        let include = format!("[include]\n\tpath = \"{quoted}\"\n");
        let own = "[commit]\n\tgpgsign = false\n";
        for (start, wins) in [
            (format!("{own}{include}"), true),
            (format!("{include}{own}"), false),
        ] {
            fs::write(&work, "[user]\n\tsigningkey = WORKKEY\n").unwrap();
            fs::write(&config, &start).unwrap();
            succeeded(&run(machine, &[]));
            let said = succeeded(&run(machine, &["--undo"]));
            assert_eq!(fs::read_to_string(&config).unwrap(), start, "{said}");
            let command = said
                .lines()
                .find(|line| line.starts_with("  git ") && line.ends_with("commit.gpgsign true"));
            assert_eq!(command.is_some(), is_offered, "{said}");
            assert_eq!(said.contains("has no effect"), !wins, "{said}");
            let Some(command) = command else {
                assert!(said.contains("not safe to paste"), "{said}");
                continue;
            };
            let mut shell = Command::new("sh");
            machine.env(&mut shell);
            shell.current_dir(home).args(["-c", command]);
            assert!(shell.status().unwrap().success(), "{said}");
            assert!(!home.join("pwned").exists());
            assert_eq!(signs(config.to_str().unwrap()), wins, "{said}");
        }
        fs::remove_file(&work).unwrap();
    }
}
