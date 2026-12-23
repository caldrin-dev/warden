//! A record of `warden setup git` that someone changed so that it cannot be read: setup and
//! undo refuse before they change anything, and say what to do.

use std::fs;
use std::process::Command;

use super::text;
use super::undo::{all_in, file, run, succeeded, warden_cli, with_grant};

const OWN: &str = "[user]\n\tsigningkey = ABCDEF\n[gpg]\n\tformat = openpgp\n\
                   [commit]\n\tgpgsign = false\n";

/// The same with a program.
const OWN_PROGRAM: &str = "[user]\n\tsigningkey = ABCDEF\n[gpg]\n\tformat = openpgp\n\
                           [gpg \"ssh\"]\n\tprogram = /opt/bin/other-signer\n\
                           [commit]\n\tgpgsign = false\n";

const WROTE_PROGRAM: &str = "warden.gpg.ssh.program.wrote";

const REPLACED_SIGN: &str = "warden.commit.gpgsign.replaced";

#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_record_is_refused_before_anything_is_changed() {
    let s = with_grant().await;
    let machine = &s.machine;
    for scope in ["--global", "--local"] {
        let config = file(machine, scope);
        let path = config.to_str().unwrap();
        let start = fs::read_to_string(&config).unwrap_or_default();
        fs::write(&config, format!("{start}{OWN}")).unwrap();
        let local: &[&str] = if scope == "--local" {
            &["--local"]
        } else {
            &[]
        };
        succeeded(&run(machine, local));
        let written = fs::read_to_string(&config).unwrap();

        // Git takes the quotes out of this one.
        let unquoted = written.replace(
            r#"replaced = {\"values\":[\"false\"]}"#,
            r#"replaced = {"values":["false"]}"#,
        );
        assert_ne!(unquoted, written);
        let mut damaged = vec![(REPLACED_SIGN, unquoted)];
        for (key, value) in [
            (REPLACED_SIGN, ""),
            (REPLACED_SIGN, "false"),
            (REPLACED_SIGN, r#"{"values":["banana"]}"#),
            (REPLACED_SIGN, r#"{"values":["false"],"sinse":true}"#),
            (REPLACED_SIGN, r#"{"values":[]}"#),
            ("warden.gpg.format.replaced", "openpgp"),
            ("warden.gpg.format.replaced", r#"{"values":["open\u0000"]}"#),
            ("warden.gpg.format.wrote", "openpgp"),
            ("warden.commit.gpgsign.wrote", ""),
            ("warden.user.signingkey.wrote", "ABCDEF"),
            ("warden.gpg.ssh.program.wrote", ""),
            ("warden.gpg.ssh.program.finished", "tru"),
            ("warden.signers.found", "{user.signingkey:[ABCDEF]}"),
            ("warden.commit.gpgsign.undoing", "[false,true]"),
            ("warden.commit.gpgsign.undoing", r#"["false","banana"]"#),
        ] {
            fs::write(&config, &written).unwrap();
            machine.git_ok(&["config", "--file", path, "--replace-all", key, value]);
            damaged.push((key, fs::read_to_string(&config).unwrap()));
        }
        // Each fine by itself.
        for (key, value) in [
            (REPLACED_SIGN, r#"{"values":["true"]}"#),
            ("warden.signers.found", "undone"),
        ] {
            fs::write(&config, &written).unwrap();
            machine.git_ok(&["config", "--file", path, "--add", key, value]);
            damaged.push((key, fs::read_to_string(&config).unwrap()));
        }

        for (key, contents) in damaged {
            for action in [&[][..], &["--undo"]] {
                fs::write(&config, &contents).unwrap();
                let out = run(machine, &[local, action].concat());
                let said = text(&out.stderr);
                assert_eq!(out.status.code(), Some(1), "{contents}\n{said}");
                let remove = format!("`git config {scope} --unset-all {key}`");
                for part in ["nothing was changed", path, &remove] {
                    assert!(said.contains(part), "{part}: {said}");
                }
                assert_eq!(fs::read_to_string(&config).unwrap(), contents, "{action:?}");
            }
            // What it says to do is enough.
            machine.git_ok(&["config", scope, "--unset-all", key]);
            let said = succeeded(&run(machine, &[local, &["--undo"]].concat()));
            let left = fs::read_to_string(&config).unwrap();
            assert!(!left.contains("[warden"), "{key}: {left}");
            assert!(!left.contains("program"), "{key}: {left}");
            assert!(!said.contains("does not change"), "{key}: {said}");
        }
        fs::write(&config, start).unwrap();
    }
}

/// A program called warden is warden's, also where the record that it wrote it was removed.
#[tokio::test(flavor = "multi_thread")]
async fn a_warden_without_its_record_is_undone() {
    let s = with_grant().await;
    let machine = &s.machine;
    let config = file(machine, "--global");
    for again in [false, true] {
        fs::write(&config, OWN_PROGRAM).unwrap();
        let before = all_in(machine, &config);
        succeeded(&run(machine, &[]));
        machine.git_ok(&["config", "--global", "--unset-all", WROTE_PROGRAM]);
        if again {
            succeeded(&run(machine, &[]));
        }
        let said = succeeded(&run(machine, &["--undo"]));
        assert_eq!(all_in(machine, &config), before, "again: {again}, {said}");
        assert!(!said.contains("does not change"), "{said}");
        assert!(!said.contains("older version"), "{said}");
    }
}

/// Without the record, a program called something else is warden's or someone's own: setup and
/// undo leave it to the reader to say which, and then go by that.
#[tokio::test(flavor = "multi_thread")]
async fn another_program_without_its_record_is_refused_until_someone_says_whose_it_is() {
    let s = with_grant().await;
    let machine = &s.machine;
    let program = warden_cli(machine);
    let config = file(machine, "--global");
    let run = |extra: &[&str]| {
        let mut cmd = Command::new(&program);
        machine.env(&mut cmd);
        cmd.args(["setup", "git"]).args(extra).output().unwrap()
    };
    let get = || machine.git_ok(&["config", "--global", "gpg.ssh.program"]);
    for own in [None, Some("/opt/bin/my-signer")] {
        fs::write(&config, OWN_PROGRAM).unwrap();
        let before = all_in(machine, &config);
        succeeded(&run(&[]));
        machine.git_ok(&["config", "--global", "--unset-all", WROTE_PROGRAM]);
        if let Some(own) = own {
            machine.git_ok(&["config", "--global", "gpg.ssh.program", own]);
        }
        let there = get();
        let contents = fs::read_to_string(&config).unwrap();
        let is_wardens = format!("git config --global {WROTE_PROGRAM} <program>");
        let is_own = "git config --global --unset-all warden.gpg.ssh.program.finished";
        for extra in [&[][..], &["--undo"]] {
            let out = run(extra);
            let said = text(&out.stderr);
            assert_eq!(out.status.code(), Some(1), "{said}");
            let path = config.to_str().unwrap();
            for part in ["nothing was changed", path, &there, &is_wardens, is_own] {
                assert!(said.contains(part), "{part}: {said}");
            }
            assert_eq!(fs::read_to_string(&config).unwrap(), contents, "{extra:?}");
        }
        if own.is_none() {
            machine.git_ok(&["config", "--global", WROTE_PROGRAM, &there]);
            succeeded(&run(&["--undo"]));
            assert_eq!(all_in(machine, &config), before);
        } else {
            let finished = "warden.gpg.ssh.program.finished";
            machine.git_ok(&["config", "--global", "--unset-all", finished]);
            succeeded(&run(&["--undo"]));
            assert_eq!(get(), there);
        }
        let left = fs::read_to_string(&config).unwrap();
        assert!(!left.contains("[warden"), "{left}");
    }
}

/// With the record of the key gone too, it may be an undo that was killed after it had put
/// back the program, and someone's choice since. That is no reason to stop, but is said.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_may_be_from_after_an_undo_is_left_and_named() {
    let s = with_grant().await;
    let machine = &s.machine;
    let config = file(machine, "--global");
    fs::write(&config, OWN_PROGRAM).unwrap();
    succeeded(&run(machine, &[]));
    for key in [WROTE_PROGRAM, "warden.user.signingkey.wrote"] {
        machine.git_ok(&["config", "--global", "--unset-all", key]);
    }
    let own = "/opt/bin/my-signer";
    machine.git_ok(&["config", "--global", "gpg.ssh.program", own]);
    let said = succeeded(&run(machine, &["--undo"]));
    let line = format!("gpg.ssh.program: left as {own:?}, as nothing records whether warden");
    assert!(said.contains(&line), "{said}");
    let program = machine.git_ok(&["config", "--global", "gpg.ssh.program"]);
    assert_eq!(program, own);
}

/// Every way to write a boolean that git accepts is one.
#[tokio::test(flavor = "multi_thread")]
async fn a_boolean_is_put_back_however_it_was_recorded() {
    let s = with_grant().await;
    let machine = &s.machine;
    let config = file(machine, "--global");
    for (spelled, put_back) in [
        ("true", "commit.gpgsign"),
        ("Yes", "commit.gpgsign"),
        ("on", "commit.gpgsign"),
        ("1", "commit.gpgsign"),
        ("no", "commit.gpgsign=false"),
        ("OFF", "commit.gpgsign=false"),
        ("0", "commit.gpgsign=false"),
        ("", "commit.gpgsign=false"),
    ] {
        fs::write(&config, OWN).unwrap();
        succeeded(&run(machine, &[]));
        let record = format!(r#"{{"values":["{spelled}"]}}"#);
        machine.git_ok(&["config", "--global", REPLACED_SIGN, &record]);
        succeeded(&run(machine, &["--undo"]));
        let expected = [put_back, "gpg.format=openpgp", "user.signingkey=ABCDEF"];
        assert_eq!(all_in(machine, &config), expected, "{spelled:?}");
    }
}
