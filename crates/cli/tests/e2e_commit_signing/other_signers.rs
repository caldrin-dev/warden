//! `warden setup git --undo` where someone signs with something other than warden: what
//! has git sign with that stays, wherever it was chosen, and what is said covers no more
//! than what was looked at.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use super::undo::{OLDER, append, doctor, file, run, succeeded, with_grant};
use super::{Machine, text};

const SIGNER: &str = "/opt/bin/my-signer";
const NAME: &str = "[user]\n\tname = someone\n";

fn signer_config() -> String {
    format!("[gpg \"ssh\"]\n\tprogram = {SIGNER}\n[user]\n\tsigningkey = MINE\n")
}

/// What git goes by for `name` in the repository, empty if nothing.
fn in_force(machine: &Machine, name: &str) -> String {
    let out = machine.git(&["config", "--get", name]);
    text(&out.stdout).trim().to_owned()
}

/// Checks that git signs every commit with [`SIGNER`], over SSH.
fn assert_signs_with_signer(machine: &Machine, said: &str) {
    for (name, value) in [
        ("gpg.ssh.program", SIGNER),
        ("gpg.format", "ssh"),
        ("commit.gpgsign", "true"),
        ("user.signingkey", "MINE"),
    ] {
        assert_eq!(in_force(machine, name), value, "{name}: {said}");
    }
    assert!(said.contains("commit.gpgsign is still on"), "{said}");
    // It cannot be known that they sign everywhere, least of all without a record.
    assert!(said.contains("commits fail"), "{said}");
    let turn_off = "--replace-all commit.gpgsign false";
    assert!(said.contains(turn_off), "{said}");
}

/// The global configuration `contents` with, at its end, an include of a file of `more`.
fn write_with_include(machine: &Machine, contents: &str, more: &str) {
    let included = machine.root.path().join("home/more");
    fs::write(&included, more).unwrap();
    let include = format!("[include]\n\tpath = {}\n", included.display());
    fs::write(file(machine, "--global"), format!("{contents}{include}")).unwrap();
}

/// `git config --global` and `--local` do not show a signer in a file that is included, or
/// in `config.worktree`.
#[tokio::test(flavor = "multi_thread")]
async fn undo_keeps_what_a_signer_chosen_in_another_file_needs() {
    let s = with_grant().await;
    let machine = &s.machine;
    let global = file(machine, "--global");
    fs::write(&global, NAME).unwrap();
    succeeded(&run(machine, &[]));
    let set_up = fs::read_to_string(&global).unwrap();
    for contents in [&set_up, OLDER] {
        write_with_include(machine, contents, &signer_config());
        let said = succeeded(&run(machine, &["--undo"]));
        assert_signs_with_signer(machine, &said);
        assert!(
            said.contains("gpg.ssh.program is no longer warden's"),
            "{said}"
        );
        assert!(!fs::read_to_string(&global).unwrap().contains("warden"));
        let said = succeeded(&run(machine, &["--undo"]));
        assert!(said.contains("nothing to undo"), "{said}");
    }

    fs::write(&global, NAME).unwrap();
    machine.git_ok(&["config", "extensions.worktreeConfig", "true"]);
    succeeded(&run(machine, &["--local"]));
    fs::write(machine.repo().join(".git/config.worktree"), signer_config()).unwrap();
    let said = succeeded(&run(machine, &["--local", "--undo"]));
    assert_signs_with_signer(machine, &said);
}

/// The same for the file in `$XDG_CONFIG_HOME`, which git reads before `~/.gitconfig`.
#[tokio::test(flavor = "multi_thread")]
async fn undo_keeps_what_a_signer_in_the_other_global_file_needs() {
    let s = with_grant().await;
    let machine = &s.machine;
    let home = machine.root.path().join("home/.gitconfig");
    fs::write(&home, NAME).unwrap();
    let run = |extra: &[&str]| {
        let mut cmd = machine.warden();
        cmd.args(["setup", "git"]).args(extra);
        succeeded(&cmd.env_remove("GIT_CONFIG_GLOBAL").output().unwrap())
    };
    run(&[]);
    let own = home.to_str().unwrap();
    for name in ["gpg.ssh.program", "user.signingkey"] {
        machine.git_ok(&["config", "--file", own, "--unset", name]);
    }
    let xdg = machine.root.path().join("config/git/config");
    fs::create_dir_all(xdg.parent().unwrap()).unwrap();
    fs::write(&xdg, signer_config()).unwrap();
    let said = run(&["--undo"]);
    assert!(said.contains("commit.gpgsign is still on"), "{said}");
    for (name, value) in [("gpg.format", "ssh"), ("commit.gpgsign", "true")] {
        let now = machine.git_ok(&["config", "--file", own, "--get", name]);
        assert_eq!(now, value, "{said}");
    }
}

/// With another format, git signs with another program, whatever `gpg.ssh.program` says.
#[tokio::test(flavor = "multi_thread")]
async fn undo_keeps_signing_on_for_another_format() {
    const REASON: &str = "as gpg.format is no longer ssh";
    let s = with_grant().await;
    let machine = &s.machine;
    let global = file(machine, "--global");
    fs::write(&global, NAME).unwrap();
    succeeded(&run(machine, &[]));
    let set_up = fs::read_to_string(&global).unwrap();
    for contents in [&set_up, OLDER] {
        for format in ["openpgp", "x509", ""] {
            for again in [false, true] {
                fs::write(&global, contents).unwrap();
                if format.is_empty() {
                    machine.git_ok(&["config", "--global", "--unset", "gpg.format"]);
                } else {
                    machine.git_ok(&["config", "--global", "gpg.format", format]);
                }
                // Setup replaces the format, and undo then puts it back.
                if again {
                    succeeded(&run(machine, &[]));
                }
                let said = succeeded(&run(machine, &["--undo"]));
                assert_eq!(in_force(machine, "gpg.format"), format, "{said}");
                assert_eq!(in_force(machine, "commit.gpgsign"), "true", "{said}");
                assert_eq!(in_force(machine, "gpg.ssh.program"), "", "{said}");
                assert_eq!(said.contains(REASON), !again, "{said}");
            }
        }
        write_with_include(machine, contents, "[gpg]\n\tformat = openpgp\n");
        let said = succeeded(&run(machine, &["--undo"]));
        assert_eq!(in_force(machine, "commit.gpgsign"), "true", "{said}");
        assert!(said.contains(REASON), "{said}");
    }
}

/// Which signer git goes by has to be known before anything is changed.
#[tokio::test(flavor = "multi_thread")]
async fn undo_changes_nothing_when_it_cannot_tell_what_git_goes_by() {
    let s = with_grant().await;
    let machine = &s.machine;
    let global = file(machine, "--global");
    succeeded(&run(machine, &[]));
    let set_up = fs::read_to_string(&global).unwrap();
    write_with_include(machine, &set_up, "[commit]\n\tgpgsign = banana\n");
    let before = fs::read_to_string(&global).unwrap();
    let out = run(machine, &["--undo"]);
    assert_eq!(out.status.code(), Some(1), "{}", text(&out.stdout));
    let said = text(&out.stderr);
    assert!(said.contains("nothing was changed"), "{said}");
    assert_eq!(fs::read_to_string(&global).unwrap(), before);
}

/// Git takes a global configuration that it may not read for one that is not there.
#[tokio::test(flavor = "multi_thread")]
async fn undo_refuses_a_global_configuration_it_cannot_read() {
    let s = with_grant().await;
    let machine = &s.machine;
    let xdg = machine.root.path().join("config/git/config");
    fs::create_dir_all(xdg.parent().unwrap()).unwrap();
    fs::write(&xdg, NAME).unwrap();
    let home = machine.root.path().join("home/.gitconfig");
    fs::write(&home, OLDER).unwrap();
    let refused = |unreadable: &Path, global: Option<&Path>| {
        let mode = |mode| fs::set_permissions(unreadable, fs::Permissions::from_mode(mode));
        mode(0o000).unwrap();
        let mut cmd = machine.warden();
        cmd.args(["setup", "git", "--undo"]);
        match global {
            Some(global) => cmd.env("GIT_CONFIG_GLOBAL", global),
            None => cmd.env_remove("GIT_CONFIG_GLOBAL"),
        };
        let out = cmd.output().unwrap();
        mode(0o600).unwrap();
        assert_eq!(out.status.code(), Some(1), "{}", text(&out.stdout));
        assert_eq!(text(&out.stdout), "");
        let said = text(&out.stderr);
        assert!(said.contains("nothing was changed"), "{said}");
        assert!(said.contains(unreadable.to_str().unwrap()), "{said}");
    };
    refused(&home, None);
    refused(&xdg, None);
    refused(&home, Some(&home));
    assert_eq!(fs::read_to_string(&home).unwrap(), OLDER);
}

/// A repository's own `commit.gpgsign` says nothing of the others, which a global undo is
/// about.
#[tokio::test(flavor = "multi_thread")]
async fn a_global_undo_is_not_judged_by_the_repository_it_is_run_in() {
    let s = with_grant().await;
    let machine = &s.machine;
    let global = file(machine, "--global");
    machine.git_ok(&["config", "--local", "commit.gpgsign", "true"]);
    fs::write(&global, OLDER).unwrap();
    let said = succeeded(&run(machine, &["--undo"]));
    assert!(said.contains("Commits are now unsigned"), "{said}");
    assert!(!said.contains("commit.gpgsign is still on"), "{said}");

    fs::write(&global, NAME).unwrap();
    succeeded(&run(machine, &[]));
    let said = succeeded(&run(machine, &["--undo"]));
    assert!(said.contains("Git no longer signs every commit"), "{said}");
    assert!(!said.contains("commit.gpgsign is still on"), "{said}");
}

/// A repository can name its own signer and leave the rest to the global configuration.
#[tokio::test(flavor = "multi_thread")]
async fn a_global_undo_names_the_repository_whose_signer_relied_on_it() {
    let s = with_grant().await;
    let machine = &s.machine;
    fs::write(file(machine, "--global"), NAME).unwrap();
    let config = file(machine, "--local");
    let start = fs::read_to_string(&config).unwrap();
    for (own, relied) in [
        (
            &[("gpg.ssh.program", SIGNER)][..],
            &["gpg.format", "commit.gpgsign"][..],
        ),
        (&[("gpg.format", "openpgp")], &["commit.gpgsign"]),
        // Nothing is missing, or nobody signs here with a program of their own.
        (
            &[
                ("gpg.ssh.program", SIGNER),
                ("gpg.format", "ssh"),
                ("commit.gpgsign", "true"),
            ],
            &[],
        ),
        (
            &[("gpg.ssh.program", SIGNER), ("commit.gpgsign", "false")],
            &[],
        ),
        (&[], &[]),
    ] {
        fs::write(&config, &start).unwrap();
        for (name, value) in own {
            machine.git_ok(&["config", "--local", name, value]);
        }
        succeeded(&run(machine, &[]));
        let said = succeeded(&run(machine, &["--undo"]));
        let line = said
            .lines()
            .find(|line| line.starts_with("This repository names its own signer"));
        assert_eq!(line.is_some(), !relied.is_empty(), "{own:?}: {said}");
        if let Some(line) = line {
            assert!(line.contains(&format!("{} in ", own[0].0)), "{line}");
            assert!(line.contains(".git/config"), "{line}");
            assert!(
                line.contains(&format!("global {},", relied.join(" and "))),
                "{line}"
            );
        }
    }
}

/// Where warden was set up in the repository itself, another program is no silent pass:
/// its record is there still, though its program is not.
#[tokio::test(flavor = "multi_thread")]
async fn doctor_fails_when_the_program_of_a_repositorys_own_setup_was_changed() {
    let s = with_grant().await;
    let machine = &s.machine;
    let config = file(machine, "--local");
    let start = fs::read_to_string(&config).unwrap();
    for changed in [Some(SIGNER), None] {
        fs::write(&config, &start).unwrap();
        succeeded(&run(machine, &["--local"]));
        match changed {
            Some(program) => {
                machine.git_ok(&["config", "--local", "gpg.ssh.program", program]);
            }
            None => {
                machine.git_ok(&["config", "--local", "--unset", "gpg.ssh.program"]);
            }
        }
        let (code, said) = doctor(machine);
        assert_eq!(code, Some(1), "{said}");
        assert!(said.contains("does not sign through warden"), "{said}");
        assert!(said.contains("`warden setup git --local`"), "{said}");
        assert!(said.contains("`warden setup git --local --undo`"), "{said}");
        assert_eq!(
            said.contains("gpg.ssh.program in "),
            changed.is_some(),
            "{said}"
        );
        succeeded(&run(machine, &["--local", "--undo"]));
        let (code, said) = doctor(machine);
        assert_eq!(code, Some(0), "{said}");
    }

    // The same with a setting that git reads after the repository's file.
    fs::write(&config, &start).unwrap();
    succeeded(&run(machine, &["--local"]));
    machine.git_ok(&["config", "--local", "--unset", "gpg.ssh.program"]);
    machine.git_ok(&["config", "extensions.worktreeConfig", "true"]);
    let worktree = machine.repo().join(".git/config.worktree");
    append(&worktree, &signer_config());
    let (code, said) = doctor(machine);
    assert_eq!(code, Some(1), "{said}");
    assert!(
        said.contains("Remove or change gpg.ssh.program in "),
        "{said}"
    );
}
