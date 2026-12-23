//! What `warden setup git --undo` and `warden doctor` say where a repository has a signer of
//! its own, or git reads other files than the one that setup wrote.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;

use super::text;
use super::undo::{OLDER, all_in, append, doctor, file, run, succeeded, warden_cli, with_grant};

const SIGNER: &str = "/opt/bin/my-signer";
const NAME: &str = "[user]\n\tname = someone\n";

fn signer_config() -> String {
    format!("[gpg \"ssh\"]\n\tprogram = {SIGNER}\n[user]\n\tsigningkey = MINE\n")
}

/// The record says which program setup wrote, whatever that is called.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_not_called_warden_is_known_by_the_record() {
    let s = with_grant().await;
    let machine = &s.machine;
    let program = warden_cli(machine);
    let run = |extra: &[&str]| {
        let mut cmd = Command::new(&program);
        machine.env(&mut cmd);
        succeeded(&cmd.args(["setup", "git"]).args(extra).output().unwrap())
    };
    let own = "[user]\n\tsigningkey = ABCDEF\n[gpg]\n\tformat = openpgp\n\
               [gpg \"ssh\"]\n\tprogram = /opt/bin/other-signer\n[commit]\n\tgpgsign = false\n";
    let global = file(machine, "--global");
    let local = file(machine, "--local");
    let start = fs::read_to_string(&local).unwrap();
    for times in [1, 2] {
        for (config, extra, undo) in [
            (&global, &[][..], &["--undo"][..]),
            (&local, &["--local"], &["--local", "--undo"]),
        ] {
            fs::write(config, format!("{start}{own}")).unwrap();
            let before = all_in(machine, config);
            for _ in 0..times {
                run(extra);
            }
            let said = run(undo);
            assert_eq!(all_in(machine, config), before, "{times}: {said}");
            assert!(!said.contains("left as"), "{said}");
        }
        fs::write(&local, &start).unwrap();
    }

    // Set up in the repository too, by a program elsewhere: neither is someone's own.
    fs::write(&global, NAME).unwrap();
    run(&["--local"]);
    let said = succeeded(&machine.setup());
    assert!(!said.contains("does not sign through warden"), "{said}");
    let undo = machine.warden().args(["setup", "git", "--undo"]).output();
    let said = succeeded(&undo.unwrap());
    assert!(!said.contains("names its own signer"), "{said}");
}

/// Doctor goes by the record too, and checks that program as it does one called warden.
#[tokio::test(flavor = "multi_thread")]
async fn doctor_knows_a_program_not_called_warden_by_the_record() {
    let s = with_grant().await;
    let machine = &s.machine;
    let program = warden_cli(machine);
    let run = |extra: &[&str]| {
        let mut cmd = Command::new(&program);
        machine.env(&mut cmd);
        succeeded(&cmd.args(["setup", "git"]).args(extra).output().unwrap())
    };
    for local in [&[][..], &["--local"]] {
        run(local);
        let (code, said) = doctor(machine);
        assert_eq!(code, Some(0), "{local:?}: {said}");
        assert!(said.contains("Git signs through warden"), "{said}");
        run(&[local, &["--undo"]].concat());
    }

    // The repository's choice over it is still one.
    run(&[]);
    machine.git_ok(&["config", "--local", "gpg.ssh.program", SIGNER]);
    let (code, said) = doctor(machine);
    assert_eq!(code, Some(0), "{said}");
    assert!(
        said.contains("after warden's, gpg.ssh.program in "),
        "{said}"
    );
    machine.git_ok(&["config", "--local", "--unset", "gpg.ssh.program"]);

    fs::remove_file(&program).unwrap();
    let (code, said) = doctor(machine);
    assert_eq!(code, Some(1), "{said}");
    assert!(said.contains("which no longer exists"), "{said}");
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
