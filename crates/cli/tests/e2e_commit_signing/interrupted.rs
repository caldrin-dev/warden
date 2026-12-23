//! `warden setup git` and its `--undo`, killed after any of the changes they make to git's
//! configuration: an undo after that, with or without a setup in between, still gives
//! everyone their own settings back.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use super::undo::{OLDER, all_in, file, move_to_own_signer, run, run_on, succeeded};
use super::{Machine, Setup, get_grant, setup};

/// Someone's own settings, of which setup replaces all four.
const OWN: &str = "[user]\n\tsigningkey = ABCDEF\n[gpg]\n\tformat = openpgp\n[gpg \"ssh\"]\n\
                   \tprogram = /opt/bin/other-signer\n[commit]\n\tgpgsign = false\n";

/// Runs `warden setup git` with `extra`, and gives back the global configuration as it was
/// at the start and after each write: what a run killed there leaves. A git first on
/// `PATH` keeps the copies.
pub(super) fn stages(machine: &Machine, extra: &[&str]) -> Vec<String> {
    let config = file(machine, "--global");
    let mut stages = vec![fs::read_to_string(&config).unwrap()];
    let shim = machine.root.path().join("shim");
    let copies = shim.join("copies");
    fs::create_dir_all(&copies).unwrap();
    let path = std::env::var("PATH").unwrap();
    let script = format!(
        "#!/bin/sh\nexport PATH='{path}'\ngit \"$@\"\ncode=$?\ncase \"$*\" in\n\
         *--add*|*--replace-all*|*--unset-all*)\nn=$(($(ls '{copies}' | wc -l)))\n\
         cp \"$GIT_CONFIG_GLOBAL\" '{copies}'/$n ;;\nesac\nexit $code\n",
        copies = copies.display(),
    );
    let git = shim.join("git");
    fs::write(&git, script).unwrap();
    fs::set_permissions(&git, fs::Permissions::from_mode(0o755)).unwrap();
    let mut cmd = machine.warden();
    cmd.args(["setup", "git"])
        .args(extra)
        .env("PATH", format!("{}:{path}", shim.display()));
    succeeded(&cmd.output().unwrap());
    let writes = fs::read_dir(&copies).unwrap().count();
    // A second setup writes one record and one setting where one was changed since the first.
    assert!(writes >= 2, "{extra:?} wrote {writes} times");
    stages.extend((0..writes).map(|n| fs::read_to_string(copies.join(n.to_string())).unwrap()));
    stages
}

/// Checks that an undo leaves `expected` wherever `warden setup git` with `extra` is
/// killed, whether or not setup is run again before.
fn check_every_stage(machine: &Machine, extra: &[&str], expected: &[&str]) {
    check_stages(machine, &stages(machine, extra), extra, expected);
}

/// The same for the `stages` of a run with `extra`.
fn check_stages(machine: &Machine, stages: &[String], extra: &[&str], expected: &[&str]) {
    let check = |stage: usize, contents: &str, again: bool| {
        let config = machine.root.path().join(format!("stage-{stage}-{again}"));
        fs::write(&config, contents).unwrap();
        if again {
            succeeded(&run_on(machine, &config, &[]));
        }
        succeeded(&run_on(machine, &config, &["--undo"]));
        assert_eq!(
            all_in(machine, &config),
            expected,
            "{extra:?} stopped after {stage} writes, set up again: {again}, from:\n{contents}"
        );
    };
    std::thread::scope(|scope| {
        for (stage, contents) in stages.iter().enumerate() {
            for again in [false, true] {
                scope.spawn(move || check(stage, contents, again));
            }
        }
    });
}

/// A machine with a grant and `own` as git's global configuration.
async fn machine_with(own: &str) -> Setup {
    let s = setup().await;
    get_grant(&s).await;
    fs::write(file(&s.machine, "--global"), own).unwrap();
    s
}

/// What [`all_in`] lists of [`OWN`].
const ALL_OF_OWN: [&str; 4] = [
    "commit.gpgsign=false",
    "gpg.format=openpgp",
    "gpg.ssh.program=/opt/bin/other-signer",
    "user.signingkey=ABCDEF",
];

#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_setup_costs_nobody_their_settings() {
    let s = machine_with(OWN).await;
    check_every_stage(&s.machine, &[], &ALL_OF_OWN);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_undo_costs_nobody_their_settings() {
    let s = machine_with(OWN).await;
    succeeded(&run(&s.machine, &[]));
    check_every_stage(&s.machine, &["--undo"], &ALL_OF_OWN);
}

/// Someone's own program called warden, of which they said that setup did not write it, stays
/// with what it needs to sign, wherever an undo is killed before its last write. After that
/// nothing says so any more.
#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_undo_leaves_a_program_called_warden_that_setup_did_not_write() {
    let s = machine_with(OWN).await;
    let machine = &s.machine;
    succeeded(&run(machine, &[]));
    for change in [
        &["gpg.ssh.program", "/opt/mine/warden"][..],
        &["--unset-all", "warden.gpg.ssh.program.wrote"],
        &["warden.gpg.ssh.program.finished", "undone"],
    ] {
        machine.git_ok(&[&["config", "--global"], change].concat());
    }
    let extra = &["--undo"];
    let mut stages = stages(machine, extra);
    stages.pop();
    check_stages(
        machine,
        &stages,
        extra,
        &[
            "commit.gpgsign",
            "gpg.format=ssh",
            "gpg.ssh.program=/opt/mine/warden",
            "user.signingkey=ABCDEF",
        ],
    );
}

/// Settings with several values take several writes to put back, and one is a signer that
/// setup does not write.
const SEVERAL: &str = "[user]\n\tsigningkey = A\n\tsigningkey = B\n[gpg]\n\tprogram = gpg1\n\
                       \tprogram = gpg2\n[commit]\n\tgpgsign = true\n\tgpgsign = false\n\
                       \tgpgsign = true\n";

#[tokio::test(flavor = "multi_thread")]
async fn an_interruption_costs_no_value_of_a_setting_with_several() {
    for extra in [&[][..], &["--undo"]] {
        let s = machine_with(SEVERAL).await;
        if !extra.is_empty() {
            succeeded(&run(&s.machine, &[]));
        }
        check_every_stage(
            &s.machine,
            extra,
            &[
                "commit.gpgsign",
                "commit.gpgsign",
                "commit.gpgsign=false",
                "gpg.program=gpg1",
                "gpg.program=gpg2",
                "user.signingkey=A",
                "user.signingkey=B",
            ],
        );
    }
}

/// Someone's own key beside warden's, above it or below, is there once after an undo,
/// wherever a second setup is killed.
#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_second_setup_keeps_a_value_beside_wardens() {
    const WARDENS: &str = "\tsigningkey = \"key::";
    for own in ["", "[user]\n\tsigningkey = OLD\n"] {
        for above in [true, false] {
            let s = machine_with(&format!("{own}[user]\n\tname = x\n")).await;
            let machine = &s.machine;
            succeeded(&run(machine, &[]));
            if above {
                let config = file(machine, "--global");
                let written = fs::read_to_string(&config).unwrap();
                let wardens = if written.contains(WARDENS) {
                    WARDENS
                } else {
                    "\tsigningkey = key::"
                };
                assert!(written.contains(wardens), "{written}");
                let changed =
                    written.replacen(wardens, &format!("\tsigningkey = MINE\n{wardens}"), 1);
                fs::write(&config, changed).unwrap();
            } else {
                machine.git_ok(&["config", "--global", "--add", "user.signingkey", "MINE"]);
            }
            let mut expected = vec![
                "commit.gpgsign",
                "gpg.format=ssh",
                "user.name=x",
                "user.signingkey=MINE",
            ];
            if !own.is_empty() {
                expected.push("user.signingkey=OLD");
            }
            check_every_stage(machine, &[], &expected);
        }
    }
}

/// What `name` is in `config`, every value.
fn all_of(machine: &Machine, config: &Path, name: &str) -> Vec<String> {
    let mut all = all_in(machine, config);
    all.retain(|line| line.split('=').next() == Some(name));
    all
}

/// Whatever someone changes after an undo was killed is theirs, also where that undo had
/// put the setting back already, or was at it.
#[tokio::test(flavor = "multi_thread")]
async fn a_choice_made_after_an_interrupted_undo_stays() {
    let s = machine_with(SEVERAL).await;
    let machine = &s.machine;
    succeeded(&run(machine, &[]));
    let stages = stages(machine, &["--undo"]);
    let check = |stage: usize, contents: &str, choice: usize, change: &[&str]| {
        let config = machine
            .root
            .path()
            .join(format!("stage-{stage}-choice-{choice}"));
        fs::write(&config, contents).unwrap();
        // It may be unset already.
        machine.git(&[&["config", "--file", config.to_str().unwrap()], change].concat());
        let name = change[1];
        let chosen = all_of(machine, &config, name);
        succeeded(&run_on(machine, &config, &["--undo"]));
        let after = all_of(machine, &config, name);
        assert_eq!(
            after, chosen,
            "{change:?} after {stage} writes:\n{contents}"
        );
    };
    let changes = [
        &["--replace-all", "user.signingkey", "MINE"][..],
        &["--replace-all", "user.signingkey", "B"],
        &["--unset-all", "user.signingkey"],
        &["--replace-all", "gpg.format", "x509"],
        &["--replace-all", "commit.gpgsign", "false"],
        &["--unset-all", "commit.gpgsign"],
        &["--replace-all", "gpg.ssh.program", "/opt/bin/my-signer"],
    ];
    std::thread::scope(|scope| {
        for (stage, contents) in stages.iter().enumerate() {
            for (choice, change) in changes.into_iter().enumerate() {
                scope.spawn(move || check(stage, contents, choice, change));
            }
        }
    });
}

/// Someone who chooses another program after a setup that was killed has that one sign by
/// what setup had written.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_chosen_after_an_interrupted_setup_goes_on_signing() {
    let s = machine_with(OWN).await;
    let machine = &s.machine;
    let stages = stages(machine, &[]);
    let check = |stage: usize, contents: &str| {
        let config = machine.root.path().join(format!("stage-{stage}"));
        fs::write(&config, contents).unwrap();
        let path = config.to_str().unwrap();
        let program = "/opt/bin/my-signer";
        machine.git_ok(&["config", "--file", path, "gpg.ssh.program", program]);
        let shared = || ["commit.gpgsign", "gpg.format"].map(|name| all_of(machine, &config, name));
        let before = shared();
        succeeded(&run_on(machine, &config, &["--undo"]));
        assert_eq!(shared(), before, "after {stage} writes");
    };
    std::thread::scope(|scope| {
        for (stage, contents) in stages.iter().enumerate() {
            scope.spawn(move || check(stage, contents));
        }
    });
}

/// Someone who signs with their own program since setup still does, wherever a second
/// setup or an undo is killed.
#[tokio::test(flavor = "multi_thread")]
async fn an_interruption_never_turns_off_signing_with_a_signer_chosen_since() {
    for extra in [&[][..], &["--undo"]] {
        let s = machine_with(OWN).await;
        succeeded(&run(&s.machine, &[]));
        move_to_own_signer(&s.machine);
        check_every_stage(
            &s.machine,
            extra,
            &[
                "commit.gpgsign",
                "gpg.format=ssh",
                "gpg.ssh.program=/opt/bin/my-signer",
                "user.signingkey=MINE",
            ],
        );
    }
}

/// The same for a program that setup does not write.
#[tokio::test(flavor = "multi_thread")]
async fn an_interruption_never_turns_off_signing_in_a_format_chosen_since() {
    for extra in [&[][..], &["--undo"]] {
        let s = machine_with(OWN).await;
        succeeded(&run(&s.machine, &[]));
        for (name, value) in [("gpg.format", "openpgp"), ("gpg.program", "gpg2")] {
            s.machine.git_ok(&["config", "--global", name, value]);
        }
        check_every_stage(
            &s.machine,
            extra,
            &[
                "commit.gpgsign",
                "gpg.format=openpgp",
                "gpg.program=gpg2",
                "gpg.ssh.program=/opt/bin/other-signer",
                "user.signingkey=ABCDEF",
            ],
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn an_older_versions_setup_is_undone_after_an_interruption_too() {
    for extra in [&[][..], &["--undo"]] {
        let s = machine_with(OLDER).await;
        check_every_stage(
            &s.machine,
            extra,
            &["user.name=someone", "user.signingkey=key::ssh-ed25519 AAAA"],
        );
    }
}
