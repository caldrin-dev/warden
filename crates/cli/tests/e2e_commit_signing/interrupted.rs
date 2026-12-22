//! `warden setup git` and its `--undo`, killed after any of the changes they make to git's
//! configuration: an undo after that, with or without a setup in between, still gives
//! everyone their own settings back.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;

use super::undo::{OLDER, all_in, file, move_to_own_signer, run, run_on, succeeded};
use super::{Machine, Setup, get_grant, setup};

/// Someone's own settings, of which setup replaces all four.
const OWN: &str = "[user]\n\tsigningkey = ABCDEF\n[gpg]\n\tformat = openpgp\n[gpg \"ssh\"]\n\
                   \tprogram = /opt/bin/other-signer\n[commit]\n\tgpgsign = false\n";

/// Runs `warden setup git` with `extra`, and gives back the global configuration as it was
/// at the start and after each write: what a run killed there leaves. A git first on
/// `PATH` keeps the copies.
fn stages(machine: &Machine, extra: &[&str]) -> Vec<String> {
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
    // An undo of an older version's setup has three settings to remove, and no record.
    assert!(writes >= 3, "{extra:?} wrote {writes} times");
    stages.extend((0..writes).map(|n| fs::read_to_string(copies.join(n.to_string())).unwrap()));
    stages
}

/// Checks that an undo leaves `expected` wherever `warden setup git` with `extra` is
/// killed, whether or not setup is run again before.
fn check_every_stage(machine: &Machine, extra: &[&str], expected: &[&str]) {
    check_stages(machine, extra, &[false, true], expected);
}

/// The same, with setup run again before the undo as each of `agains` says.
fn check_stages(machine: &Machine, extra: &[&str], agains: &[bool], expected: &[&str]) {
    let stages = stages(machine, extra);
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
            for &again in agains {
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

/// The same for a signer in a file that the configuration includes. Setup is not run again:
/// it fails there, as git does not go by what it writes.
#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_undo_never_turns_off_signing_with_a_signer_in_an_included_file() {
    let s = machine_with(OWN).await;
    let machine = &s.machine;
    succeeded(&run(machine, &[]));
    let included = machine.root.path().join("home/more");
    fs::write(&included, "[gpg \"ssh\"]\n\tprogram = /opt/bin/my-signer\n").unwrap();
    let included = included.to_str().unwrap();
    machine.git_ok(&["config", "--global", "include.path", included]);
    check_stages(
        machine,
        &["--undo"],
        &[false],
        &[
            "commit.gpgsign",
            "gpg.format=ssh",
            "gpg.ssh.program=/opt/bin/other-signer",
            &format!("include.path={included}"),
            "user.signingkey=ABCDEF",
        ],
    );
}

/// Someone who signs in another format since setup still does.
#[tokio::test(flavor = "multi_thread")]
async fn an_interruption_never_turns_off_signing_in_a_format_chosen_since() {
    for extra in [&[][..], &["--undo"]] {
        let s = machine_with(OWN).await;
        succeeded(&run(&s.machine, &[]));
        s.machine
            .git_ok(&["config", "--global", "gpg.format", "x509"]);
        check_every_stage(
            &s.machine,
            extra,
            &[
                "commit.gpgsign",
                "gpg.format=x509",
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
