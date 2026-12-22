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

/// A setting with several values takes several writes to put back.
#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_undo_puts_back_all_values_of_a_setting() {
    let s = machine_with("[commit]\n\tgpgsign = false\n\tgpgsign = true\n").await;
    succeeded(&run(&s.machine, &[]));
    check_every_stage(
        &s.machine,
        &["--undo"],
        &["commit.gpgsign", "commit.gpgsign=false"],
    );
}

/// What was reachable before setup is recorded before anything else, and is there for as
/// long as anything needs it.
#[tokio::test(flavor = "multi_thread")]
async fn an_interruption_makes_no_signer_from_before_a_new_one() {
    for extra in [&[][..], &["--undo"]] {
        let work = tempfile::NamedTempFile::new().unwrap();
        fs::write(&work, "[user]\n\tsigningkey = WORKKEY\n").unwrap();
        let include = format!("includeif.gitdir:~/work/.path={}", work.path().display());
        let own = format!(
            "{OWN}[includeIf \"gitdir:~/work/\"]\n\tpath = {}\n",
            work.path().display()
        );
        let s = machine_with(&own).await;
        if !extra.is_empty() {
            succeeded(&run(&s.machine, &[]));
        }
        let mut expected = ALL_OF_OWN.to_vec();
        expected.insert(3, &include);
        check_every_stage(&s.machine, extra, &expected);
    }
}

/// Someone who chooses another program, or `ssh-keygen` by having none, after a setup that was
/// killed has that one sign by what setup had written.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_chosen_after_an_interrupted_setup_goes_on_signing() {
    let s = machine_with(OWN).await;
    let machine = &s.machine;
    let stages = stages(machine, &[]);
    let check = |stage: usize, contents: &str, program: &str| {
        let config = machine.root.path().join(format!("stage-{stage}{program}"));
        fs::write(&config, contents).unwrap();
        let path = config.to_str().unwrap();
        if program.is_empty() {
            machine.git_ok(&["config", "--file", path, "--unset", "gpg.ssh.program"]);
        } else {
            let program = format!("/opt/bin/{program}");
            machine.git_ok(&["config", "--file", path, "gpg.ssh.program", &program]);
        }
        let shared = || {
            let mut all = all_in(machine, &config);
            all.retain(|line| line.starts_with("commit.") || line.starts_with("gpg.format"));
            all
        };
        let before = shared();
        succeeded(&run_on(machine, &config, &["--undo"]));
        assert_eq!(shared(), before, "{program} after {stage} writes");
    };
    std::thread::scope(|scope| {
        for (stage, contents) in stages.iter().enumerate() {
            for program in ["my-signer", ""] {
                scope.spawn(move || check(stage, contents, program));
            }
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
