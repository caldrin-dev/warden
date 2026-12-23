//! Which signing settings git goes by once `warden setup git` has written them, and
//! what `--undo` removes, puts back and leaves.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use getrandom::{SysRng, rand_core::UnwrapErr};

use super::{Machine, Setup, get_grant, setup, text};

const NAMES: [&str; 4] = [
    "gpg.format",
    "gpg.ssh.program",
    "user.signingkey",
    "commit.gpgsign",
];

/// What an older version of warden wrote, which kept no record.
pub(super) const OLDER: &str = "[user]\n\tname = someone\n\tsigningkey = key::ssh-ed25519 AAAA\n\
                                [gpg]\n\tformat = ssh\n[gpg \"ssh\"]\n\
                                \tprogram = /opt/old/warden\n[commit]\n\tgpgsign = true\n";

/// Someone's own settings, of which setup replaces all, some or none.
const OWN: [&str; 4] = [
    "[user]\n\tname = someone\n",
    "[user]\n\tname = someone\n\tsigningkey = ABCDEF\n[gpg]\n\tformat = openpgp\n\
     [commit]\n\tgpgsign = false\n",
    "[user]\n\tsigningkey = ~/.ssh/id.pub\n[gpg]\n\tformat = ssh\n[gpg \"ssh\"]\n\
     \tprogram = /opt/bin/other-signer\n[commit]\n\tgpgsign\n",
    "[commit]\n\tgpgsign = false\n\tgpgsign = true\n",
];

/// Runs `warden setup git` with `extra`.
pub(super) fn run(machine: &Machine, extra: &[&str]) -> Output {
    run_on(machine, &file(machine, "--global"), extra)
}

/// The same with `global` as git's global configuration.
pub(super) fn run_on(machine: &Machine, global: &Path, extra: &[&str]) -> Output {
    machine
        .warden()
        .args(["setup", "git"])
        .args(extra)
        .env("GIT_CONFIG_GLOBAL", global)
        .output()
        .unwrap()
}

pub(super) fn succeeded(out: &Output) -> String {
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    text(&out.stdout)
}

/// A copy of the CLI that is not called warden.
pub(super) fn warden_cli(machine: &Machine) -> PathBuf {
    let program = machine.root.path().join("warden-cli");
    fs::copy(env!("CARGO_BIN_EXE_warden"), &program).unwrap();
    program
}

/// The file that `scope` names.
pub(super) fn file(machine: &Machine, scope: &str) -> PathBuf {
    if scope == "--local" {
        machine.repo().join(".git/config")
    } else {
        machine.root.path().join("home/gitconfig")
    }
}

/// Everything set in `config`, sorted: git moves a section it empties and fills again.
pub(super) fn all_in(machine: &Machine, config: &Path) -> Vec<String> {
    let listed = machine.git_ok(&["config", "--file", config.to_str().unwrap(), "--list"]);
    let mut lines: Vec<String> = listed
        .lines()
        // Without a value: git writes back the `true` it stands for.
        .map(|line| line.replace("commit.gpgsign=true", "commit.gpgsign"))
        .collect();
    lines.sort();
    lines
}

pub(super) fn append(file: &Path, contents: &str) {
    let mut all = fs::read_to_string(file).unwrap_or_default();
    all.push_str(contents);
    fs::write(file, all).unwrap();
}

/// What `warden doctor` says of git's signing setup, and its exit status.
pub(super) fn doctor(machine: &Machine) -> (Option<i32>, String) {
    let out = machine.warden().arg("doctor").output().unwrap();
    (out.status.code(), text(&out.stdout))
}

/// Has git sign with someone's own program and key, where the other two settings of
/// warden's already fit.
pub(super) fn move_to_own_signer(machine: &Machine) {
    for (name, value) in [
        ("gpg.ssh.program", "/opt/bin/my-signer"),
        ("user.signingkey", "MINE"),
    ] {
        machine.git_ok(&["config", "--global", name, value]);
    }
}

pub(super) async fn with_grant() -> Setup {
    let s = setup().await;
    get_grant(&s).await;
    s
}

/// Settings that git reads after warden's keep commits from being signed by it, and
/// running setup again changes nothing: setup and doctor name them.
#[tokio::test(flavor = "multi_thread")]
async fn a_setting_read_after_wardens_is_named_by_setup_and_doctor() {
    let s = with_grant().await;
    let machine = &s.machine;
    machine.git_ok(&["config", "extensions.worktreeConfig", "true"]);
    let worktree = machine.repo().join(".git/config.worktree");
    let included = machine.repo().join(".git/more");
    succeeded(&run(machine, &["--local"]));
    append(&file(machine, "--local"), "[include]\n\tpath = more\n");
    for path in [&worktree, &included] {
        for (name, other) in [
            (
                "gpg.ssh.program",
                "[gpg \"ssh\"]\n\tprogram = /opt/bin/other-signer\n",
            ),
            ("gpg.format", "[gpg]\n\tformat = openpgp\n"),
            ("commit.gpgsign", "[commit]\n\tgpgsign = false\n"),
            ("user.signingkey", "[user]\n\tsigningkey = ABCDEF\n"),
        ] {
            fs::write(path, other).unwrap();
            let out = run(machine, &["--local"]);
            assert_eq!(out.status.code(), Some(1), "{name}");
            let place = format!("{name} in ");
            let file_name = path.file_name().unwrap().to_str().unwrap();
            let (code, checked) = doctor(machine);
            assert_eq!(code, Some(1), "{name}: {checked}");
            for said in [text(&out.stderr), checked] {
                assert!(said.contains(&place), "{name}: {said}");
                assert!(said.contains(&format!("/{file_name}")), "{name}: {said}");
                assert!(!said.contains("Run `warden setup git"), "{name}: {said}");
            }
            assert!(!text(&out.stdout).contains("commits are now signed"));
            // A setup of the global configuration has nothing to do with it.
            succeeded(&run(machine, &[]));
        }
        fs::write(path, "").unwrap();
        succeeded(&run(machine, &["--local"]));
        assert!(doctor(machine).1.contains("Git signs through warden"));
    }
}

/// A repository's own choice over a global setup is no fault, and nobody is told that its
/// commits are signed by the broker.
#[tokio::test(flavor = "multi_thread")]
async fn a_repositorys_own_choice_over_a_global_setup_is_named_and_no_failure() {
    let s = with_grant().await;
    let machine = &s.machine;
    let said = succeeded(&run(machine, &[]));
    assert!(said.contains("commits are now signed by the broker"));
    assert!(!said.contains("This repository"), "{said}");
    let config = file(machine, "--local");
    let start = fs::read_to_string(&config).unwrap();
    let place = config.canonicalize().unwrap();
    for (name, value) in [
        ("gpg.ssh.program", "/opt/bin/other-signer"),
        ("gpg.format", "openpgp"),
        ("commit.gpgsign", "false"),
    ] {
        fs::write(&config, &start).unwrap();
        machine.git_ok(&["config", "--local", name, value]);
        let (code, checked) = doctor(machine);
        assert_eq!(code, Some(0), "{checked}");
        let said = succeeded(&run(machine, &[]));
        assert!(
            said.contains("This repository does not sign through warden"),
            "{said}"
        );
        assert!(!said.contains("commits are now signed"), "{said}");
        for said in [checked, said] {
            // Git names the file as it finds it: relative to the repository, or in full.
            assert!(said.contains(&format!("{name} in ")), "{said}");
            assert!(
                said.contains(".git/config") || said.contains(place.to_str().unwrap()),
                "{said}"
            );
        }
    }

    // Where warden was set up in the repository itself, it is a fault.
    for (name, value) in [("gpg.format", "openpgp"), ("commit.gpgsign", "false")] {
        fs::write(&config, &start).unwrap();
        succeeded(&run(machine, &["--local"]));
        machine.git_ok(&["config", "--local", name, value]);
        let (code, checked) = doctor(machine);
        assert_eq!(code, Some(1), "{checked}");
        assert!(checked.contains(&format!("{name} in ")), "{checked}");
        assert!(checked.contains(".git/config"), "{checked}");
        assert!(
            checked.contains("Run `warden setup git --local`"),
            "{checked}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn undo_puts_back_exactly_what_setup_replaced() {
    let s = with_grant().await;
    let machine = &s.machine;
    for scope in ["--global", "--local"] {
        let extra: &[&str] = if scope == "--local" {
            &["--local"]
        } else {
            &[]
        };
        let undo = [extra, &["--undo"]].concat();
        let config = file(machine, scope);
        let start = fs::read_to_string(&config).unwrap_or_default();
        for own in OWN {
            fs::write(&config, format!("{start}{own}")).unwrap();
            let before = all_in(machine, &config);
            succeeded(&run(machine, extra));
            assert_ne!(all_in(machine, &config), before);
            // Again, and with another key: what was there at first is still what counts.
            succeeded(&run(machine, extra));
            s.broker.backend.set_commit_signing_key(Some(
                ssh_key::PrivateKey::random(&mut UnwrapErr(SysRng), ssh_key::Algorithm::Ed25519)
                    .unwrap(),
            ));
            succeeded(&run(machine, extra));

            succeeded(&run(machine, &undo));
            assert_eq!(all_in(machine, &config), before, "{scope}: {own}");
            let undone = fs::read_to_string(&config).unwrap();
            let said = succeeded(&run(machine, &undo));
            assert!(said.contains("nothing to undo"), "{said}");
            assert_eq!(fs::read_to_string(&config).unwrap(), undone);
        }
    }
}

/// What was changed stays. With another program or key, so do the format and
/// `commit.gpgsign`: they are what has git sign with it.
#[tokio::test(flavor = "multi_thread")]
async fn undo_leaves_what_was_changed_since() {
    let s = with_grant().await;
    let machine = &s.machine;
    for (name, value) in [
        ("user.signingkey", "FEDCBA"),
        ("gpg.format", "x509"),
        ("gpg.ssh.program", "/opt/bin/other-signer"),
        ("commit.gpgsign", "false"),
    ] {
        fs::write(file(machine, "--global"), OWN[1]).unwrap();
        succeeded(&run(machine, &[]));
        machine.git_ok(&["config", "--global", name, value]);
        let said = succeeded(&run(machine, &["--undo"]));
        assert!(said.contains(&format!("{name}: left")), "{said}");
        let moved = ["gpg.ssh.program", "user.signingkey"].contains(&name);
        for other in NAMES {
            let now = machine.git(&["config", "--global", "--get", other]);
            let expected = match other {
                _ if other == name => value,
                "user.signingkey" => "ABCDEF",
                "gpg.format" if moved => "ssh",
                "gpg.format" => "openpgp",
                "commit.gpgsign" if moved => "true",
                "commit.gpgsign" => "false",
                _ => "",
            };
            assert_eq!(text(&now.stdout).trim(), expected, "{name}: {other}");
        }
        let said = succeeded(&run(machine, &["--undo"]));
        assert!(said.contains("nothing to undo"), "{said}");
    }
}

/// Someone who signs with their own program since setup keeps signing with it, also when
/// warden was set up again over it.
#[tokio::test(flavor = "multi_thread")]
async fn undo_never_turns_off_signing_with_a_signer_chosen_since() {
    let s = with_grant().await;
    let machine = &s.machine;
    let config = file(machine, "--global");
    for own in [OWN[0], OWN[1]] {
        for again in [false, true] {
            fs::write(&config, own).unwrap();
            succeeded(&run(machine, &[]));
            move_to_own_signer(machine);
            if again {
                succeeded(&run(machine, &[]));
            }
            let said = succeeded(&run(machine, &["--undo"]));
            assert_eq!(
                all_in(machine, &config),
                [
                    "commit.gpgsign",
                    "gpg.format=ssh",
                    "gpg.ssh.program=/opt/bin/my-signer",
                    "user.name=someone",
                    "user.signingkey=MINE",
                ],
                "{said}"
            );
            assert!(said.contains("commit.gpgsign is still on"), "{said}");
            for name in ["gpg.format", "commit.gpgsign"] {
                assert!(said.contains(&format!("{name}: left as ")), "{said}");
            }
            let chosen = "for the signer in user.signingkey and gpg.ssh.program,";
            assert!(said.contains(chosen), "{said}");
            let said = succeeded(&run(machine, &["--undo"]));
            assert!(said.contains("nothing to undo"), "{said}");
        }
    }

    // Without a program, git signs with ssh-keygen.
    fs::write(&config, OWN[0]).unwrap();
    succeeded(&run(machine, &[]));
    move_to_own_signer(machine);
    machine.git_ok(&["config", "--global", "--unset", "gpg.ssh.program"]);
    succeeded(&run(machine, &["--undo"]));
    assert_eq!(
        all_in(machine, &config),
        [
            "commit.gpgsign",
            "gpg.format=ssh",
            "user.name=someone",
            "user.signingkey=MINE",
        ]
    );
}

/// Nothing says which key an older version wrote, so the key stays, and undo says so. A
/// setup by this version in between knows the broker's key, but not what the older one
/// replaced either.
#[tokio::test(flavor = "multi_thread")]
async fn a_setup_by_an_older_version_is_undone_as_far_as_it_can_be_told() {
    let s = with_grant().await;
    let machine = &s.machine;
    let config = file(machine, "--global");
    let public = s.broker.backend.commit_signing_public_key();
    let same_key = OLDER.replace("ssh-ed25519 AAAA", &public.to_openssh().unwrap());
    let warned = |said: &str| {
        let last = said.lines().last().unwrap().to_owned();
        for part in [
            "not recorded",
            "Commits are now unsigned",
            "gpg.format \"ssh\"",
            "commit.gpgsign \"true\"",
            "gpg.ssh.program \"",
            "set all four again",
        ] {
            assert!(last.contains(part), "{part}: {said}");
        }
        last
    };

    fs::write(&config, OLDER).unwrap();
    let said = succeeded(&run(machine, &["--undo"]));
    assert!(said.contains("user.signingkey: left"), "{said}");
    warned(&said);
    let left = ["user.name=someone", "user.signingkey=key::ssh-ed25519 AAAA"];
    assert_eq!(all_in(machine, &config), left);
    let said = succeeded(&run(machine, &["--undo"]));
    assert!(said.contains("nothing to undo"), "{said}");

    // Set up again by this version first, once or twice: warden's own settings are not
    // taken for those it replaced.
    for (older, left) in [(OLDER, &left[..]), (&same_key, &left[..1])] {
        for times in [1, 2] {
            fs::write(&config, older).unwrap();
            for _ in 0..times {
                succeeded(&run(machine, &[]));
            }
            let last = warned(&succeeded(&run(machine, &["--undo"])));
            assert_eq!(all_in(machine, &config), left);
            assert_eq!(
                last.contains("user.signingkey \"key::"),
                left.len() == 1,
                "{last}"
            );
        }
    }

    // Nothing is said of it where nothing is lost.
    fs::write(&config, OWN[1]).unwrap();
    succeeded(&run(machine, &[]));
    let said = succeeded(&run(machine, &["--undo"]));
    assert!(!said.contains("not recorded"), "{said}");
}

#[tokio::test(flavor = "multi_thread")]
async fn undo_without_a_setup_changes_nothing() {
    let s = setup().await;
    let config = file(&s.machine, "--global");
    for own in OWN {
        fs::write(&config, own).unwrap();
        let said = succeeded(&run(&s.machine, &["--undo"]));
        assert!(said.contains("nothing to undo"), "{said}");
        assert_eq!(fs::read_to_string(&config).unwrap(), own);
    }
    // Nor does it where git could not be read.
    let broken = "[commit]\n\tgpgsign = banana\n";
    fs::write(&config, format!("{broken}{OLDER}")).unwrap();
    let out = run(&s.machine, &["--undo"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text(&out.stderr).contains("nothing was changed"));
    assert_eq!(
        fs::read_to_string(&config).unwrap(),
        format!("{broken}{OLDER}")
    );
}

/// Git reads both `~/.gitconfig` and the file in `$XDG_CONFIG_HOME`, but `git config
/// --global` changes only the first where there is one.
#[tokio::test(flavor = "multi_thread")]
async fn undo_names_the_other_global_file_that_still_holds_wardens_settings() {
    let s = with_grant().await;
    let machine = &s.machine;
    let run = |extra: &[&str]| {
        let mut cmd: Command = machine.warden();
        cmd.args(["setup", "git"]).args(extra);
        succeeded(&cmd.env_remove("GIT_CONFIG_GLOBAL").output().unwrap())
    };
    let other = machine.root.path().join("config/git/config");
    fs::create_dir_all(other.parent().unwrap()).unwrap();
    fs::write(&other, OWN[0]).unwrap();
    run(&[]);
    let written = fs::read_to_string(&other).unwrap();
    assert!(written.contains("gpgsign"), "{written}");
    fs::write(machine.root.path().join("home/.gitconfig"), OWN[0]).unwrap();
    let place = format!("gpg.ssh.program in {}", other.display());
    let said = run(&["--undo"]);
    assert!(said.contains(&place), "{said}");
    assert!(!said.contains("nothing to undo"), "{said}");

    // Also where it undid something.
    run(&[]);
    let said = run(&["--undo"]);
    assert!(said.contains("gpg.format: "), "{said}");
    assert!(said.contains(&place), "{said}");
    assert_eq!(fs::read_to_string(&other).unwrap(), written);

    fs::remove_file(machine.root.path().join("home/.gitconfig")).unwrap();
    let said = run(&["--undo"]);
    assert!(!said.contains(&place), "{said}");
}

/// What was recorded is shown escaped, also for a setting that was removed since.
#[tokio::test(flavor = "multi_thread")]
async fn undo_shows_what_was_replaced_escaped() {
    let s = with_grant().await;
    let machine = &s.machine;
    let key = "key\u{1b}[31m\u{202e}";
    let own = format!("[user]\n\tsigningkey = \"{key}\"\n");
    for since in [None, Some("MINE\u{1b}[0m"), Some("")] {
        fs::write(file(machine, "--global"), &own).unwrap();
        succeeded(&run(machine, &[]));
        match since {
            None => {}
            Some("") => {
                machine.git_ok(&["config", "--global", "--unset", "user.signingkey"]);
            }
            Some(value) => {
                machine.git_ok(&["config", "--global", "user.signingkey", value]);
            }
        }
        let said = succeeded(&run(machine, &["--undo"]));
        assert!(said.contains(&format!("{key:?}")), "{since:?}: {said}");
        assert!(
            !said.contains(['\u{1b}', '\u{202e}']),
            "{since:?}: {said:?}"
        );
    }
}
