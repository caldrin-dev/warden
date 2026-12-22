//! `warden setup git --undo` where a file that git reads elsewhere, or under a condition
//! that does not hold where undo is run, may have someone sign with something other than
//! warden since setup: what that relies on stays, and undo names the file.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::undo::{all_in, append, file, run, succeeded, with_grant};
use super::{Machine, get_grant, setup, text};

const NAME: &str = "[user]\n\tname = someone\n";
const NOT_SIGNING: &str = "[commit]\n\tgpgsign = false\n";
const SIGNER: &str = "[gpg \"ssh\"]\n\tprogram = /opt/bin/my-signer\n[user]\n\tsigningkey = MINE\n";

/// The conditions, none of which holds in the repository undo is run in.
const CONDITIONS: [&str; 3] = [
    "gitdir:~/work/",
    "hasconfig:remote.*.url:https://git.example.com/**",
    "onbranch:release/",
];

fn include_if(condition: &str, path: &str) -> String {
    format!("[includeIf \"{condition}\"]\n\tpath = {path}\n")
}

fn home(machine: &Machine, name: &str) -> PathBuf {
    machine.root.path().join("home").join(name)
}

fn get(machine: &Machine, config: &Path, name: &str) -> String {
    let out = machine.git(&["config", "--file", config.to_str().unwrap(), "--get", name]);
    text(&out.stdout).trim().to_owned()
}

/// Sets git up over `own`, undoes it, and checks that the settings in `kept` are still
/// warden's and that undo names `because`, or that all is as before if none is: `files`
/// say what they do since setup. Had they said so before, all is as before.
fn check(
    machine: &Machine,
    own: &str,
    files: &[(&Path, &str)],
    kept: &[&str],
    because: &str,
) -> String {
    let write = |blank: bool| {
        for (file, contents) in files {
            fs::write(file, if blank { "" } else { contents }).unwrap();
        }
    };
    write(false);
    let said = check_since(machine, own, || {}, &[], "");
    if files.is_empty() {
        return said;
    }
    write(true);
    check_since(machine, own, || write(false), kept, because)
}

/// The same, where `since` changes something between setup and undo.
fn check_since(
    machine: &Machine,
    own: &str,
    since: impl FnOnce(),
    kept: &[&str],
    because: &str,
) -> String {
    let global = file(machine, "--global");
    fs::write(&global, own).unwrap();
    let before = all_in(machine, &global);
    succeeded(&run(machine, &[]));
    since();
    let said = succeeded(&run(machine, &["--undo"]));
    for (name, wardens) in [("commit.gpgsign", "true"), ("gpg.format", "ssh")] {
        let is_kept = get(machine, &global, name) == wardens;
        assert_eq!(is_kept, kept.contains(&name), "{name}: {said}\nfrom {own}");
        let line = said.lines().find(|line| line.starts_with(name)).unwrap();
        assert_eq!(line.contains(": left as "), is_kept, "{said}");
        assert!(!is_kept || line.contains(because), "{because}: {said}");
    }
    if kept.is_empty() {
        assert_eq!(all_in(machine, &global), before, "{said}");
    }
    let written = fs::read_to_string(&global).unwrap();
    assert!(!written.contains("[warden"), "{written}");
    said
}

const BOTH: [&str; 2] = ["commit.gpgsign", "gpg.format"];

#[tokio::test(flavor = "multi_thread")]
async fn undo_keeps_what_a_signer_under_a_condition_that_does_not_hold_needs() {
    let s = with_grant().await;
    let machine = &s.machine;
    let work = home(machine, "work.inc");
    let named = work.to_str().unwrap();
    for condition in CONDITIONS {
        for path in ["~/work.inc", "work.inc", named] {
            for own in [NAME, NOT_SIGNING] {
                check(
                    machine,
                    &format!("{own}{}", include_if(condition, path)),
                    &[(&work, SIGNER)],
                    &BOTH,
                    named,
                );
            }
        }
    }

    // Commits there are signed still, by the settings that stayed.
    let repo = home(machine, "work/repo");
    fs::create_dir_all(&repo).unwrap();
    let include = include_if(CONDITIONS[0], "~/work.inc");
    let own = format!("{NAME}{include}");
    check(machine, &own, &[(&work, SIGNER)], &BOTH, named);
    let git = |args: &[&str]| {
        let args = [&["-C", repo.to_str().unwrap()], args].concat();
        machine.git_ok(&args)
    };
    git(&["init", "-q"]);
    for (name, value) in [
        ("commit.gpgsign", "true"),
        ("gpg.format", "ssh"),
        ("gpg.ssh.program", "/opt/bin/my-signer"),
    ] {
        assert_eq!(git(&["config", "--get", name]), value);
    }
}

/// Each of the settings that can choose a signer, and what it relies on.
#[tokio::test(flavor = "multi_thread")]
async fn undo_keeps_no_more_than_the_file_may_need() {
    let s = with_grant().await;
    let machine = &s.machine;
    let work = home(machine, "work.inc");
    let own = format!("{NAME}{}", include_if(CONDITIONS[0], "work.inc"));
    let sign = &BOTH[..1];
    for (contents, kept) in [
        ("[user]\n\tsigningkey = MINE\n", &BOTH[..]),
        (
            "[gpg \"ssh\"]\n\tdefaultKeyCommand = ssh-add -L\n",
            &BOTH[..],
        ),
        // These name a format of their own, or sign in another than ssh.
        ("[gpg]\n\tformat = openpgp\n", sign),
        ("[gpg]\n\tformat = ssh\n[user]\n\tsigningkey = MINE\n", sign),
        ("[gpg]\n\tprogram = gpg2\n", sign),
        ("[gpg \"x509\"]\n\tprogram = smimesign\n", sign),
        // No signer.
        ("", &[]),
        ("[user]\n\temail = someone@example.com\n", &[]),
        ("[gpg \"ssh\"]\n\tallowedSignersFile = ~/signers\n", &[]),
        ("[gpg]\n\tformat = ssh\n", &[]),
        ("[gpg \"ssh\"]\n\tprogram = /opt/other/warden\n", &[]),
    ] {
        let named = work.to_str().unwrap();
        check(machine, &own, &[(&work, contents)], kept, named);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn undo_follows_nested_includes_and_cycles() {
    let s = with_grant().await;
    let machine = &s.machine;
    let global = file(machine, "--global");
    let sub = home(machine, "sub");
    fs::create_dir_all(&sub).unwrap();
    let own = format!("{NAME}{}", include_if(CONDITIONS[0], "sub/a"));
    // A relative path starts at the file that has it. Both go round, back to the global
    // file too.
    let a = format!(
        "{}{}",
        include_if(CONDITIONS[2], "b"),
        include_if(CONDITIONS[1], "../sub/a")
    );
    let b = format!(
        "{}{}",
        include_if(CONDITIONS[1], "../sub/a"),
        include_if(CONDITIONS[0], global.to_str().unwrap())
    );
    fs::write(sub.join("a"), a).unwrap();
    fs::write(sub.join("b"), &b).unwrap();
    check(machine, &own, &[], &[], "");
    let with_signer = format!("{b}{SIGNER}");
    let since = || fs::write(sub.join("b"), &with_signer).unwrap();
    check_since(machine, &own, since, &BOTH, "/sub/b");

    // More files than undo follows.
    let own = format!("{NAME}{}", include_if(CONDITIONS[0], "sub/n0"));
    let since = || {
        for n in 0..120 {
            let next = include_if(CONDITIONS[0], &format!("n{}", n + 1));
            fs::write(sub.join(format!("n{n}")), next).unwrap();
        }
    };
    check_since(machine, &own, since, &BOTH, "more than 100 files");
}

/// Git runs once for a file, however often it is included.
#[tokio::test(flavor = "multi_thread")]
async fn a_file_included_many_times_is_read_once() {
    let s = with_grant().await;
    let machine = &s.machine;
    let work = home(machine, "work.inc");
    let own = format!("{NAME}{}", include_if(CONDITIONS[0], "work.inc"));
    fs::write(file(machine, "--global"), own).unwrap();
    fs::write(&work, "[include]\n\tpath = work.inc\n".repeat(200)).unwrap();
    succeeded(&run(machine, &[]));

    let shim = machine.root.path().join("shim");
    let calls = shim.join("calls");
    fs::create_dir_all(&shim).unwrap();
    let path = std::env::var("PATH").unwrap();
    let script = format!(
        "#!/bin/sh\necho \"$*\" >> '{}'\nPATH='{path}' exec git \"$@\"\n",
        calls.display()
    );
    let git = shim.join("git");
    fs::write(&git, script).unwrap();
    fs::set_permissions(&git, fs::Permissions::from_mode(0o755)).unwrap();
    let mut cmd = machine.warden();
    cmd.args(["setup", "git", "--undo"])
        .env("PATH", format!("{}:{path}", shim.display()));
    succeeded(&cmd.output().unwrap());
    let calls = fs::read_to_string(&calls).unwrap();
    let reads = calls.lines().filter(|call| call.contains("/work.inc"));
    assert_eq!(reads.count(), 1, "{calls}");
}

/// A condition is any text, also where git runs in a locale in which it is none.
#[tokio::test(flavor = "multi_thread")]
async fn a_condition_that_is_not_valid_utf_8_is_followed() {
    let s = with_grant().await;
    let machine = &s.machine;
    let global = file(machine, "--global");
    let work = home(machine, "work.inc");
    fs::write(
        &global,
        b"[includeIf \"gitdir:~/w\xffrk/\"]\n\tpath = work.inc\n",
    )
    .unwrap();
    succeeded(&run(machine, &[]));
    fs::write(&work, SIGNER).unwrap();
    let mut cmd = machine.warden();
    cmd.args(["setup", "git", "--undo"])
        .env("LC_ALL", "en_US.UTF-8");
    let said = succeeded(&cmd.output().unwrap());
    assert_eq!(get(machine, &global, "commit.gpgsign"), "true", "{said}");
    assert!(said.contains(work.to_str().unwrap()), "{said}");
}

#[tokio::test(flavor = "multi_thread")]
async fn undo_keeps_what_a_file_it_cannot_read_may_need() {
    let s = with_grant().await;
    let machine = &s.machine;
    let work = home(machine, "work.inc");
    let own = format!("{NAME}{}", include_if(CONDITIONS[0], "work.inc"));
    // Git ignores one that is not there.
    check(machine, &own, &[], &[], "");

    fs::write(&work, NAME).unwrap();
    let mode = |mode| fs::set_permissions(&work, fs::Permissions::from_mode(mode)).unwrap();
    let because = format!("{} cannot be read", work.display());
    check_since(machine, &own, || mode(0o000), &BOTH, &because);
    mode(0o600);
    check(machine, &own, &[], &[], "");
    let broken = [(work.as_path(), "[not a section\n")];
    check(machine, &own, &broken, &BOTH, &because);
    fs::remove_file(&work).unwrap();
    let since = || fs::create_dir(&work).unwrap();
    check_since(machine, &own, since, &BOTH, &because);
    // It could not be read before setup either.
    check(machine, &own, &[], &[], "");

    // A path that only git can say is wrong, and does once the condition holds.
    let include = include_if(CONDITIONS[0], "~no-such-user/x");
    let global = file(machine, "--global");
    let because = format!("{} cannot be read", global.display());
    let since = || append(&global, &include);
    check_since(machine, NAME, since, &BOTH, &because);
    check(machine, &format!("{NAME}{include}"), &[], &[], "");
}

/// Git's environment can choose a signer too, or include a file.
#[tokio::test(flavor = "multi_thread")]
async fn undo_looks_at_gits_environment() {
    let s = with_grant().await;
    let machine = &s.machine;
    let global = file(machine, "--global");
    for (key, value, kept) in [
        ("user.signingkey", "MINE", true),
        ("includeIf.gitdir:~/work/.path", "~/work.inc", true),
        ("user.name", "someone", false),
    ] {
        fs::write(&global, NAME).unwrap();
        succeeded(&run(machine, &[]));
        let mut cmd = machine.warden();
        cmd.args(["setup", "git", "--undo"])
            .env("GIT_CONFIG_COUNT", "1")
            .env("GIT_CONFIG_KEY_0", key)
            .env("GIT_CONFIG_VALUE_0", value);
        let said = succeeded(&cmd.output().unwrap());
        for name in BOTH {
            assert_eq!(!get(machine, &global, name).is_empty(), kept, "{said}");
        }
        assert_eq!(said.contains("git's environment"), kept, "{said}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn undo_looks_at_the_system_file_and_what_it_includes() {
    let s = with_grant().await;
    let machine = &s.machine;
    let global = file(machine, "--global");
    let system = machine.root.path().join("system");
    let signer = home(machine, "signer");
    fs::write(&signer, SIGNER).unwrap();
    let run = |extra: &[&str]| {
        let mut cmd = machine.warden();
        cmd.args(["setup", "git"])
            .args(extra)
            .env_remove("GIT_CONFIG_NOSYSTEM")
            .env("GIT_CONFIG_SYSTEM", &system);
        succeeded(&cmd.output().unwrap())
    };
    let include = include_if(CONDITIONS[0], "~/signer");
    for (contents, since, named) in [
        (SIGNER, true, Some(&system)),
        (&include, true, Some(&signer)),
        (NAME, true, None),
        (SIGNER, false, None),
        (&include, false, None),
    ] {
        fs::write(&system, if since { "" } else { contents }).unwrap();
        fs::write(&global, NAME).unwrap();
        run(&[]);
        fs::write(&system, contents).unwrap();
        let said = run(&["--undo"]);
        let kept = get(machine, &global, "commit.gpgsign");
        assert_eq!(kept == "true", named.is_some(), "{said}");
        if let Some(named) = named {
            assert!(said.contains(named.to_str().unwrap()), "{said}");
        }
    }
}

/// A repository's worktrees share its configuration, and each may have a signer of its own.
#[tokio::test(flavor = "multi_thread")]
async fn a_local_undo_looks_at_every_worktree_and_include() {
    let s = with_grant().await;
    let machine = &s.machine;
    let config = file(machine, "--local");
    // One in the global configuration has no say while warden's are set here.
    fs::write(file(machine, "--global"), SIGNER).unwrap();
    machine.git_ok(&["commit", "-q", "--allow-empty", "-m", "first"]);
    machine.git_ok(&["worktree", "add", "-q", "../other"]);
    machine.git_ok(&["config", "extensions.worktreeConfig", "true"]);
    append(&config, &include_if(CONDITIONS[2], "more"));
    let start = fs::read_to_string(&config).unwrap();
    let before = all_in(machine, &config);
    let other = machine.repo().join(".git/worktrees/other/config.worktree");
    let nested = format!("[include]\n\tpath = {}\n", home(machine, "x").display());
    fs::write(home(machine, "x"), SIGNER).unwrap();
    for (at, contents, named) in [
        (other.clone(), SIGNER, "worktrees/other/config.worktree"),
        (other, nested.as_str(), "home/x"),
        (machine.repo().join(".git/more"), SIGNER, ".git/more"),
    ] {
        // Chosen since setup, before it, and not at all.
        for (at_setup, at_undo) in [("", contents), (contents, contents), ("", "")] {
            let signs = at_setup != at_undo;
            fs::write(&config, &start).unwrap();
            fs::write(&at, at_setup).unwrap();
            succeeded(&run(machine, &["--local"]));
            fs::write(&at, at_undo).unwrap();
            // Also from a directory below, where git gives other relative paths.
            let below = machine.repo().join("below");
            fs::create_dir_all(&below).unwrap();
            let mut cmd = machine.warden();
            cmd.args(["setup", "git", "--local", "--undo"])
                .current_dir(below);
            let said = succeeded(&cmd.output().unwrap());
            assert_eq!(said.contains(named), signs, "{said}");
            if signs {
                assert_eq!(get(machine, &config, "commit.gpgsign"), "true", "{said}");
                assert_eq!(get(machine, &config, "gpg.format"), "ssh", "{said}");
            } else {
                assert_eq!(all_in(machine, &config), before, "{said}");
            }
        }
    }
}

/// What undo cannot look at, it says, with how to check it.
#[tokio::test(flavor = "multi_thread")]
async fn a_global_undo_says_how_to_check_other_repositories() {
    const CHECK: &str = "`git config --get commit.gpgsign`";
    let s = with_grant().await;
    let machine = &s.machine;
    let said = check(machine, NAME, &[], &[], "");
    let lines = said.lines().filter(|line| line.contains(CHECK));
    assert_eq!(lines.count(), 1, "{said}");
    succeeded(&run(machine, &["--local"]));
    let said = succeeded(&run(machine, &["--local", "--undo"]));
    assert!(!said.contains(CHECK), "{said}");
}

/// The record says which program setup wrote, whatever that is called.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_not_called_warden_is_known_by_the_record() {
    let s = setup().await;
    get_grant(&s).await;
    let machine = &s.machine;
    let dir = tempfile::tempdir().unwrap();
    let program = dir.path().join("warden-cli");
    fs::copy(env!("CARGO_BIN_EXE_warden"), &program).unwrap();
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
            assert!(!said.contains("no longer warden's"), "{said}");
            assert!(!said.contains("left as"), "{said}");
        }
        fs::write(&local, &start).unwrap();
    }

    // Set up in the repository too, by a program elsewhere: neither is someone's own.
    fs::write(&global, NAME).unwrap();
    run(&["--local"]);
    let said = succeeded(&machine.setup());
    assert!(!said.contains("does not sign through warden"), "{said}");
    let said = succeeded(
        &machine
            .warden()
            .args(["setup", "git", "--undo"])
            .output()
            .unwrap(),
    );
    assert!(!said.contains("names its own signer"), "{said}");
}
