//! `warden setup git` and then `--undo`, by the rule: undo goes by the file setup wrote and
//! by its record there, puts back what is still warden's, and leaves the format and
//! `commit.gpgsign` only for a signer set in that file since. With real commits after it.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::machine::{Machine, all_in, append, file, run, succeeded, text};
use super::undo::OLDER;
use crate::fake_git::make_repository;

const NAME: &str = "[user]\n\tname = someone\n";
const INCLUDE: &str = "[includeIf \"gitdir:~/work/\"]\n\tpath = work.inc\n";

/// Signs as `gpg` and `ssh-keygen` do, as far as git can tell, and says in the signature how
/// it was called.
const FAKE_SIGNER: &str = "#!/bin/sh\nfor last; do :; done\ncase \"$*\" in\n\
    *'-Y sign'*) printf -- '-----BEGIN SSH SIGNATURE-----\\n%s\\n' \"$*\" > \"$last.sig\" ;;\n\
    *) cat > /dev/null; printf '\\n[GNUPG:] SIG_CREATED \\n' >&2\n\
    printf -- '-----BEGIN PGP SIGNATURE-----\\n%s\\n' \"$*\" ;;\nesac\n";

/// A machine's home with a repository in `~/work`, for which `~/work.inc` is included, and
/// a signer that is also the only `gpg`.
struct Home<'a> {
    machine: &'a Machine,
    global: PathBuf,
    work: PathBuf,
    signer: PathBuf,
}

impl<'a> Home<'a> {
    fn new(machine: &'a Machine) -> Self {
        let home = machine.root.path().join("home");
        let bin = machine.root.path().join("bin");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(home.join("work/repo")).unwrap();
        let signer = bin.join("gpg");
        fs::write(&signer, FAKE_SIGNER).unwrap();
        fs::set_permissions(&signer, fs::Permissions::from_mode(0o755)).unwrap();
        let new = Self {
            machine,
            global: file(machine, "--global"),
            work: home.join("work.inc"),
            signer,
        };
        make_repository(&new.repo());
        new
    }

    /// The repository that `~/work.inc` is for.
    fn repo(&self) -> PathBuf {
        self.work.with_file_name("work/repo")
    }

    /// The signature of a commit made in `repo`, empty if it has none.
    fn signature(&self, repo: &Path) -> String {
        let path = warden_broker::testkit::git::path().into_string().unwrap();
        let bin = self.signer.parent().unwrap().display();
        let out = self
            .machine
            .real_git(repo)
            .env("PATH", format!("{bin}:{path}"))
            .args(["commit", "-q", "--allow-empty", "-m", "x"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", text(&out.stderr));
        let mut read = self.machine.real_git(repo);
        let read = read.args(["cat-file", "commit", "HEAD"]).output().unwrap();
        assert!(read.status.success(), "{}", text(&read.stderr));
        let commit = text(&read.stdout);
        let signature = commit.split_once("gpgsig ").map(|(_, rest)| rest);
        signature.unwrap_or_default().to_owned()
    }

    /// Checks that a commit in `repo` is signed with `key`, or not at all without one.
    fn assert_signed(&self, repo: &Path, key: Option<&str>, context: &str) {
        let signature = self.signature(repo);
        match key {
            Some(key) => assert!(signature.contains(key), "{signature:?}: {context}"),
            None => assert_eq!(signature, "", "{context}"),
        }
    }

    /// What the global configuration has for `name`.
    fn get(&self, name: &str) -> String {
        let out = self.machine.git(&["config", "--global", "--get-all", name]);
        text(&out.stdout).trim().to_owned()
    }
}

/// (what is there, who signs in a repository, who signs in `~/work`): signers from before
/// warden, none of which relies on it.
#[test]
fn setup_and_undo_leave_signers_from_before_as_they_were() {
    let on = "[commit]\n\tgpgsign = true\n";
    let work_key = "[user]\n\tsigningkey = WORKKEY\n";
    let cases = |signer: &str| {
        [
            (
                format!("[user]\n\tsigningkey = HOMEKEY\n{on}"),
                work_key.to_owned(),
                Some("HOMEKEY"),
                Some("WORKKEY"),
            ),
            // Two that setup does not write: they were there before.
            (
                format!(
                    "[user]\n\tsigningkey = HOMEKEY\n[gpg]\n\tprogram = {signer}\n\
                     [gpg \"ssh\"]\n\tdefaultKeyCommand = ssh-add -L\n"
                ),
                format!("{work_key}{on}"),
                None,
                Some("WORKKEY"),
            ),
            (
                NAME.to_owned(),
                format!(
                    "[gpg]\n\tformat = ssh\n{on}{work_key}[gpg \"ssh\"]\n\tprogram = {signer}\n"
                ),
                None,
                Some("WORKKEY"),
            ),
        ]
    };
    let check = |case: usize, times: usize| {
        let machine = &Machine::new();
        let home = Home::new(machine);
        let signer = home.signer.to_str().unwrap();
        let (own, work, here, there) = &cases(signer)[case];
        fs::write(&home.global, format!("{own}{INCLUDE}")).unwrap();
        fs::write(&home.work, work).unwrap();
        let before = [&home.global, &home.work].map(|config| all_in(machine, config));
        for _ in 0..times {
            succeeded(&run(machine, &[]));
        }
        let said = succeeded(&run(machine, &["--undo"]));
        let after = [&home.global, &home.work].map(|config| all_in(machine, config));
        assert_eq!(after, before, "{said}");
        assert!(!said.contains("since warden was set up"), "{said}");
        home.assert_signed(&machine.repo(), *here, &said);
        home.assert_signed(&home.repo(), *there, &said);
    };
    std::thread::scope(|scope| {
        for case in 0..cases("").len() {
            for times in [1, 2] {
                scope.spawn(move || check(case, times));
            }
        }
    });
}

/// Each of the four settings by which someone can set a signer in the file since setup, and
/// what signs afterwards, also where setup ran over it. The commands that undo prints then
/// reset what it left.
#[test]
fn a_signer_set_in_the_same_file_since_goes_on_signing_after_undo() {
    /// What is there before, what is set since, how undo names it, what the signature has.
    type Case<'a> = (String, Vec<(&'a str, &'a str)>, &'a str, &'a str);
    fn cases<'a>(signer: &'a str, key: &'a str) -> [Case<'a>; 4] {
        [
            // Signed by the real ssh-keygen.
            (
                format!("{NAME}[gpg]\n\tformat = openpgp\n[commit]\n\tgpgsign = false\n"),
                vec![("user.signingkey", key)],
                "user.signingkey",
                "BEGIN SSH SIGNATURE",
            ),
            (
                NAME.to_owned(),
                vec![("gpg.ssh.program", signer), ("user.signingkey", "MINE")],
                "user.signingkey and gpg.ssh.program",
                "MINE",
            ),
            (
                format!("{NAME}[gpg \"ssh\"]\n\tprogram = {signer}\n"),
                vec![(
                    "gpg.ssh.defaultKeyCommand",
                    "echo key::ssh-ed25519 AAAA && true",
                )],
                "gpg.ssh.defaultkeycommand",
                "BEGIN SSH SIGNATURE",
            ),
            // A program beside another format.
            (
                NAME.to_owned(),
                vec![("gpg.program", signer), ("gpg.format", "openpgp")],
                "gpg.program",
                "BEGIN PGP SIGNATURE",
            ),
        ]
    }
    let keys = tempfile::tempdir().unwrap();
    let key = keys.path().join("id");
    let made = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key)
        .status();
    assert!(made.unwrap().success());
    let key = key.to_str().unwrap();
    let check = |case: usize, again: bool| {
        let machine = &Machine::new();
        let home = Home::new(machine);
        let program = home.signer.to_str().unwrap();
        let (own, since, named, signed) = &cases(program, key)[case];
        fs::write(&home.global, own).unwrap();
        let format = home.get("gpg.format");
        let sign_commits = home.get("commit.gpgsign");
        succeeded(&run(machine, &[]));
        for (name, value) in since {
            machine.git_ok(&["config", "--global", name, value]);
        }
        if again {
            succeeded(&run(machine, &[]));
        }
        let said = succeeded(&run(machine, &["--undo"]));
        home.assert_signed(&machine.repo(), Some(signed), &said);
        let resets = said.lines().find(|line| line.starts_with("To reset "));
        let resets = resets.expect(&said);
        assert!(
            said.contains(&format!("for the signer in {named},")),
            "{said}"
        );
        let (_, commands) = resets.split_once("before warden: ").unwrap();
        machine.paste(&home.global, commands);
        assert_eq!(home.get("commit.gpgsign"), sign_commits, "{said}");
        // That one was changed since, and is no longer warden's.
        if *named != "gpg.program" {
            assert_eq!(home.get("gpg.format"), format, "{said}");
        }
    };
    std::thread::scope(|scope| {
        for case in 0..cases("", "").len() {
            for again in [false, true] {
                scope.spawn(move || check(case, again));
            }
        }
    });
}

/// A file that the configuration includes has no say, whatever was done to it since setup:
/// undo puts everything back, and names the file and its setting, or says that it could not
/// look.
#[test]
fn undo_names_the_signers_in_included_files_and_does_not_go_by_them() {
    let machine = &Machine::new();
    let home = Home::new(machine);
    let start = format!("{NAME}[gpg]\n\tformat = openpgp\n{INCLUDE}");
    let named = home.work.to_str().unwrap();
    let check = |change: &dyn Fn(), says: &[&str]| {
        fs::write(&home.global, &start).unwrap();
        fs::write(&home.work, "[user]\n\tsigningkey = A\n\tsigningkey = B\n").unwrap();
        succeeded(&run(home.machine, &[]));
        change();
        let said = succeeded(&run(home.machine, &["--undo"]));
        assert_eq!(fs::read_to_string(&home.global).unwrap(), start, "{said}");
        for part in says {
            assert!(said.contains(part), "{part}: {said}");
        }
        said
    };
    let write = |contents: &str| fs::write(&home.work, contents).unwrap();
    let key = format!("user.signingkey in {named}");
    let now = "now has gpg.format \"openpgp\" and commit.gpgsign unset";
    for (contents, says) in [
        // Untouched, reordered, and one of two removed.
        ("[user]\n\tsigningkey = A\n\tsigningkey = B\n", &key[..]),
        ("[user]\n\tsigningkey = B\n\tsigningkey = A\n", &key),
        ("[user]\n\tsigningkey = B\n", &key),
        ("[gpg]\n\tformat = ssh\n", "gpg.format in "),
        (
            "[gpg]\n\tformat = openpgp\n[gpg \"ssh\"]\n\tprogram = /opt/bin/my-signer\n",
            "gpg.ssh.program in ",
        ),
        ("[commit]\n\tgpgsign\n", "commit.gpgsign in "),
    ] {
        check(&|| write(contents), &[says, named, now]);
    }
    // Without a signer there is nothing to say.
    let said = check(&|| write(NAME), &[]);
    assert!(!said.contains(named), "{said}");

    // What cannot be looked at: a path git cannot expand hides nothing beside it.
    let nowhere = "[user]\n\tsigningkey = A\n[include]\n\tpath = ~no-such-user/x\n";
    let unread = format!("Could not look at {named}");
    check(&|| write(nowhere), &[&key, "Could not look at what "]);
    check(&|| write("[not a section\n"), &[&unread]);
    let directory = || {
        fs::remove_file(&home.work).unwrap();
        fs::create_dir(&home.work).unwrap();
    };
    check(&directory, &[&unread]);
    fs::remove_dir(&home.work).unwrap();
    let many = || {
        for n in 0..120 {
            let name = |n: usize| match n {
                0 => "work.inc".to_owned(),
                n => format!("n{n}"),
            };
            let next = format!("[include]\n\tpath = {}\n", name(n + 1));
            fs::write(home.work.with_file_name(name(n)), next).unwrap();
        }
    };
    check(&many, &["more than 100 files"]);

    // Commits there by the settings that went are unsigned, and the way back is as said.
    let signer = format!(
        "[user]\n\tsigningkey = WORKKEY\n[gpg \"ssh\"]\n\tprogram = {}\n",
        home.signer.display()
    );
    let said = check(&|| write(&signer), &[]);
    home.assert_signed(&home.repo(), None, &said);
    for (name, value) in [("commit.gpgsign", "true"), ("gpg.format", "ssh")] {
        let command = format!("git config --file '{named}' {name} {value}");
        assert!(said.contains(&command), "{said}");
        home.machine
            .git_ok(&["config", "--file", named, name, value]);
    }
    home.assert_signed(&home.repo(), Some("WORKKEY"), &said);
}

/// An included value that git runs with but cannot make sense of does not stop an undo.
#[test]
fn undo_does_its_work_where_git_cannot_say_what_it_goes_by() {
    let machine = &Machine::new();
    let global = file(machine, "--global");
    let start = format!("{NAME}[include]\n\tpath = more\n");
    fs::write(&global, &start).unwrap();
    succeeded(&run(machine, &[]));
    let included = machine.root.path().join("home/more");
    fs::write(included, "[commit]\n\tgpgsign = banana\n").unwrap();
    let said = succeeded(&run(machine, &["--undo"]));
    assert_eq!(fs::read_to_string(&global).unwrap(), start, "{said}");
    assert!(said.contains("Could not check what git goes by"), "{said}");
}

/// A global setup and a repository's own, undone in either order, also where each file
/// includes the other.
#[test]
fn two_setups_are_undone_in_either_order() {
    let machine = &Machine::new();
    let global = file(machine, "--global");
    let local = file(machine, "--local");
    let start = fs::read_to_string(&local).unwrap();
    let own = "[user]\n\tsigningkey = ABCDEF\n[gpg]\n\tformat = openpgp\n";
    // Under conditions that do not hold here, as git refuses a cycle.
    let include = |condition: &str, path: &Path| {
        let path = path.display();
        format!("[includeIf \"{condition}\"]\n\tpath = {path}\n")
    };
    for (more_global, more_local) in [
        (String::new(), String::new()),
        (
            include("gitdir:~/work/", &local),
            include("onbranch:release/", &global),
        ),
    ] {
        let before = [
            format!("{NAME}{own}{more_global}"),
            format!("{start}{own}{more_local}"),
        ];
        for undos in [
            [&["--undo"][..], &["--local", "--undo"]],
            [&["--local", "--undo"], &["--undo"]],
        ] {
            fs::write(&global, &before[0]).unwrap();
            fs::write(&local, &before[1]).unwrap();
            succeeded(&run(machine, &[]));
            succeeded(&run(machine, &["--local"]));
            for undo in undos {
                succeeded(&run(machine, undo));
            }
            let after = [&global, &local].map(|config| fs::read_to_string(config).unwrap());
            assert_eq!(after, before, "{undos:?}");
        }
    }
}

/// What a development version recorded beside the settings, as digests, goes too. It did
/// not record a program for other formats, so one that is there counts as set since.
#[test]
fn a_setup_by_a_development_version_is_undone() {
    const RECORDED: &str = "[user]\n\tname = someone\n[gpg]\n\tformat = ssh\n\
        [commit]\n\tgpgsign = true\n[gpg \"ssh\"]\n\tprogram = /opt/bin/warden\n\
        [warden \"signers\"]\n\tbefore = WL8qkmoCVzQiPxZN0gYzXw\n\
        [warden \"gpg.format\"]\n\twrote = ssh\n\
        [warden \"commit.gpgsign\"]\n\twrote = true\n\
        [warden \"gpg.ssh.program\"]\n\twrote = /opt/bin/warden\n\tfinished = true\n";
    let machine = &Machine::new();
    let global = file(machine, "--global");
    fs::write(&global, RECORDED).unwrap();
    let said = succeeded(&run(machine, &["--undo"]));
    assert_eq!(all_in(machine, &global), ["user.name=someone"], "{said}");

    // Nor did 0.27, or anything else.
    for contents in [RECORDED, OLDER] {
        fs::write(&global, contents).unwrap();
        append(&global, "[gpg]\n\tprogram = /opt/bin/gpg2\n");
        let said = succeeded(&run(machine, &["--undo"]));
        let mut left = all_in(machine, &global);
        left.retain(|line| !line.starts_with("user."));
        let kept = [
            "commit.gpgsign",
            "gpg.format=ssh",
            "gpg.program=/opt/bin/gpg2",
        ];
        assert_eq!(left, kept, "{said}");
        assert!(said.contains("for the signer in gpg.program,"), "{said}");
    }
}

/// A condition is any text, also where git runs in a locale in which it is none.
#[test]
fn a_condition_that_is_not_valid_utf_8_is_followed() {
    let machine = &Machine::new();
    let home = Home::new(machine);
    let include = b"[includeIf \"gitdir:~/w\xffrk/\"]\n\tpath = work.inc\n";
    fs::write(&home.global, include).unwrap();
    fs::write(&home.work, "[user]\n\tsigningkey = WORKKEY\n").unwrap();
    succeeded(&run(home.machine, &[]));
    let said = succeeded(&run(home.machine, &["--undo"]));
    assert!(said.contains(home.work.to_str().unwrap()), "{said}");
}
