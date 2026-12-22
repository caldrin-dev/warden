//! `warden setup git` and then `--undo`, with real commits after it: with nothing changed in
//! between, everyone signs, or does not, as before setup; and a signer chosen since goes on
//! signing.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::undo::{all_in, append, file, run, succeeded, with_grant};
use super::{Machine, text};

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
        machine.git_ok(&["init", "-q", new.repo().to_str().unwrap()]);
        new
    }

    /// The repository that `~/work.inc` is for.
    fn repo(&self) -> PathBuf {
        self.work.with_file_name("work/repo")
    }

    /// The signature of a commit made in `repo`, empty if it has none.
    fn signature(&self, repo: &Path) -> String {
        let mut cmd = Command::new("git");
        self.machine.env(&mut cmd);
        let path = std::env::var("PATH").unwrap();
        let bin = self.signer.parent().unwrap().display();
        let out = cmd
            .env("PATH", format!("{bin}:{path}"))
            .current_dir(repo)
            .args(["commit", "-q", "--allow-empty", "-m", "x"])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", text(&out.stderr));
        let repo = repo.to_str().unwrap();
        let commit = self
            .machine
            .git_ok(&["-C", repo, "cat-file", "commit", "HEAD"]);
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

    fn ssh_signer(&self) -> String {
        format!(
            "[gpg \"ssh\"]\n\tprogram = {}\n[user]\n\tsigningkey = WORKKEY\n",
            self.signer.display()
        )
    }
}

/// (what is there, who signs in a repository, who signs in `~/work`): signers from before
/// warden, none of which relies on it.
#[tokio::test(flavor = "multi_thread")]
async fn setup_and_undo_leave_signers_from_before_as_they_were() {
    let s = with_grant().await;
    let home = Home::new(&s.machine);
    let on = "[commit]\n\tgpgsign = true\n";
    let format = "[gpg]\n\tformat = ssh\n";
    let work_key = "[user]\n\tsigningkey = WORKKEY\n";
    let program = format!("[gpg]\n\tprogram = {}\n", home.signer.display());
    for (own, work, here, there) in [
        (
            format!("[user]\n\tsigningkey = HOMEKEY\n{on}"),
            work_key.to_owned(),
            Some("HOMEKEY"),
            Some("WORKKEY"),
        ),
        (
            NAME.to_owned(),
            format!("{work_key}{on}"),
            None,
            Some("WORKKEY"),
        ),
        (
            NAME.to_owned(),
            format!("{format}{on}{}", home.ssh_signer()),
            None,
            Some("WORKKEY"),
        ),
        (NAME.to_owned(), program, None, None),
    ] {
        for times in [1, 2] {
            fs::write(&home.global, format!("{own}{INCLUDE}")).unwrap();
            fs::write(&home.work, &work).unwrap();
            let before = [&home.global, &home.work].map(|config| all_in(home.machine, config));
            for _ in 0..times {
                succeeded(&run(home.machine, &[]));
            }
            let said = succeeded(&run(home.machine, &["--undo"]));
            let after = [&home.global, &home.work].map(|config| all_in(home.machine, config));
            assert_eq!(after, before, "{said}");
            assert!(!said.contains(": left as "), "{said}");
            assert!(!said.contains("may need it"), "{said}");
            home.assert_signed(&home.machine.repo(), here, &said);
            home.assert_signed(&home.repo(), there, &said);
        }
    }
}

/// When a signer is chosen, for one that relies on what warden wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Chosen {
    /// In a file that was included already.
    InAFile,
    /// By including a file that was there already.
    ByAnInclude,
    /// Between two setups.
    BetweenSetups,
}

#[tokio::test(flavor = "multi_thread")]
async fn a_signer_chosen_after_setup_goes_on_signing_after_undo() {
    let s = with_grant().await;
    let home = Home::new(&s.machine);
    let key = home.work.with_file_name("id");
    let made = Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key)
        .status();
    assert!(made.unwrap().success());
    let signer = home.signer.display();
    for (work, signed) in [
        (home.ssh_signer(), "WORKKEY"),
        (
            "[gpg]\n\tformat = openpgp\n[user]\n\tsigningkey = WORKKEY\n".to_owned(),
            "WORKKEY",
        ),
        (
            format!(
                "[gpg]\n\tformat = x509\n[gpg \"x509\"]\n\tprogram = {signer}\n[user]\n\
                 \tsigningkey = WORKKEY\n"
            ),
            "WORKKEY",
        ),
        // Signed by the real ssh-keygen.
        (
            format!("[user]\n\tsigningkey = {}\n", key.display()),
            "BEGIN SSH SIGNATURE",
        ),
    ] {
        for chosen in [Chosen::InAFile, Chosen::ByAnInclude, Chosen::BetweenSetups] {
            let context = format!("{chosen:?}: {work}");
            // Someone's own from before, of the same kind, does not hide it.
            fs::write(&home.work, "[user]\n\tsigningkey = OLDKEY\n").unwrap();
            fs::write(&home.global, format!("{NAME}{INCLUDE}")).unwrap();
            if chosen == Chosen::ByAnInclude {
                fs::write(&home.global, NAME).unwrap();
                fs::write(&home.work, &work).unwrap();
            }
            succeeded(&run(home.machine, &[]));
            match chosen {
                Chosen::ByAnInclude => append(&home.global, INCLUDE),
                Chosen::InAFile | Chosen::BetweenSetups => fs::write(&home.work, &work).unwrap(),
            }
            if chosen == Chosen::BetweenSetups {
                succeeded(&run(home.machine, &[]));
            }
            let said = succeeded(&run(home.machine, &["--undo"]));
            assert!(
                said.contains(home.work.to_str().unwrap()),
                "{context}{said}"
            );
            home.assert_signed(&home.repo(), Some(signed), &format!("{context}{said}"));
            // What is said of the rest is true: nothing signs elsewhere, so commits fail there,
            // until signing is turned off as undo says.
            assert!(!said.contains("Git still signs"), "{said}");
            let turn_off = "git config --global --replace-all commit.gpgsign false";
            assert!(said.lines().last().unwrap().contains(turn_off), "{said}");
            let args: Vec<&str> = turn_off.split(' ').skip(1).collect();
            home.machine.git_ok(&args);
            home.assert_signed(&home.machine.repo(), None, &said);
        }
    }
}

/// A file that git cannot read under some condition is nothing new to undo, and nor is one
/// that has too many files behind it, but undo says that it did not look.
#[tokio::test(flavor = "multi_thread")]
async fn what_could_not_be_looked_at_before_setup_either_is_no_reason_to_keep() {
    let s = with_grant().await;
    let home = Home::new(&s.machine);
    let own = format!("{NAME}{INCLUDE}");
    let check = |because: &str| {
        fs::write(&home.global, &own).unwrap();
        let before = all_in(home.machine, &home.global);
        succeeded(&run(home.machine, &[]));
        let said = succeeded(&run(home.machine, &["--undo"]));
        assert_eq!(all_in(home.machine, &home.global), before, "{said}");
        assert!(said.contains(because), "{said}");
        assert!(said.contains("Not looked at"), "{said}");
    };
    fs::write(&home.work, "[not a section\n").unwrap();
    check(home.work.to_str().unwrap());
    fs::write(&home.work, NAME).unwrap();
    fs::set_permissions(&home.work, fs::Permissions::from_mode(0o000)).unwrap();
    check(home.work.to_str().unwrap());
    fs::remove_file(&home.work).unwrap();
    for n in 0..120 {
        let name = |n: usize| match n {
            0 => "work.inc".to_owned(),
            n => format!("n{n}"),
        };
        let next = format!("[include]\n\tpath = {}\n", name(n + 1));
        fs::write(home.work.with_file_name(name(n)), next).unwrap();
    }
    check("more than 100 files");
}

/// The record is in a file that people share, so it holds nothing of what it is about.
#[tokio::test(flavor = "multi_thread")]
async fn the_record_of_signers_from_before_names_none() {
    let s = with_grant().await;
    let home = Home::new(&s.machine);
    fs::write(&home.global, format!("{NAME}{INCLUDE}")).unwrap();
    fs::write(&home.work, home.ssh_signer()).unwrap();
    succeeded(&run(home.machine, &[]));
    let written = fs::read_to_string(&home.global).unwrap();
    assert!(written.contains("[warden \"signers\"]"), "{written}");
    for part in ["WORKKEY", home.signer.to_str().unwrap()] {
        assert!(!written.contains(part), "{written}");
    }
}
