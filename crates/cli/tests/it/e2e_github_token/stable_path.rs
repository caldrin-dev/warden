//! The path `warden setup github` records, in a layout like Homebrew's: a versioned
//! directory, and a link to it from a `bin` directory, both writable by the group that
//! manages the packages. And what `warden doctor` says of a path that went stale.

use std::fs;
use std::os::unix::fs::{PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::thread;

use tempfile::TempDir;

use super::{Machine, offline, setup, text};

const HELPER: &str = "credential.https://github.com.helper";

struct Prefix {
    _dir: TempDir,
    /// `<prefix>/Cellar/warden/9.9.9/bin/warden`.
    versioned: PathBuf,
    /// `<prefix>/bin/warden`.
    link: PathBuf,
}

/// The built CLI installed as Homebrew would, in a private directory. So it makes no
/// difference whether the directories above, which are the machine's own, let the group in.
fn installed() -> Prefix {
    // Cargo creates this directory when it builds the test, not when a test runs from an
    // archive on another machine.
    fs::create_dir_all(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let base = fs::canonicalize(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let dir = tempfile::Builder::new()
        .prefix("prefix")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(base)
        .unwrap();
    let cellar = dir.path().join("Cellar");
    let versioned = cellar.join("warden/9.9.9/bin/warden");
    let bin = dir.path().join("bin");
    fs::create_dir_all(versioned.parent().unwrap()).unwrap();
    fs::create_dir(&bin).unwrap();
    // The system checks a program it has not run before, which takes long for one of this size.
    if fs::hard_link(env!("CARGO_BIN_EXE_warden"), &versioned).is_err() {
        fs::copy(env!("CARGO_BIN_EXE_warden"), &versioned).unwrap();
    }
    let link = bin.join("warden");
    symlink("../Cellar/warden/9.9.9/bin/warden", &link).unwrap();
    for shared in [&cellar, &bin] {
        fs::set_permissions(shared, fs::Permissions::from_mode(0o775)).unwrap();
    }
    Prefix {
        _dir: dir,
        versioned,
        link,
    }
}

/// `program` run in `machine` with `args`, and `link`'s directory last on `PATH`.
fn run(machine: &Machine, program: &Path, link: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(program);
    machine.env(&mut cmd);
    let bin = link.parent().unwrap();
    cmd.env("PATH", format!("{}:{}", machine.path_var(), bin.display()));
    cmd.args(args).output().unwrap()
}

fn recorded(machine: &Machine) -> Vec<String> {
    let out = machine.git(&["config", "--global", "--get-all", HELPER], "");
    text(&out.stdout).lines().map(ToOwned::to_owned).collect()
}

fn value(program: &Path) -> String {
    format!("!'{}' git-credential", program.display())
}

/// Nobody else can get to the link through the private directory, so its group cannot
/// repoint it. Started by the versioned path, setup finds the link on `PATH`.
#[test]
fn the_link_is_recorded_however_warden_was_started() {
    let prefix = installed();
    for program in [&prefix.link, &prefix.versioned] {
        let machine = offline();
        let out = run(&machine, program, &prefix.link, &["setup", "github"]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        assert_eq!(
            recorded(&machine),
            [String::new(), value(&prefix.link)],
            "started as {}",
            program.display()
        );
        let wrapper = fs::read_to_string(machine.home().join(".local/bin/gh")).unwrap();
        assert!(
            wrapper.contains(&format!("'{}' github token", prefix.link.display())),
            "{wrapper}"
        );
    }
}

fn set_global(machine: &Machine, program: &Path) {
    let config = format!(
        "[credential \"https://github.com\"]\n\thelper =\n\thelper = {}\n\tuseHttpPath = true\n",
        value(program)
    );
    fs::write(machine.home().join("gitconfig"), config).unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn doctor_reports_a_versioned_or_missing_path_and_setup_corrects_it() {
    let s = setup().await;
    let prefix = installed();
    let link = &prefix.link;
    let doctor = |machine: &Machine| text(&run(machine, link, link, &["doctor"]).stdout);
    let gone = prefix.versioned.to_str().unwrap().replace("9.9.9", "9.9.8");

    let reported = |machine: &Machine, program: &Path, says: &str| {
        set_global(machine, program);
        let said = doctor(machine);
        assert!(said.contains(says), "{said}");
        assert!(said.contains(program.to_str().unwrap()), "{said}");
        assert!(said.contains("Run `warden setup github`."), "{said}");
    };
    let check = |machine: &Machine, program: &Path, says: &str| {
        reported(machine, program, says);
        let out = run(machine, link, link, &["setup", "github"]);
        assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
        assert_eq!(recorded(machine), [String::new(), value(link)]);
        let said = doctor(machine);
        assert!(
            said.contains("Git takes GitHub tokens from warden"),
            "{said}"
        );
    };
    let other = Machine::new(&s.api, s.machine.key.clone());
    thread::scope(|threads| {
        threads.spawn(|| check(&other, &prefix.versioned, "versioned"));
        threads.spawn(|| check(&s.machine, Path::new(&gone), "no longer exists"));
    });

    // Both machines have the gh wrapper now, which names warden on its own.
    let stale_wrapper = |machine: &Machine| {
        let wrapper = machine.home().join(".local/bin/gh");
        let script = fs::read_to_string(&wrapper).unwrap();
        let stale = script.replace(link.to_str().unwrap(), &gone);
        fs::write(&wrapper, stale).unwrap();
        let said = doctor(machine);
        assert!(said.contains("no longer exists"), "{said}");
        assert!(said.contains(wrapper.to_str().unwrap()), "{said}");
    };
    thread::scope(|threads| {
        threads.spawn(|| reported(&other, Path::new(&gone), "no longer exists"));
        threads.spawn(|| stale_wrapper(&s.machine));
    });
}

#[tokio::test(flavor = "multi_thread")]
async fn doctor_reports_a_signing_program_that_is_gone() {
    let s = setup().await;
    let prefix = installed();
    let doctor_with = |scope: &str| {
        let gone = "/nowhere/Cellar/warden/0.0.1/bin/warden";
        let set = s
            .machine
            .git(&["config", scope, "gpg.ssh.program", gone], "");
        assert!(set.status.success(), "{}", text(&set.stderr));
        text(&run(&s.machine, &prefix.link, &prefix.link, &["doctor"]).stdout)
    };
    let said = doctor_with("--global");
    assert!(
        said.contains("0.0.1/bin/warden, which no longer exists"),
        "{said}"
    );
    assert!(said.contains("Run `warden setup git`."), "{said}");
    assert!(s.machine.git(&["init", "-q"], "").status.success());
    let said = doctor_with("--local");
    assert!(said.contains("Run `warden setup git --local`"), "{said}");
}
