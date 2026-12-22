//! `warden setup github --local`: one repository's configuration and nothing else, how
//! it is undone, and what `warden doctor` says of it.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Output;

use super::{Machine, offline, setup, text};

const HELPER: &str = "credential.https://github.com.helper";
const USE_HTTP_PATH: &str = "credential.https://github.com.useHttpPath";
const GLOBAL: &str = "[user]\n\tname = someone\n[credential]\n\thelper = store\n";

/// Runs `warden setup github` with `extra` in `dir` of `machine`.
fn run_in(machine: &Machine, dir: &Path, extra: &[&str]) -> Output {
    machine
        .warden()
        .args(["setup", "github"])
        .args(extra)
        .current_dir(dir)
        .output()
        .unwrap()
}

fn repo(machine: &Machine) -> PathBuf {
    machine.root.path().join("repo")
}

fn succeeded(out: &Output) -> String {
    assert_eq!(out.status.code(), Some(0), "{}", text(&out.stderr));
    text(&out.stdout)
}

/// Runs git with `args`, which must succeed.
fn git(machine: &Machine, args: &[&str]) -> String {
    let out = machine.git(args, "");
    assert!(out.status.success(), "git {args:?}: {}", text(&out.stderr));
    text(&out.stdout)
}

/// A machine with a repository, and a global configuration of its own.
fn prepare(machine: &Machine) {
    git(machine, &["init", "-q"]);
    fs::write(machine.home().join("gitconfig"), GLOBAL).unwrap();
}

/// The values of `key` in the repository's own configuration.
fn local(machine: &Machine, key: &str) -> Vec<String> {
    let out = machine.git(&["config", "--local", "--get-all", key], "");
    text(&out.stdout).lines().map(ToOwned::to_owned).collect()
}

fn helper() -> String {
    let exe = fs::canonicalize(env!("CARGO_BIN_EXE_warden")).unwrap();
    format!("!'{}' git-credential", exe.display())
}

/// Every file below `dir` with its contents, but for `except`.
fn files(dir: &Path, except: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let mut found = BTreeMap::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if path == except {
                continue;
            }
            if entry.file_type().unwrap().is_dir() {
                pending.push(path);
            } else {
                let contents = fs::read(&path).unwrap();
                found.insert(path, contents);
            }
        }
    }
    found
}

#[test]
fn only_the_repositorys_configuration_changes() {
    let machine = offline();
    prepare(&machine);
    let config = repo(&machine).join(".git/config");
    let before = files(machine.root.path(), &config);

    let said = succeeded(&run_in(&machine, &repo(&machine), &["--local"]));
    assert_eq!(local(&machine, HELPER), [String::new(), helper()]);
    assert_eq!(local(&machine, USE_HTTP_PATH), ["true"]);
    assert_eq!(files(machine.root.path(), &config), before);
    assert!(said.contains("only this repository"), "{said}");
    assert!(said.contains("warden github token"), "{said}");

    // Again: the same configuration.
    let once = fs::read_to_string(&config).unwrap();
    succeeded(&run_in(&machine, &repo(&machine), &["--local"]));
    assert_eq!(fs::read_to_string(&config).unwrap(), once);
}

#[test]
fn a_worktree_shares_the_repositorys_setup() {
    let machine = offline();
    prepare(&machine);
    git(
        &machine,
        &[
            "-c",
            "user.email=build-agent@example.com",
            "commit",
            "-q",
            "--allow-empty",
            "-m",
            "x",
        ],
    );
    git(&machine, &["worktree", "add", "-q", "../tree"]);
    let tree = machine.root.path().join("tree");
    succeeded(&run_in(&machine, &tree, &["--local"]));
    assert_eq!(local(&machine, HELPER), [String::new(), helper()]);
}

#[test]
fn undo_puts_the_repositorys_own_helpers_back() {
    let machine = offline();
    prepare(&machine);
    git(
        &machine,
        &["config", "--local", HELPER, "cache --timeout=60"],
    );
    let list = || git(&machine, &["config", "--local", "--list"]);
    let before = list();
    let config = repo(&machine).join(".git/config");
    let others = files(machine.root.path(), &config);

    succeeded(&run_in(&machine, &repo(&machine), &["--local"]));
    // The helper that was there is kept, before the empty value that drops it.
    assert_eq!(
        local(&machine, HELPER),
        ["cache --timeout=60".to_owned(), String::new(), helper()]
    );
    let said = succeeded(&run_in(&machine, &repo(&machine), &["--local", "--undo"]));
    assert!(said.contains("removed"), "{said}");
    assert_eq!(list(), before);
    assert_eq!(files(machine.root.path(), &config), others);

    // Nothing left to undo: nothing changes, and it says so.
    let undone = fs::read_to_string(&config).unwrap();
    let said = succeeded(&run_in(&machine, &repo(&machine), &["--local", "--undo"]));
    assert!(said.contains("nothing to undo"), "{said}");
    assert_eq!(fs::read_to_string(&config).unwrap(), undone);
}

#[test]
fn undo_leaves_settings_warden_did_not_write() {
    let machine = offline();
    prepare(&machine);
    git(&machine, &["config", "--local", HELPER, "store"]);
    git(&machine, &["config", "--local", USE_HTTP_PATH, "true"]);
    let said = succeeded(&run_in(&machine, &repo(&machine), &["--local", "--undo"]));
    assert!(said.contains("nothing to undo"), "{said}");
    assert_eq!(local(&machine, HELPER), ["store"]);
    assert_eq!(local(&machine, USE_HTTP_PATH), ["true"]);
}

#[test]
fn a_setup_from_an_older_version_or_by_hand_is_replaced() {
    for old in [
        "!'/opt/homebrew/Cellar/warden/0.11.0/bin/warden' git-credential",
        "!/opt/homebrew/Cellar/warden/0.11.0/bin/warden git-credential",
    ] {
        let machine = offline();
        prepare(&machine);
        for value in ["", old] {
            git(&machine, &["config", "--local", "--add", HELPER, value]);
        }
        succeeded(&run_in(&machine, &repo(&machine), &["--local"]));
        assert_eq!(local(&machine, HELPER), [String::new(), helper()], "{old}");
    }
}

#[test]
fn outside_a_repository_nothing_is_written() {
    let machine = offline();
    fs::write(machine.home().join("gitconfig"), GLOBAL).unwrap();
    let nowhere = Path::new("/nowhere");
    let before = files(machine.root.path(), nowhere);
    for extra in [&["--local"][..], &["--local", "--undo"][..]] {
        let out = run_in(&machine, &repo(&machine), extra);
        assert_eq!(out.status.code(), Some(1), "{}", text(&out.stderr));
        let said = text(&out.stderr);
        assert!(said.contains("not in a git repository"), "{said}");
    }
    assert_eq!(files(machine.root.path(), nowhere), before);
}

#[test]
fn undo_is_for_a_repository_only() {
    let machine = offline();
    prepare(&machine);
    let nowhere = Path::new("/nowhere");
    let before = files(machine.root.path(), nowhere);
    let out = run_in(&machine, &repo(&machine), &["--undo"]);
    assert_eq!(out.status.code(), Some(64), "{}", text(&out.stderr));
    assert!(text(&out.stderr).contains("--local"));
    assert_eq!(files(machine.root.path(), nowhere), before);
}

/// What `warden doctor` prints in the repository.
fn doctor(machine: &Machine) -> String {
    text(&machine.warden().arg("doctor").output().unwrap().stdout)
}

#[tokio::test(flavor = "multi_thread")]
async fn doctor_reads_a_local_setup_as_one() {
    let s = setup().await;
    prepare(&s.machine);
    let before = doctor(&s.machine);
    assert!(
        before.contains("does not take GitHub credentials from warden"),
        "{before}"
    );
    assert!(before.contains("setup github --local"), "{before}");

    succeeded(&run_in(&s.machine, &repo(&s.machine), &["--local"]));
    let said = doctor(&s.machine);
    assert!(
        said.contains("Git takes GitHub tokens from warden"),
        "{said}"
    );
    assert!(said.contains("this repository only"), "{said}");
    assert!(!said.contains("Run `warden setup github"), "{said}");

    // What breaks it is fixed in the repository, not in the global configuration.
    git(&s.machine, &["config", "--local", USE_HTTP_PATH, "false"]);
    let said = doctor(&s.machine);
    assert!(said.contains("Run `warden setup github --local`"), "{said}");
}
