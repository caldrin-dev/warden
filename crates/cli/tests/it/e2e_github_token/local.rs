//! `warden setup github --local`: one repository's configuration and nothing else, how
//! it is undone, and what `warden doctor` says of it.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Output;

use super::{Machine, offline, setup, text};

pub(super) const HELPER: &str = "credential.https://github.com.helper";
pub(super) const USE_HTTP_PATH: &str = "credential.https://github.com.useHttpPath";
pub(super) const GLOBAL: &str = "[user]\n\tname = someone\n[credential]\n\thelper = store\n";

/// Runs `warden setup github` with `extra` in `dir` of `machine`.
pub(super) fn run_in(machine: &Machine, dir: &Path, extra: &[&str]) -> Output {
    machine
        .warden()
        .args(["setup", "github"])
        .args(extra)
        .current_dir(dir)
        .output()
        .unwrap()
}

pub(super) fn repo(machine: &Machine) -> PathBuf {
    machine.root.path().join("repo")
}

pub(super) fn succeeded(out: &Output) -> String {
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
pub(super) fn prepare(machine: &Machine) {
    git(machine, &["init", "-q"]);
    fs::write(machine.home().join("gitconfig"), GLOBAL).unwrap();
}

/// The values of `key` in the repository's own configuration.
fn local(machine: &Machine, key: &str) -> Vec<String> {
    let out = machine.git(&["config", "--local", "--get-all", key], "");
    text(&out.stdout).lines().map(ToOwned::to_owned).collect()
}

pub(super) fn helper() -> String {
    let exe = fs::canonicalize(env!("CARGO_BIN_EXE_warden")).unwrap();
    format!("!'{}' git-credential", exe.display())
}

/// Every file below `dir` with its contents, but for `except`.
pub(super) fn files(dir: &Path, except: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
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
fn undo_puts_the_repositorys_own_use_http_path_back() {
    for own in ["false", "true"] {
        let machine = offline();
        prepare(&machine);
        git(&machine, &["config", "--local", USE_HTTP_PATH, own]);
        let said = succeeded(&run_in(&machine, &repo(&machine), &["--local"]));
        assert!(said.contains(&format!("it was {own}")), "{said}");
        assert_eq!(local(&machine, USE_HTTP_PATH), [own, "true"]);
        // Again: warden's own value is not taken for the repository's.
        succeeded(&run_in(&machine, &repo(&machine), &["--local"]));
        assert_eq!(local(&machine, USE_HTTP_PATH), [own, "true"]);

        let said = succeeded(&run_in(&machine, &repo(&machine), &["--local", "--undo"]));
        assert!(said.contains(&format!("= {own}")), "{said}");
        assert_eq!(local(&machine, USE_HTTP_PATH), [own]);
        assert_eq!(local(&machine, HELPER), Vec::<String>::new());
    }
}

#[test]
fn a_global_setup_says_which_use_http_path_it_replaces() {
    let machine = offline();
    let own = format!("{GLOBAL}[credential \"https://github.com\"]\n\tuseHttpPath = no\n");
    fs::write(machine.home().join("gitconfig"), own).unwrap();
    let said = succeeded(&run_in(&machine, &repo(&machine), &[]));
    assert!(said.contains("it was false"), "{said}");
    let kept = machine.git(&["config", "--global", "--get-all", USE_HTTP_PATH], "");
    assert_eq!(text(&kept.stdout), "no\ntrue\n");
}

/// Git itself reads a value only for the host it is asked about.
#[tokio::test(flavor = "multi_thread")]
async fn a_value_that_is_not_a_boolean_counts_only_for_github() {
    let s = setup().await;
    let machine = &s.machine;
    prepare(machine);
    let config = repo(machine).join(".git/config");
    append(
        &config,
        "[credential \"https://git.example.com\"]\n\tuseHttpPath = banana\n",
    );
    succeeded(&run_in(machine, &repo(machine), &["--local"]));
    let said = doctor(machine);
    assert!(
        said.contains("Git takes GitHub tokens from warden"),
        "{said}"
    );

    append(
        &config,
        "[credential \"https://*.com\"]\n\tuseHttpPath = banana\n",
    );
    let out = run_in(machine, &repo(machine), &["--local"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(text_of(&out).contains("not checked"), "{}", text_of(&out));
    let said = doctor(machine);
    assert!(
        said.contains("git could not read its configuration"),
        "{said}"
    );
}

#[test]
fn a_global_setup_changes_nothing_when_it_cannot_read_use_http_path() {
    let machine = offline();
    let own = format!("{GLOBAL}[credential \"https://github.com\"]\n\tuseHttpPath = banana\n");
    fs::write(machine.home().join("gitconfig"), own).unwrap();
    let nowhere = Path::new("/nowhere");
    let before = files(machine.root.path(), nowhere);
    let out = run_in(&machine, &repo(&machine), &[]);
    assert_eq!(out.status.code(), Some(1));
    assert!(
        text_of(&out).contains("nothing was changed"),
        "{}",
        text_of(&out)
    );
    assert_eq!(files(machine.root.path(), nowhere), before);
}

/// Adds `text` at the end of `file`.
fn append(file: &Path, text: &str) {
    let mut contents = fs::read_to_string(file).unwrap_or_default();
    contents.push_str(text);
    fs::write(file, contents).unwrap();
}

const STORE: &str = "[credential]\n\thelper = store\n";

/// Settings that win over warden's when git reads them later, in `.git/config` or in a file
/// that one includes.
const LATER: [&str; 5] = [
    STORE,
    "[include]\n\tpath = more\n",
    "[credential]\n\tuseHttpPath = false\n",
    "[credential \"https://github.com/example-owner\"]\n\tuseHttpPath = false\n",
    "[credential \"https://GITHUB.com\"]\n\tuseHttpPath = false\n",
];

#[tokio::test(flavor = "multi_thread")]
async fn a_setting_later_in_the_file_is_kept_and_wardens_moved_after_it() {
    let s = setup().await;
    let machine = &s.machine;
    prepare(machine);
    fs::write(repo(machine).join(".git/more"), STORE).unwrap();
    let config = repo(machine).join(".git/config");
    for later in LATER {
        succeeded(&run_in(machine, &repo(machine), &["--local"]));
        append(&config, later);
        let said = doctor(machine);
        assert!(
            said.contains("Run `warden setup github --local`"),
            "{later}: {said}"
        );
        assert!(!said.contains("Remove "), "{later}: {said}");

        let said = succeeded(&run_in(machine, &repo(machine), &["--local"]));
        assert!(said.contains("moved to the end"), "{later}: {said}");
        let kept = fs::read_to_string(&config).unwrap();
        assert!(kept.contains(later), "{later}: {kept}");
        let said = doctor(machine);
        assert!(
            said.contains("Git takes GitHub tokens from warden"),
            "{later}: {said}"
        );
    }
    // What was moved is still all there is to undo.
    succeeded(&run_in(machine, &repo(machine), &["--local", "--undo"]));
    assert_eq!(local(machine, HELPER), Vec::<String>::new());
    assert_eq!(local(machine, USE_HTTP_PATH), Vec::<String>::new());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_setting_of_the_worktree_is_named_by_setup_and_doctor() {
    let s = setup().await;
    let machine = &s.machine;
    prepare(machine);
    git(machine, &["config", "extensions.worktreeConfig", "true"]);
    let file = repo(machine).join(".git/config.worktree");
    for (later, others) in [(STORE, true), (LATER[3], false), (LATER[4], false)] {
        fs::write(&file, later).unwrap();
        let out = run_in(machine, &repo(machine), &["--local"]);
        assert_eq!(out.status.code(), Some(1), "{later}");
        for said in [text_of(&out), doctor(machine)] {
            assert!(said.contains("config.worktree"), "{said}");
            assert!(said.contains("Remove credential."), "{said}");
            assert_eq!(said.contains("other hosts"), others, "{said}");
            assert!(!said.contains("Run `warden setup github"), "{said}");
        }
        // A setup of the global configuration has nothing to do with it.
        succeeded(&run_in(machine, &repo(machine), &[]));
    }
}

pub(super) fn text_of(out: &Output) -> String {
    text(&out.stderr)
}

#[test]
fn a_global_setup_moves_its_settings_after_a_generic_helper() {
    let machine = offline();
    prepare(&machine);
    succeeded(&run_in(&machine, &repo(&machine), &[]));
    let config = machine.home().join("gitconfig");
    append(&config, STORE);
    succeeded(&run_in(&machine, &repo(&machine), &[]));
    let moved = fs::read_to_string(&config).unwrap();
    assert!(moved.contains(STORE), "{moved}");
    assert!(moved.find(STORE) < moved.find("git-credential"), "{moved}");
}

#[test]
fn a_section_that_cannot_move_has_the_other_entry_moved_instead() {
    let machine = offline();
    let own = format!("[credential \"https://github.com\"]\n\tusername = someone\n{STORE}");
    let config = machine.home().join("gitconfig");
    fs::write(&config, own).unwrap();
    let out = run_in(&machine, &repo(&machine), &[]);
    assert_eq!(out.status.code(), Some(1));
    let said = text_of(&out);
    assert!(said.contains("Move credential.helper in "), "{said}");
    assert!(said.contains("gitconfig above"), "{said}");
    assert!(!said.contains("Remove"), "{said}");
    let kept = fs::read_to_string(&config).unwrap();
    assert!(kept.contains("username = someone"), "{kept}");
    assert!(kept.contains(STORE), "{kept}");
}

/// Puts a git first on `PATH` that refuses to write after `writes` writes, as if warden
/// had been killed there.
fn run_interrupted(machine: &Machine, extra: &[&str], writes: usize) {
    let shim = machine.root.path().join("shim");
    let count = shim.join("count");
    let git = shim.join("git");
    fs::create_dir(&shim).unwrap();
    let script = format!(
        "#!/bin/sh\nexport PATH='{}'\ncase \"$*\" in *--add*|*--replace-all*|*--unset-all*)\n\
         echo >> '{count}'\n[ \"$(wc -l < '{count}')\" -gt {writes} ] && exit 1 ;;\nesac\n\
         exec git \"$@\"\n",
        machine.path_var(),
        count = count.display(),
    );
    fs::write(&git, script).unwrap();
    fs::set_permissions(&git, fs::Permissions::from_mode(0o755)).unwrap();
    let out = machine
        .warden()
        .args(["setup", "github", "--local"])
        .args(extra)
        .current_dir(repo(machine))
        .env("PATH", format!("{}:{}", shim.display(), machine.path_var()))
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{extra:?} after {writes}");
}

#[test]
fn an_interrupted_setup_or_undo_never_costs_the_repository_its_own_value() {
    for (extra, writes) in [(&[][..], 1), (&[][..], 2), (&["--undo"][..], 1)] {
        let machine = offline();
        prepare(&machine);
        git(&machine, &["config", "--local", USE_HTTP_PATH, "true"]);
        if !extra.is_empty() {
            succeeded(&run_in(&machine, &repo(&machine), &["--local"]));
        }
        run_interrupted(&machine, extra, writes);
        // Undone at once, or after another setup: at most one more `true` stays.
        for again in [
            &["--local", "--undo"][..],
            &["--local"],
            &["--local", "--undo"],
        ] {
            succeeded(&run_in(&machine, &repo(&machine), again));
            let left = local(&machine, USE_HTTP_PATH);
            let most = if again.len() == 1 { 3 } else { 2 };
            assert!(
                (1..=most).contains(&left.len()),
                "{extra:?} after {writes}, then {again:?}: {left:?}"
            );
        }
        assert!(!local(&machine, HELPER).contains(&helper()));
        // What may be warden's is said.
        let said = succeeded(&run_in(&machine, &repo(&machine), &["--local", "--undo"]));
        assert!(said.contains(&format!("{USE_HTTP_PATH} = true")), "{said}");
        let empty = said.contains(&format!("an empty {HELPER}"));
        assert_eq!(empty, writes == 2, "{said}");
    }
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
