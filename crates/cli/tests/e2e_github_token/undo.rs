//! `warden setup github --undo`: what it takes out of git's global configuration and
//! `~/.local/bin`, what it puts back, and what it leaves.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use super::local::{
    GLOBAL, HELPER, USE_HTTP_PATH, files, helper, prepare, repo, run_in, succeeded, text_of,
};
use super::{Machine, offline, text};

fn global(machine: &Machine, key: &str) -> Vec<String> {
    let out = machine.git(&["config", "--global", "--get-all", key], "");
    text(&out.stdout).lines().map(ToOwned::to_owned).collect()
}

fn wrapper(machine: &Machine) -> PathBuf {
    machine.home().join(".local/bin/gh")
}

#[test]
fn undo_puts_the_global_configuration_and_gh_back() {
    let own = "[credential \"https://github.com\"]\n\thelper = cache\n\tuseHttpPath = false\n";
    for own in ["", own] {
        let machine = offline();
        prepare(&machine);
        let config = machine.home().join("gitconfig");
        fs::write(&config, format!("{GLOBAL}{own}")).unwrap();
        fs::create_dir_all(machine.home().join(".local/bin")).unwrap();
        // Git may write a section's lines back in another order, which changes nothing.
        let state = || {
            let written = fs::read_to_string(&config).unwrap();
            let mut lines: Vec<String> = written.lines().map(ToOwned::to_owned).collect();
            lines.sort();
            (lines, files(machine.root.path(), &config))
        };
        let before = state();

        for _ in 0..2 {
            succeeded(&run_in(&machine, &repo(&machine), &[]));
            assert_eq!(global(&machine, HELPER).last(), Some(&helper()));
            assert!(wrapper(&machine).exists());
        }
        let said = succeeded(&run_in(&machine, &repo(&machine), &["--undo"]));
        assert!(said.contains(wrapper(&machine).to_str().unwrap()), "{said}");
        assert_eq!(state(), before);

        let said = succeeded(&run_in(&machine, &repo(&machine), &["--undo"]));
        assert!(said.contains("nothing to undo"), "{said}");
        assert_eq!(state(), before);
    }
}

/// A repository's own setup is for `--local --undo`.
#[test]
fn undo_leaves_the_repositorys_setup() {
    let machine = offline();
    prepare(&machine);
    succeeded(&run_in(&machine, &repo(&machine), &["--local"]));
    let config = repo(&machine).join(".git/config");
    let before = fs::read_to_string(&config).unwrap();
    succeeded(&run_in(&machine, &repo(&machine), &["--undo"]));
    assert_eq!(fs::read_to_string(&config).unwrap(), before);
}

#[test]
fn undo_leaves_what_was_changed_since_and_a_gh_that_is_not_wardens() {
    let machine = offline();
    prepare(&machine);
    succeeded(&run_in(&machine, &repo(&machine), &[]));
    machine.git(&["config", "--global", "--add", HELPER, "store"], "");
    machine.git(&["config", "--global", "--add", USE_HTTP_PATH, "false"], "");
    let script = fs::read_to_string(wrapper(&machine)).unwrap();
    let edited = script.replace("export GH_TOKEN", "export GH_TOKEN GH_PAGER=cat");
    assert_ne!(edited, script);
    fs::write(wrapper(&machine), &edited).unwrap();

    let said = succeeded(&run_in(&machine, &repo(&machine), &["--undo"]));
    assert_eq!(global(&machine, HELPER), ["store"]);
    assert_eq!(global(&machine, USE_HTTP_PATH), ["false"]);
    assert_eq!(fs::read_to_string(wrapper(&machine)).unwrap(), edited);
    assert!(said.contains("changed since"), "{said}");

    let foreign = "#!/bin/sh\necho mine\n";
    fs::write(wrapper(&machine), foreign).unwrap();
    let said = succeeded(&run_in(&machine, &repo(&machine), &["--undo"]));
    assert!(said.contains("nothing to undo"), "{said}");
    assert_eq!(fs::read_to_string(wrapper(&machine)).unwrap(), foreign);
}

/// Older versions dropped the helpers they found, and their wrapper did not pass on
/// `gh`'s arguments.
#[test]
fn undo_takes_an_older_versions_setup() {
    let machine = offline();
    prepare(&machine);
    succeeded(&run_in(&machine, &repo(&machine), &[]));
    let script = fs::read_to_string(wrapper(&machine)).unwrap();
    let older = script.replace(" --gh-args -- \"$@\"", "");
    assert_ne!(older, script);
    fs::write(wrapper(&machine), older).unwrap();
    let config = machine.home().join("gitconfig");
    let section = "[credential \"https://github.com\"]\n\thelper = \n\
                   \thelper = !'/opt/warden-0.11.0/warden' git-credential\n\tuseHttpPath = true\n";
    fs::write(&config, format!("{GLOBAL}{section}")).unwrap();

    let said = succeeded(&run_in(&machine, &repo(&machine), &["--undo"]));
    let note = said.lines().find(|line| line.contains("not recorded"));
    let note = note.unwrap_or_else(|| panic!("{said}"));
    // Someone's own `true` looks the same as warden's, so it may be gone too.
    for key in [HELPER, USE_HTTP_PATH] {
        assert!(note.contains(key), "{said}");
    }
    assert_eq!(fs::read_to_string(&config).unwrap(), GLOBAL);
    assert!(!wrapper(&machine).exists());

    let said = succeeded(&run_in(&machine, &repo(&machine), &["--undo"]));
    assert!(said.contains("no such file"), "{said}");
    assert!(!said.contains("not a wrapper"), "{said}");
}

/// Git reads both `~/.gitconfig` and the file in `$XDG_CONFIG_HOME`, but `git config
/// --global` changes only the first where there is one.
#[test]
fn undo_names_the_other_global_file_that_still_holds_wardens_helper() {
    let machine = offline();
    prepare(&machine);
    let run = |extra: &[&str]| {
        let mut cmd = machine.warden();
        cmd.args(["setup", "github"]).args(extra);
        succeeded(&cmd.env_remove("GIT_CONFIG_GLOBAL").output().unwrap())
    };
    let other = machine.root.path().join("config/git/config");
    fs::create_dir_all(other.parent().unwrap()).unwrap();
    fs::write(&other, GLOBAL).unwrap();
    run(&[]);
    let written = fs::read_to_string(&other).unwrap();
    assert!(written.contains("git-credential"), "{written}");
    fs::write(machine.home().join(".gitconfig"), GLOBAL).unwrap();
    let place = format!("{HELPER} in {}", other.display());
    for _ in 0..2 {
        let said = run(&["--undo"]);
        assert!(said.contains(&place), "{said}");
        // The wrapper's line may still say so of itself.
        assert!(!said.contains("helper: nothing to undo"), "{said}");
        run(&[]);
    }
    assert_eq!(fs::read_to_string(&other).unwrap(), written);

    run(&["--undo"]);
    fs::remove_file(machine.home().join(".gitconfig")).unwrap();
    let said = run(&["--undo"]);
    assert!(!said.contains(&place), "{said}");
}

/// Git takes a configuration that it may not read for one that is not there.
#[test]
fn undo_refuses_a_configuration_it_cannot_read() {
    let machine = offline();
    prepare(&machine);
    for (extra, config) in [
        (&["--undo"][..], machine.home().join("gitconfig")),
        (&["--local", "--undo"], repo(&machine).join(".git/config")),
    ] {
        succeeded(&run_in(
            &machine,
            &repo(&machine),
            &extra[..extra.len() - 1],
        ));
        let before = files(machine.root.path(), Path::new("/nowhere"));
        let mode = |mode| fs::set_permissions(&config, fs::Permissions::from_mode(mode));
        mode(0o000).unwrap();
        let out = run_in(&machine, &repo(&machine), extra);
        mode(0o644).unwrap();
        let said = text_of(&out);
        assert_eq!(out.status.code(), Some(1), "{said}");
        assert!(said.contains("nothing was changed"), "{said}");
        assert_eq!(files(machine.root.path(), Path::new("/nowhere")), before);
    }
}

#[test]
fn undo_changes_nothing_when_it_cannot_read_use_http_path() {
    let machine = offline();
    prepare(&machine);
    succeeded(&run_in(&machine, &repo(&machine), &[]));
    machine.git(&["config", "--global", USE_HTTP_PATH, "banana"], "");
    let before = files(machine.root.path(), Path::new("/nowhere"));
    let out = run_in(&machine, &repo(&machine), &["--undo"]);
    assert_eq!(out.status.code(), Some(1));
    let said = text_of(&out);
    assert!(said.contains("nothing was changed"), "{said}");
    assert_eq!(files(machine.root.path(), Path::new("/nowhere")), before);
}
