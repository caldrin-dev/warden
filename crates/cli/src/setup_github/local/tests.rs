//! What the setup of a repository does about entries of someone's own beside warden's, and what
//! `warden doctor` says of them.

use std::fs;
use std::path::PathBuf;

use anyhow::Result;
use tempfile::TempDir;
use warden_broker_proto::doctor::Status;

use crate::doctor::github::{check, setup_with};
use crate::fake_git::{self, Git, make_repository};
use crate::git_settings::{At, Scope};
use crate::setup_github::{HELPER_KEY, USE_HTTP_PATH_KEY, settings};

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

/// A repository on a machine whose global configuration names another helper.
struct Machine {
    root: TempDir,
    host: fake_git::Machine,
    warden: PathBuf,
}

impl Machine {
    fn new() -> Self {
        let root = TempDir::new().unwrap();
        let [repo, global, warden] =
            ["repo", "gitconfig", "warden"].map(|name| root.path().join(name));
        make_repository(&repo);
        fs::write(&global, format!("[user]\n\tname = someone\n{STORE}")).unwrap();
        fs::write(&warden, "").unwrap();
        let vars = [("HOME", root.path()), ("GIT_CONFIG_GLOBAL", &*global)];
        let host = fake_git::Machine::new(Git::Fake, &repo, &vars).with_warden(&warden);
        Self { root, host, warden }
    }

    fn at(&self, scope: Scope) -> At<'_> {
        At {
            on: &self.host,
            scope,
        }
    }

    fn git_file(&self, name: &str) -> PathBuf {
        self.root.path().join("repo/.git").join(name)
    }

    fn append(&self, text: &str) {
        let config = self.git_file("config");
        let contents = fs::read_to_string(&config).unwrap();
        fs::write(config, contents + text).unwrap();
    }

    fn warden(&self) -> &str {
        self.warden.to_str().unwrap()
    }

    /// Runs `warden setup github --local`, and gives back what it said.
    fn setup(&self) -> Result<String> {
        super::write(self.at(Scope::Local), self.warden(), None)?;
        Ok(self.host.said())
    }

    /// The values of `key` in the repository's own configuration.
    fn local(&self, key: &str) -> Vec<String> {
        let contents = fs::read_to_string(self.git_file("config")).unwrap();
        let name = key.rsplit('.').next().unwrap();
        let mut section = "";
        let mut values = Vec::new();
        for line in contents.lines() {
            if line.starts_with('[') {
                section = line;
            } else if section == "[credential \"https://github.com\"]"
                && let Some((set, value)) = line.trim().split_once('=')
                && set.trim().eq_ignore_ascii_case(name)
            {
                values.push(value.trim().to_owned());
            }
        }
        values
    }

    /// What doctor says of git, for an agent with a grant, and what it says to do.
    fn doctor(&self) -> String {
        let check = check(&setup_with(&self.host), Some(true), Some(Ok(true)));
        let action = check.action.unwrap_or_default();
        assert_eq!(check.status == Status::Pass, action.is_empty(), "{action}");
        format!("{}\n{action}", check.detail)
    }
}

/// Git itself reads a value only for the host it is asked about.
#[test]
fn a_value_that_is_not_a_boolean_counts_only_for_github() {
    let machine = Machine::new();
    machine.append("[credential \"https://git.example.com\"]\n\tuseHttpPath = banana\n");
    machine.setup().unwrap();
    let said = machine.doctor();
    assert!(
        said.contains("Git takes GitHub tokens from warden"),
        "{said}"
    );

    machine.append("[credential \"https://*.com\"]\n\tuseHttpPath = banana\n");
    let refused = format!("{:#}", machine.setup().unwrap_err());
    assert!(refused.contains("not checked"), "{refused}");
    let said = machine.doctor();
    assert!(
        said.contains("git could not read its configuration"),
        "{said}"
    );
}

#[test]
fn a_setting_later_in_the_file_is_kept_and_wardens_moved_after_it() {
    let machine = Machine::new();
    fs::write(machine.git_file("more"), STORE).unwrap();
    for later in LATER {
        machine.setup().unwrap();
        machine.append(later);
        let said = machine.doctor();
        assert!(
            said.contains("Run `warden setup github --local`"),
            "{later}: {said}"
        );
        assert!(!said.contains("Remove "), "{later}: {said}");

        let said = machine.setup().unwrap();
        assert!(said.contains("moved to the end"), "{later}: {said}");
        let kept = fs::read_to_string(machine.git_file("config")).unwrap();
        assert!(kept.contains(later), "{later}: {kept}");
        let said = machine.doctor();
        assert!(
            said.contains("Git takes GitHub tokens from warden"),
            "{later}: {said}"
        );
    }
    assert_ne!(machine.local(HELPER_KEY), Vec::<String>::new());
    assert_ne!(machine.local(USE_HTTP_PATH_KEY), Vec::<String>::new());
    // What was moved is still all there is to undo.
    settings::undo(machine.at(Scope::Local)).unwrap();
    assert_eq!(machine.local(HELPER_KEY), Vec::<String>::new());
    assert_eq!(machine.local(USE_HTTP_PATH_KEY), Vec::<String>::new());
}

#[test]
fn a_setting_of_the_worktree_is_named_by_setup_and_doctor() {
    let machine = Machine::new();
    machine.append("[extensions]\n\tworktreeConfig = true\n");
    for (later, others) in [(STORE, true), (LATER[3], false), (LATER[4], false)] {
        fs::write(machine.git_file("config.worktree"), later).unwrap();
        let refused = format!("{:#}", machine.setup().unwrap_err());
        for said in [refused, machine.doctor()] {
            assert!(said.contains("config.worktree"), "{said}");
            assert!(said.contains("Remove credential."), "{said}");
            assert_eq!(said.contains("other hosts"), others, "{said}");
            assert!(!said.contains("Run `warden setup github"), "{said}");
        }
        // A setup of the global configuration has nothing to do with it.
        let global = machine.at(Scope::Global);
        settings::write(global, machine.warden()).unwrap();
        settings::ensure_in_force(global).unwrap();
    }
}
