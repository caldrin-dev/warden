use std::fs;
use std::path::Path;

use warden_broker_proto::doctor::Status;

use super::config::{Entry, Source, for_github, probe};
use super::{GithubSetup, Problem, Wrapper, check, setup_with, wrapper_problem};
use crate::client::CallError;
use crate::fake_git::{Git, Machine};

const THIS: &str = "/opt/bin/warden";
const OURS: &str = "!'/opt/bin/warden' git-credential";
const URL_KEY: &str = "credential.https://github.com.helper";
const PATH_KEY: &str = "credential.https://github.com.usehttppath";

fn helper(key: &str, value: &str) -> Entry {
    Entry {
        key: key.to_owned(),
        value: value.to_owned(),
        source: Source::Global,
        origin: "file:/home/a/.gitconfig".to_owned(),
    }
}

/// Helpers under the URL key, except `osxkeychain` and `store`, which are generic.
fn setup(list: &[&str]) -> GithubSetup {
    GithubSetup {
        helpers: list
            .iter()
            .map(|value| match *value {
                "osxkeychain" | "store" => helper("credential.helper", value),
                _ => helper(URL_KEY, value),
            })
            .collect(),
        this_program: Some(THIS.to_owned()),
        use_http_path_entries: vec![helper(PATH_KEY, "true")],
        ..GithubSetup::default()
    }
}

#[test]
fn a_repositorys_own_setup_is_said_and_corrected_there() {
    let mut local = setup(&["osxkeychain", "", OURS]);
    for own in &mut local.helpers[1..] {
        own.source = Source::Local;
    }
    let detail = |setup: &GithubSetup| {
        let result = check(&Ok(setup.clone()), Some(true), Some(Ok(true)));
        assert_eq!(result.status, Status::Pass, "{result:?}");
        result.detail
    };
    let said = detail(&local);
    assert!(said.contains("this repository only"), "{said}");
    assert!(said.contains("GH_TOKEN=$token gh"), "{said}");
    // The global wrapper gives gh its token.
    local.wrapper = true;
    assert!(!detail(&local).contains("GH_TOKEN"));

    let mut stale = local.clone();
    stale.use_http_path_entries.clear();
    let result = check(&Ok(stale), Some(true), Some(Ok(true)));
    assert_eq!(result.status, Status::Fail);
    assert!(result.action.unwrap().contains("setup github --local"));

    // Set up globally as well, it is not for this repository only.
    let mut both = setup(&["", OURS, "", OURS]);
    for own in &mut both.helpers[2..] {
        own.source = Source::Local;
    }
    assert!(!detail(&both).contains("only"));
}

/// The action of the failed check of `setup`.
fn action(setup: &GithubSetup) -> String {
    let result = check(&Ok(setup.clone()), Some(true), Some(Ok(true)));
    assert_eq!(result.status, Status::Fail, "{result:?}");
    result.action.unwrap()
}

#[test]
fn only_an_entry_setup_would_leave_in_force_is_to_be_removed() {
    // In the file that setup writes to, or in one it includes, wherever: setup puts its own
    // settings after it.
    let mut same_section = setup(&["", OURS]);
    same_section.helpers.push(helper(URL_KEY, "cache"));
    let mut included = same_section.clone();
    included.helpers[2].origin = "file:/home/a/work.gitconfig".to_owned();
    let mut emptied = setup(&["", OURS]);
    emptied.helpers.push(helper("credential.helper", ""));
    for fixable in [
        setup(&["store", OURS]),
        setup(&["", OURS, "store"]),
        same_section,
        included,
        emptied,
    ] {
        assert_eq!(action(&fixable), "Run `warden setup github`.");
    }
    // In git's environment, which it reads last.
    let environment = |key| {
        let mut setup = setup(&["", OURS]);
        setup.helpers.push(Entry {
            source: Source::Command,
            origin: "command line:".to_owned(),
            ..helper(key, "store")
        });
        action(&setup)
    };
    for (key, others) in [
        ("credential.helper", true),
        ("credential.https://*.com.helper", true),
        (URL_KEY, false),
    ] {
        let action = environment(key);
        assert!(
            action.starts_with(&format!("Remove {key} in git's environment")),
            "{action}"
        );
        assert!(!action.contains("store"), "{action}");
        assert_eq!(action.contains("other hosts"), others, "{action}");
    }
}

#[test]
fn a_helper_of_the_repository_after_the_global_warden_is_corrected_there() {
    let mut mixed = setup(&["", OURS, "store"]);
    mixed.helpers[2].source = Source::Local;
    assert_eq!(
        action(&mixed),
        "Run `warden setup github --local` in this repository."
    );
    mixed.helpers[2].source = Source::Worktree;
    assert!(action(&mixed).starts_with("Remove credential.helper"));
}

#[test]
fn a_use_http_path_that_setup_would_leave_in_force_is_named() {
    let entry = |value: &str, source, origin: &str| Entry {
        source,
        origin: origin.to_owned(),
        ..helper(PATH_KEY, value)
    };
    let with = |entries: &[Entry]| {
        let mut setup = setup(&["", OURS]);
        setup.use_http_path_entries = entries.to_vec();
        action(&setup)
    };
    let ours = entry("true", Source::Local, "file:.git/config");
    for origin in ["file:.git/config", "file:.git/more"] {
        let action = with(&[ours.clone(), entry("false", Source::Local, origin)]);
        assert!(
            action.starts_with("Run `warden setup github --local`"),
            "{action}"
        );
    }
    let action = with(&[
        ours,
        entry("false", Source::Worktree, "file:.git/config.worktree"),
    ]);
    assert!(
        action.starts_with(&format!("Remove {PATH_KEY} in .git/config.worktree")),
        "{action}"
    );
}

#[test]
fn a_versioned_path_fails_only_if_setup_would_correct_it() {
    let with = |fixable| {
        let mut setup = setup(&["", OURS]);
        let problem = Problem {
            detail: "/opt/warden-1.0.0/warden, a versioned path".to_owned(),
            fixable,
        };
        setup.problem = Some((problem, setup.helpers[1].clone()));
        check(&Ok(setup), Some(true), Some(Ok(true)))
    };
    assert_eq!(with(true).status, Status::Fail);
    let kept = with(false);
    assert_eq!(kept.status, Status::Pass);
    assert!(kept.detail.contains("after each upgrade"), "{kept:?}");
}

#[test]
fn a_wrapper_that_runs_a_missing_program_is_a_problem() {
    let dir = tempfile::tempdir().unwrap();
    let there = dir.path().join("there");
    fs::write(&there, b"").unwrap();
    let there = there.to_str().unwrap().to_owned();
    let gone = dir.path().join("gone").to_str().unwrap().to_owned();
    let of = |warden: &str, gh: &str| {
        wrapper_problem(&Wrapper {
            path: "/home/a/.local/bin/gh".into(),
            warden: Some(warden.to_owned()),
            gh: Some(gh.to_owned()),
        })
    };
    assert_eq!(of(&there, &there), None);
    for problem in [of(&gone, &there), of(&there, &gone)] {
        let problem = problem.expect("a problem");
        assert!(problem.contains(&gone), "{problem}");
        // It fails the check even where git does not use warden.
        let mut setup = setup(&["osxkeychain"]);
        setup.wrapper_problem = Some(problem);
        assert_eq!(check(&Ok(setup), None, None).status, Status::Fail);
    }
}

fn checked(
    list: &[&str],
    grant: Option<Result<bool, CallError>>,
) -> warden_broker_proto::doctor::Check {
    check(&Ok(setup(list)), Some(true), grant)
}

#[test]
fn git_that_does_not_use_warden_for_github_is_fine() {
    for list in [
        &[][..],
        &["osxkeychain"][..],
        &["!/opt/tools/x git-credential"][..],
    ] {
        let result = checked(list, None);
        assert_eq!(result.status, Status::Pass, "{list:?}");
    }
}

#[test]
fn warden_alone_with_or_without_a_grant_passes() {
    for list in [&["", OURS][..], &["osxkeychain", "", OURS][..], &[OURS][..]] {
        let with = checked(list, Some(Ok(true)));
        assert_eq!(with.status, Status::Pass, "{list:?}");
        assert!(with.detail.contains("active grant"), "{}", with.detail);
    }
    let without = checked(&["", OURS], Some(Ok(false)));
    assert_eq!(without.status, Status::Pass);
    assert!(
        without.detail.contains("asks the owner"),
        "{}",
        without.detail
    );
}

#[test]
fn a_hand_written_helper_naming_this_program_counts() {
    for value in [
        "!/opt/bin/warden git-credential",
        "/opt/bin/warden git-credential",
    ] {
        let result = checked(&["", value], Some(Ok(true)));
        assert_eq!(result.status, Status::Pass, "{value}");
        // And it is seen alongside another helper.
        let result = checked(&["osxkeychain", value], Some(Ok(true)));
        assert_eq!(result.status, Status::Fail, "{value}");
    }
}

#[test]
fn a_warden_helper_it_cannot_read_could_not_be_checked() {
    for value in [
        "!/opt/my bin/warden git-credential",
        "!\"/opt/bin/warden\" git-credential",
        "!/opt/bin/warden git-credential --verbose",
    ] {
        let result = checked(&["osxkeychain", value], Some(Ok(true)));
        assert_eq!(result.status, Status::CouldNotCheck, "{value}");
        assert!(result.detail.contains(URL_KEY), "{}", result.detail);
    }
}

#[test]
fn a_helper_before_or_after_wardens_fails_and_is_named() {
    for list in [
        &["osxkeychain", OURS][..],
        &["", OURS, "osxkeychain"][..],
        &["osxkeychain", "", OURS, "store"][..],
    ] {
        let result = checked(list, Some(Ok(true)));
        assert_eq!(result.status, Status::Fail, "{list:?}");
        assert!(
            result.detail.contains("credential.helper"),
            "{}",
            result.detail
        );
    }
    let dropped = checked(&["", OURS, ""], Some(Ok(true)));
    assert_eq!(dropped.status, Status::Fail);
}

#[test]
fn another_warden_than_this_one_fails() {
    let elsewhere = "!'/old/place/warden' git-credential";
    let result = checked(&["", elsewhere], Some(Ok(true)));
    assert_eq!(result.status, Status::Fail);
    assert!(
        result.detail.contains("another warden"),
        "{}",
        result.detail
    );
}

#[test]
fn the_broker_not_answering_is_not_a_verdict() {
    let out = Some(Err(CallError::Unavailable("down".to_owned())));
    assert_eq!(checked(&["", OURS], out).status, Status::CouldNotCheck);
    assert_eq!(checked(&["", OURS], None).status, Status::CouldNotCheck);
    let refused = Some(Err(CallError::Refused("no".to_owned())));
    assert_eq!(checked(&["", OURS], refused).status, Status::Fail);
}

#[test]
fn git_that_cannot_say_is_not_a_pass() {
    let result = check(
        &Err("git could not read its configuration (exit 3)".to_owned()),
        None,
        None,
    );
    assert_eq!(result.status, Status::CouldNotCheck);
}

#[test]
fn generic_and_matching_helpers_are_taken_together_in_order() {
    let entries = vec![
        helper("credential.helper", "first"),
        helper(URL_KEY, ""),
        helper(URL_KEY, "ours"),
        helper("credential.https://gitlab.com.helper", "gitlab"),
        helper("credential.helper", "last"),
    ];
    let helpers = for_github(entries, |pattern| Ok(pattern == "https://github.com")).unwrap();
    let values: Vec<&str> = helpers.iter().map(|h| h.value.as_str()).collect();
    assert_eq!(values, ["first", "", "ours", "last"]);
    let failed = for_github(vec![helper(URL_KEY, "x")], |_| Err("no".to_owned()));
    assert_eq!(failed, Err("no".to_owned()));
}

#[test]
fn a_pattern_is_asked_about_with_its_own_user_and_path() {
    assert_eq!(
        probe("https://github.com/owner/repo"),
        (
            "https://github.com/owner/repo".to_owned(),
            "https://github.com/owner/repo".to_owned()
        )
    );
    assert_eq!(
        probe("https://*.example.com/owner/"),
        (
            "https://*.example.com/owner/".to_owned(),
            "https://github.com/owner/".to_owned()
        )
    );
    assert_eq!(
        probe("https://someone@github.com"),
        (
            "https://someone@github.com".to_owned(),
            "https://someone@github.com".to_owned()
        )
    );
    assert_eq!(
        probe("github.com/owner"),
        (
            "https://github.com/owner".to_owned(),
            "https://github.com/owner".to_owned()
        )
    );
}

/// Git's reading of `config` as its global configuration, with no system or
/// repository configuration.
fn setup_of(config: &str) -> Result<GithubSetup, String> {
    setup_on(Git::Fake, config, &[])
}

/// The same with `vars` set for git as well.
fn setup_on(git: Git, config: &str, vars: &[(&'static str, &Path)]) -> Result<GithubSetup, String> {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("gitconfig");
    fs::write(&file, config).unwrap();
    let vars = [&[("GIT_CONFIG_GLOBAL", &*file)], vars].concat();
    setup_with(&Machine::new(git, dir.path(), &vars))
}

fn values_of(config: &str) -> Vec<String> {
    setup_of(config)
        .unwrap()
        .helpers
        .into_iter()
        .map(|h| h.value)
        .collect()
}

#[test]
fn git_decides_which_urls_match() {
    let values = values_of(
        "[credential]\n\thelper = first\n\
         [credential \"https://github.com\"]\n\thelper =\n\thelper = ours\n\
         [credential \"https://gitlab.com\"]\n\thelper = gitlab\n\
         [credential \"https://github.com/owner/repo\"]\n\thelper = pathy\n\
         [credential \"https://github.com/owner\"]\n\thelper = owner\n\
         [credential \"https://github.com/owner/\"]\n\thelper = slash\n\
         [credential \"github.com\"]\n\thelper = hostonly\n\
         [credential \"https://*.github.com\"]\n\thelper = sub\n\
         [credential \"https://*.com/owner\"]\n\thelper = wild\n\
         [credential \"http://github.com\"]\n\thelper = plain\n\
         [credential \"https://gitlab.com/owner/repo\"]\n\thelper = otherpath\n\
         [credential]\n\thelper = last\n",
    );
    // What `git credential fill` consults for some https://github.com URL, in this
    // order: a repository's and an owner's entries are asked for their URLs.
    assert_eq!(
        values,
        [
            "first", "", "ours", "pathy", "owner", "slash", "hostonly", "wild", "last"
        ]
    );
}

#[test]
fn doctor_fails_without_use_http_path() {
    let mut without = setup(&["", OURS]);
    without.use_http_path_entries.clear();
    for grant in [Some(Ok(true)), Some(Ok(false)), None] {
        let result = check(&Ok(without.clone()), Some(true), grant);
        assert_eq!(result.status, Status::Fail);
        assert_eq!(
            result.detail,
            "git does not send the repository to warden \
             (credential.https://github.com.useHttpPath is not true)"
        );
    }
}

#[test]
fn doctor_passes_with_use_http_path() {
    let result = check(&Ok(setup(&["", OURS])), Some(true), Some(Ok(true)));
    assert_eq!(result.status, Status::Pass);
}

#[test]
fn git_says_whether_use_http_path_is_true() {
    let read = |config: &str| setup_of(config).unwrap().sends_path();
    assert!(read(
        "[credential \"https://github.com\"]\n\tuseHttpPath = true\n"
    ));
    assert!(read(
        "[credential \"https://github.com\"]\n\tuseHttpPath = yes\n"
    ));
    assert!(!read(
        "[credential \"https://github.com\"]\n\tuseHttpPath = false\n"
    ));
    // Any other section that applies to some GitHub URL wins there when read later, and
    // only then. `git credential fill` was seen to go by the last one like this.
    let ours = "[credential \"https://github.com\"]\n\tuseHttpPath = true\n";
    for other in [
        "",
        " \"https://github.com/example-owner\"",
        " \"https://GITHUB.com\"",
        " \"https://*.com\"",
        " \"https://someone@github.com\"",
    ] {
        let other = format!("[credential{other}]\n\tuseHttpPath = false\n");
        assert!(!read(&format!("{ours}{other}")), "{other}");
        assert!(read(&format!("{other}{ours}")), "{other}");
        assert!(read(&format!("{ours}{other}{ours}")), "{other}");
        let later = other.replace("false", "true");
        assert!(read(&format!("{ours}{other}{later}")), "{other}");
    }
    // One that applies to a part of GitHub, or to none, does not do for the rest.
    assert!(!read(
        "[credential \"https://github.com/example-owner\"]\n\tuseHttpPath = true\n"
    ));
    assert!(read(&format!(
        "{ours}[credential \"https://gitlab.com\"]\n\tuseHttpPath = false\n"
    )));
    // A generic value counts for github.com, and a later github.com one wins over it.
    assert!(read("[credential]\n\tuseHttpPath = true\n"));
    assert!(!read(
        "[credential]\n\tuseHttpPath = true\n\
         [credential \"https://github.com\"]\n\tuseHttpPath = false\n"
    ));
    assert!(!read(
        "[credential \"https://gitlab.com\"]\n\tuseHttpPath = true\n"
    ));
    assert!(!read(""));
}

#[test]
fn a_repository_or_owner_helper_beside_warden_fails() {
    for section in ["https://github.com/owner/repo", "https://github.com/owner"] {
        let config = format!(
            "[credential \"https://github.com\"]\n\thelper =\n\thelper = {OURS}\n\
             [credential \"{section}\"]\n\thelper = store\n"
        );
        let mut setup = setup_of(&config).unwrap();
        setup.this_program = Some(THIS.to_owned());
        let result = check(&Ok(setup), Some(true), Some(Ok(true)));
        assert_eq!(result.status, Status::Fail, "{section}");
        assert!(result.detail.contains(section), "{}", result.detail);
    }
}

#[test]
fn an_unreadable_configuration_or_no_git_could_not_be_checked() {
    let broken = setup_of("[credential\n\thelper = x\n");
    assert!(broken.is_err(), "{broken:?}");
    let nowhere = [("PATH", Path::new("/nonexistent"))];
    let no_git = setup_on(Git::Real, "[credential]\n\thelper = x\n", &nowhere);
    assert_eq!(no_git, Err("git could not be run".to_owned()));
    // And nothing at all is none, not a failure.
    assert_eq!(values_of(""), Vec::<String>::new());
}

#[test]
fn a_helper_naming_this_program_through_a_symlink_counts() {
    let dir = tempfile::tempdir().expect("temp dir");
    let target = dir.path().join("warden-1.0.0");
    fs::write(&target, b"").expect("write");
    let link = dir.path().join("warden");
    std::os::unix::fs::symlink(&target, &link).expect("symlink");
    let other = dir.path().join("other");
    fs::write(&other, b"").expect("write");
    let value = |path: &Path| format!("!'{}' git-credential", path.display());
    let with = |this: &Path, helper: &str| {
        let mut setup = setup(&["", helper]);
        setup.this_program = Some(this.display().to_string());
        check(&Ok(setup), Some(true), Some(Ok(true)))
    };
    // Doctor started through the link, the helper written with the resolved path, and the
    // other way round.
    assert_eq!(with(&link, &value(&target)).status, Status::Pass);
    assert_eq!(with(&target, &value(&link)).status, Status::Pass);
    // A different file named warden is still another warden.
    let other_warden = dir.path().join("elsewhere");
    fs::create_dir(&other_warden).expect("mkdir");
    let other_warden = other_warden.join("warden");
    std::os::unix::fs::symlink(&other, &other_warden).expect("symlink");
    assert_eq!(with(&link, &value(&other_warden)).status, Status::Fail);
}

#[test]
fn github_fails_on_broker_without_scoped_grants() {
    let result = check(&Ok(setup(&["", OURS])), Some(false), Some(Ok(true)));
    assert_eq!(result.status, Status::Fail);
    assert!(
        result.detail.contains("repository-scoped"),
        "{}",
        result.detail
    );
    assert!(
        result
            .action
            .as_deref()
            .unwrap()
            .contains("Upgrade the broker"),
        "{:?}",
        result.action
    );
}

#[test]
fn github_passes_naming_the_scoped_grants_the_broker_supports() {
    let result = check(&Ok(setup(&["", OURS])), Some(true), Some(Ok(true)));
    assert_eq!(result.status, Status::Pass);
    assert!(
        result.detail.contains("repository-scoped"),
        "{}",
        result.detail
    );
    // A broker that could not be asked is not a verdict on this check.
    // and the check then says nothing about scoping, with or without a grant.
    for grant in [Ok(true), Ok(false)] {
        let unknown = check(&Ok(setup(&["", OURS])), None, Some(grant));
        assert_eq!(unknown.status, Status::Pass);
        assert!(!unknown.detail.contains("scoped"), "{}", unknown.detail);
    }
}
