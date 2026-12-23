//! A record of `warden setup git` that someone changed so that it cannot be read: setup and
//! undo refuse before they change anything, and say what to do.

use std::fs;
use std::path::Path;
use std::process::Command;

use super::undo::{OLDER, all_in, file, run, run_on, succeeded, warden_cli, with_grant};
use super::{Machine, text};

const OWN: &str = "[user]\n\tsigningkey = ABCDEF\n[gpg]\n\tformat = openpgp\n\
                   [commit]\n\tgpgsign = false\n";

/// The same with a program.
const OWN_PROGRAM: &str = "[user]\n\tsigningkey = ABCDEF\n[gpg]\n\tformat = openpgp\n\
                           [gpg \"ssh\"]\n\tprogram = /opt/bin/other-signer\n\
                           [commit]\n\tgpgsign = false\n";

const WROTE_PROGRAM: &str = "warden.gpg.ssh.program.wrote";

const FINISHED: &str = "warden.gpg.ssh.program.finished";

const REPLACED_SIGN: &str = "warden.commit.gpgsign.replaced";

#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_record_is_refused_before_anything_is_changed() {
    let s = with_grant().await;
    let machine = &s.machine;
    for scope in ["--global", "--local"] {
        let config = file(machine, scope);
        let start = fs::read_to_string(&config).unwrap_or_default();
        fs::write(&config, format!("{start}{OWN}")).unwrap();
        let local: &[&str] = if scope == "--local" {
            &["--local"]
        } else {
            &[]
        };
        succeeded(&run(machine, local));
        let written = fs::read_to_string(&config).unwrap();

        // Git takes the quotes out of this one.
        let unquoted = written.replace(
            r#"replaced = {\"values\":[\"false\"]}"#,
            r#"replaced = {"values":["false"]}"#,
        );
        assert_ne!(unquoted, written);
        fs::write(&config, start).unwrap();
        let replaced = [
            (REPLACED_SIGN, ""),
            (REPLACED_SIGN, "false"),
            (REPLACED_SIGN, r#"{"values":["banana"]}"#),
            (REPLACED_SIGN, r#"{"values":["false"],"sinse":true}"#),
            (REPLACED_SIGN, r#"{"values":[]}"#),
            ("warden.gpg.format.replaced", "openpgp"),
            ("warden.gpg.format.replaced", r#"{"values":["open\u0000"]}"#),
            ("warden.gpg.format.wrote", "openpgp"),
            ("warden.commit.gpgsign.wrote", ""),
            ("warden.user.signingkey.wrote", "ABCDEF"),
            ("warden.gpg.ssh.program.wrote", ""),
            ("warden.gpg.ssh.program.finished", "tru"),
            ("warden.signers.found", "{user.signingkey:[ABCDEF]}"),
            ("warden.commit.gpgsign.undoing", "[false,true]"),
            ("warden.commit.gpgsign.undoing", r#"["false","banana"]"#),
        ];
        // Each fine by itself.
        let added = [
            (REPLACED_SIGN, r#"{"values":["true"]}"#),
            ("warden.signers.found", "undone"),
        ];
        let written = &written;
        std::thread::scope(|threads| {
            threads.spawn(|| check_damaged(machine, scope, "unquoted", REPLACED_SIGN, &unquoted));
            let replaced = replaced.map(|change| ("--replace-all", change));
            let added = added.map(|change| ("--add", change));
            for (at, (action, (key, value))) in replaced.into_iter().chain(added).enumerate() {
                threads.spawn(move || {
                    let made = machine.root.path().join(format!("damaged-{at}"));
                    fs::write(&made, written).unwrap();
                    let path = made.to_str().unwrap();
                    machine.git_ok(&["config", "--file", path, action, key, value]);
                    let contents = fs::read_to_string(&made).unwrap();
                    check_damaged(machine, scope, &at.to_string(), key, &contents);
                });
            }
        });
    }
}

/// Checks that setup and undo refuse `contents`, damaged at `key`, as the configuration of
/// `scope`, and that an undo works once `key` is removed. It has files of its own, by `name`,
/// as most of the time goes to starting git, and so many run at once.
fn check_damaged(machine: &Machine, scope: &str, name: &str, key: &str, contents: &str) {
    let (repo, global, config, local);
    if scope == "--local" {
        repo = machine.root.path().join(format!("repo-{name}"));
        machine.git_ok(&["init", "-q", repo.to_str().unwrap()]);
        global = file(machine, "--global");
        config = repo.join(".git/config");
        local = &["--local"][..];
    } else {
        repo = machine.repo();
        global = machine.root.path().join(format!("global-{name}"));
        config = global.clone();
        local = &[];
    }
    fs::write(&config, contents).unwrap();
    let run = |extra: &[&str]| {
        let mut cmd = machine.warden();
        cmd.args(["setup", "git"]).args(local).args(extra);
        cmd.env("GIT_CONFIG_GLOBAL", &global).current_dir(&repo);
        cmd.output().unwrap()
    };
    for extra in [&[][..], &["--undo"]] {
        let out = run(extra);
        let said = text(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{contents}\n{said}");
        let remove = format!("`git config {scope} --unset-all {key}`");
        for part in ["nothing was changed", config.to_str().unwrap(), &remove] {
            assert!(said.contains(part), "{part}: {said}");
        }
        assert_eq!(fs::read_to_string(&config).unwrap(), contents, "{extra:?}");
    }
    // What it says to do is enough.
    let path = config.to_str().unwrap();
    machine.git_ok(&["config", "--file", path, "--unset-all", key]);
    let said = succeeded(&run(&["--undo"]));
    let left = fs::read_to_string(&config).unwrap();
    assert!(!left.contains("[warden"), "{key}: {left}");
    assert!(!left.contains("program"), "{key}: {left}");
    assert!(!said.contains("does not change"), "{key}: {said}");
}

/// A program called warden is warden's, also where the record that it wrote it was removed.
#[tokio::test(flavor = "multi_thread")]
async fn a_warden_without_its_record_is_undone() {
    let s = with_grant().await;
    let machine = &s.machine;
    let config = file(machine, "--global");
    for (gone, again) in [
        (&[WROTE_PROGRAM][..], false),
        (&[WROTE_PROGRAM], true),
        (&[WROTE_PROGRAM, FINISHED], false),
    ] {
        fs::write(&config, OWN_PROGRAM).unwrap();
        let before = all_in(machine, &config);
        succeeded(&run(machine, &[]));
        for key in gone {
            machine.git_ok(&["config", "--global", "--unset-all", key]);
        }
        if again {
            succeeded(&run(machine, &[]));
        }
        let said = succeeded(&run(machine, &["--undo"]));
        assert_eq!(all_in(machine, &config), before, "again: {again}, {said}");
        assert!(!said.contains("does not change"), "{said}");
        assert!(!said.contains("older version"), "{said}");
    }
}

/// Every value of the program in `config`.
fn programs(machine: &Machine, config: &Path) -> Vec<String> {
    let mut all = all_in(machine, config);
    all.retain(|line| line.starts_with("gpg.ssh.program="));
    all
}

/// Makes `values` the program in `config`, and removes the record that setup wrote it, with
/// that of the key if `with_key`.
fn lose_the_record(machine: &Machine, config: &Path, values: &[&str], with_key: bool) {
    let path = config.to_str().unwrap();
    let git = |args: &[&str]| machine.git_ok(&[&["config", "--file", path], args].concat());
    if let Some((first, rest)) = values.split_first() {
        git(&["--replace-all", "gpg.ssh.program", first]);
        for value in rest {
            git(&["--add", "gpg.ssh.program", value]);
        }
    }
    git(&["--unset-all", WROTE_PROGRAM]);
    if with_key {
        git(&["--unset-all", "warden.user.signingkey.wrote"]);
    }
}

/// Checks that setup and undo refuse `config` and change nothing, and gives back the commands
/// that they print, which are the same.
fn commands_of_refusal(machine: &Machine, config: &Path) -> Vec<String> {
    let contents = fs::read_to_string(config).unwrap();
    let [setup, undo] = [&[][..], &["--undo"]].map(|extra| {
        let out = run_on(machine, config, extra);
        let said = text(&out.stderr);
        assert_eq!(out.status.code(), Some(1), "{extra:?} {said}");
        for part in ["nothing was changed", config.to_str().unwrap()] {
            assert!(said.contains(part), "{part}: {said}");
        }
        assert_eq!(fs::read_to_string(config).unwrap(), contents, "{extra:?}");
        let lines = said.lines().filter(|line| line.starts_with("  If"));
        let commands = lines.map(|line| line.split_once(": git ").unwrap().1);
        commands
            .map(|command| format!("git {command}"))
            .collect::<Vec<_>>()
    });
    assert_eq!(setup, undo);
    setup
}

/// Has a shell run `command` as it was printed.
fn paste(machine: &Machine, config: &Path, command: &str) {
    let mut cmd = Command::new("sh");
    machine.env(&mut cmd);
    let cmd = cmd.args(["-c", command]).env("GIT_CONFIG_GLOBAL", config);
    let out = cmd.output().unwrap();
    assert!(out.status.success(), "{command}: {}", text(&out.stderr));
}

/// Without the record, a program called something else, or one of several, is warden's or
/// someone's own: setup and undo change nothing until someone says which. Each command they
/// print, pasted as it is, makes an undo take out that program, and with it any other called
/// warden, also after another setup. The one for none of them makes it leave them all.
#[tokio::test(flavor = "multi_thread")]
async fn another_program_without_its_record_is_refused_until_someone_says_whose_it_is() {
    const OTHER: &str = "/opt/my tools/it's \"$HOME\" `cli`";
    const MINE: &str = "/opt/mine/warden";
    const BEFORE: &str = "/opt/bin/other-signer";
    let s = with_grant().await;
    let machine = &s.machine;
    let config = file(machine, "--global");
    fs::write(&config, OWN_PROGRAM).unwrap();
    succeeded(&run(machine, &[]));
    let written = fs::read_to_string(&config).unwrap();
    let check = |name: &str, values: &[&str], pick: usize, left: &[&str], again: bool| {
        let config = machine.root.path().join(name);
        fs::write(&config, &written).unwrap();
        lose_the_record(machine, &config, values, again);
        let commands = commands_of_refusal(machine, &config);
        // One for each value, and one for none of them.
        assert_eq!(commands.len(), values.len() + 1, "{commands:?}");
        paste(machine, &config, &commands[pick]);
        if again {
            succeeded(&run_on(machine, &config, &[]));
        }
        let said = succeeded(&run_on(machine, &config, &["--undo"]));
        let mut left: Vec<_> = left
            .iter()
            .map(|value| format!("gpg.ssh.program={value}"))
            .collect();
        left.sort();
        assert_eq!(programs(machine, &config), left, "{name}: {said}");
        let contents = fs::read_to_string(&config).unwrap();
        assert!(!contents.contains("[warden"), "{name}: {contents}");
        if pick == values.len() && !again {
            for part in [
                "gpg.ssh.program: left as ",
                "gpg.ssh.program: was \"/opt/bin/other-signer\" before warden",
            ] {
                assert!(said.contains(part), "{name}: {part}: {said}");
            }
        }
    };
    let check = &check;
    std::thread::scope(|scope| {
        for (at, (values, pick, left)) in [
            (&[OTHER][..], 0, &[BEFORE][..]),
            (&[OTHER], 1, &[OTHER]),
            (&[MINE, OTHER], 0, &[BEFORE, OTHER]),
            (&[MINE, OTHER], 1, &[BEFORE]),
            (&[MINE, OTHER], 2, &[MINE, OTHER]),
        ]
        .into_iter()
        .enumerate()
        {
            for again in [false, true] {
                let name = format!("case-{at}-{again}");
                scope.spawn(move || check(&name, values, pick, left, again));
            }
        }
    });
}

/// All that the refusal says is about the scope that it was run for: to follow it word for word
/// changes that one, and not a setup in the other.
#[tokio::test(flavor = "multi_thread")]
async fn the_refusal_names_the_commands_of_its_own_scope() {
    let s = with_grant().await;
    let machine = &s.machine;
    let global = file(machine, "--global");
    let repository = file(machine, "--local").canonicalize().unwrap();
    for (scope, setup, config, other) in [
        ("--global", "warden setup git", &global, &repository),
        ("--local", "warden setup git --local", &repository, &global),
    ] {
        succeeded(&run(machine, &[]));
        succeeded(&run(machine, &["--local"]));
        lose_the_record(machine, config, &["/opt/mine/warden", "/opt/my cli"], false);
        let untouched = fs::read_to_string(other).unwrap();
        // As a shell would, of a command without quotes.
        let warden = |command: &str| {
            let args = command.split(' ').skip(1);
            machine.warden().args(args).output().unwrap()
        };
        let undo = format!("{setup} --undo");
        let expected = format!(
            "nothing was changed: gpg.ssh.program in {config} is \"/opt/mine/warden\", \"/opt/my \
             cli\", and the record of which program `{setup}` wrote is gone. Say which it was, \
             then run this again:\n  \
             If setup wrote \"/opt/mine/warden\": git config {scope} {WROTE_PROGRAM} \
             '/opt/mine/warden'\n  \
             If setup wrote \"/opt/my cli\": git config {scope} {WROTE_PROGRAM} '/opt/my cli'\n  \
             If setup wrote none that is there now: git config {scope} {FINISHED} undone\n\
             `{undo}` then takes out the program that setup wrote and any other called warden, or \
             leaves all of them if it wrote none. `{setup}` writes its own in the place of all of \
             them, and records those that the undo would leave, for an undo after that to put \
             them back\n",
            config = config.display(),
        );
        for command in [setup, &undo] {
            let out = warden(command);
            assert_eq!(out.status.code(), Some(1), "{command}");
            let said = text(&out.stderr);
            assert!(said.ends_with(&expected), "{said}\n{expected}");
        }
        let none = format!("git config {scope} {FINISHED} undone");
        paste(machine, &global, &none);
        for command in [setup, &undo] {
            succeeded(&warden(command));
        }
        let left = programs(machine, config);
        let kept = [
            "gpg.ssh.program=/opt/mine/warden",
            "gpg.ssh.program=/opt/my cli",
        ];
        assert_eq!(left, kept, "{scope}");
        assert_eq!(fs::read_to_string(other).unwrap(), untouched, "{scope}");
        machine.git_ok(&["config", scope, "--unset-all", "gpg.ssh.program"]);
    }
}

/// Undo does not take a program that it left in its own file for warden's in another one, and
/// still names one that is.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_called_warden_that_undo_leaves_is_not_said_to_be_wardens() {
    let s = with_grant().await;
    let machine = &s.machine;
    let start = fs::read_to_string(file(machine, "--local")).unwrap();
    for scope in ["--global", "--local"] {
        fs::write(file(machine, "--local"), &start).unwrap();
        let config = file(machine, scope);
        let included = config.with_file_name("more");
        for is_included in [false, true] {
            if is_included {
                fs::write(&included, "[gpg \"ssh\"]\n\tprogram = /opt/old/warden\n").unwrap();
                machine.git_ok(&["config", scope, "include.path", "more"]);
            }
            let local = if scope == "--local" {
                &[scope][..]
            } else {
                &[]
            };
            // The included one wins over it, which setup says and exits 1.
            run(machine, local);
            lose_the_record(machine, &config, &["/opt/mine/warden"], false);
            machine.git_ok(&["config", scope, FINISHED, "undone"]);
            let said = succeeded(&run(machine, &[local, &["--undo"]].concat()));
            let left = programs(machine, &config);
            assert_eq!(left, ["gpg.ssh.program=/opt/mine/warden"], "{said}");
            let mut elsewhere = said
                .lines()
                .filter(|line| line.starts_with("Git still reads settings of warden's"));
            let named = elsewhere.next();
            assert_eq!(named.is_some(), is_included, "{scope}: {said}");
            if let Some(named) = named {
                assert_eq!(named.matches("gpg.ssh.program in ").count(), 1, "{named}");
                assert!(named.contains("/more. "), "{named}");
            }
            machine.git_ok(&["config", scope, "--unset-all", "gpg.ssh.program"]);
        }
    }
}

/// No command is given for a program that is not safe to paste.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_that_is_not_safe_to_paste_is_in_no_command() {
    let s = with_grant().await;
    let machine = &s.machine;
    let config = file(machine, "--global");
    succeeded(&run(machine, &[]));
    lose_the_record(machine, &config, &["/opt/\u{1b}[2Jcli"], false);
    let out = run(machine, &["--undo"]);
    let said = text(&out.stderr);
    assert_eq!(out.status.code(), Some(1), "{said}");
    assert!(!said.contains('\u{1b}'), "{said:?}");
    assert!(said.contains("is not safe to paste"), "{said}");
    assert!(
        !said.contains(&format!("git config --global {WROTE_PROGRAM}")),
        "{said}"
    );
}

/// The program that runs is warden, whatever it is called: it is never taken for someone's own.
#[tokio::test(flavor = "multi_thread")]
async fn the_program_that_runs_is_known_without_its_record() {
    let s = with_grant().await;
    let machine = &s.machine;
    let program = warden_cli(machine);
    let config = file(machine, "--global");
    let run = |extra: &[&str]| {
        let mut cmd = Command::new(&program);
        machine.env(&mut cmd);
        succeeded(&cmd.args(["setup", "git"]).args(extra).output().unwrap())
    };
    for again in [false, true] {
        fs::write(&config, OWN_PROGRAM).unwrap();
        run(&[]);
        lose_the_record(machine, &config, &[], true);
        if again {
            run(&[]);
        }
        let said = run(&["--undo"]);
        let left = programs(machine, &config);
        assert_eq!(left, ["gpg.ssh.program=/opt/bin/other-signer"], "{said}");
    }
}

/// Where an older version's setup came first, an undo does not list a program that it left as
/// removed.
#[tokio::test(flavor = "multi_thread")]
async fn a_program_left_after_an_older_versions_setup_is_not_listed_as_removed() {
    let s = with_grant().await;
    let machine = &s.machine;
    let config = file(machine, "--global");
    fs::write(&config, OLDER).unwrap();
    succeeded(&run(machine, &[]));
    lose_the_record(machine, &config, &["/opt/bin/my-signer"], false);
    let commands = commands_of_refusal(machine, &config);
    paste(machine, &config, commands.last().unwrap());
    let said = succeeded(&run(machine, &["--undo"]));
    let left = programs(machine, &config);
    assert_eq!(left, ["gpg.ssh.program=/opt/bin/my-signer"], "{said}");
    for part in [
        "gpg.ssh.program: left as \"/opt/bin/my-signer\"",
        "gpg.ssh.program: an older version of warden did not record what it was before",
    ] {
        assert!(said.contains(part), "{part}: {said}");
    }
    if let Some((_, removed)) = said.split_once("Removed: ") {
        let (removed, _) = removed.split_once(". If you").unwrap();
        assert!(!removed.contains("gpg.ssh.program"), "{said}");
    }
}

/// A setting whose record was removed is left, which undo says, with what it was before.
#[tokio::test(flavor = "multi_thread")]
async fn a_setting_without_its_record_is_left_and_named() {
    let s = with_grant().await;
    let machine = &s.machine;
    let config = file(machine, "--global");
    for (name, before) in [
        ("gpg.format", "openpgp"),
        ("commit.gpgsign", "false"),
        ("user.signingkey", "ABCDEF"),
    ] {
        fs::write(&config, OWN).unwrap();
        succeeded(&run(machine, &[]));
        let value = machine.git_ok(&["config", "--global", name]);
        let wrote = format!("warden.{name}.wrote");
        machine.git_ok(&["config", "--global", "--unset-all", &wrote]);
        let said = succeeded(&run(machine, &["--undo"]));
        assert_eq!(machine.git_ok(&["config", "--global", name]), value);
        for line in [
            format!("{name}: left as {value:?}, as no record says that warden wrote it"),
            format!("{name}: was {before:?} before warden"),
        ] {
            assert!(said.contains(&line), "{line}: {said}");
        }
    }
}

/// Every way to write a boolean that git accepts is one.
#[tokio::test(flavor = "multi_thread")]
async fn a_boolean_is_put_back_however_it_was_recorded() {
    let s = with_grant().await;
    let machine = &s.machine;
    let config = file(machine, "--global");
    for (spelled, put_back) in [
        ("true", "commit.gpgsign"),
        ("Yes", "commit.gpgsign"),
        ("on", "commit.gpgsign"),
        ("1", "commit.gpgsign"),
        ("no", "commit.gpgsign=false"),
        ("OFF", "commit.gpgsign=false"),
        ("0", "commit.gpgsign=false"),
        ("", "commit.gpgsign=false"),
    ] {
        fs::write(&config, OWN).unwrap();
        succeeded(&run(machine, &[]));
        let record = format!(r#"{{"values":["{spelled}"]}}"#);
        machine.git_ok(&["config", "--global", REPLACED_SIGN, &record]);
        succeeded(&run(machine, &["--undo"]));
        let expected = [put_back, "gpg.format=openpgp", "user.signingkey=ABCDEF"];
        assert_eq!(all_in(machine, &config), expected, "{spelled:?}");
    }
}
