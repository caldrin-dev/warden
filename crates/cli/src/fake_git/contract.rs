//! The same commands on the real git and on the fake one: what they print, whether they
//! succeed, and the files they leave.

use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Output;
use std::thread;

use super::{Git, Machine, make_repository};
use crate::doctor::github::includes;
use crate::git_settings::{GitCall, Host as _, common_dir};

const BOTH: [Git; 2] = [Git::Real, Git::Fake];

/// Some keys of every kind that warden reads, each however git takes it.
const WRITTEN: &str = "; about me\n[user]\n\tname = some one ; or other\n\tsigningKey = key::ssh-ed25519 AAAA\n\
    [GPG]\n  format=\"open\\\"pgp\\\\\"\n[gpg \"ssh\"]\n\tprogram = /opt/a \\\n\
    b\n\tdefaultKeyCommand = \"ssh-add -L; true\" # all\n[commit]\n\tgpgsign\n\tgpgSign = false\n\
    \tgpgsign = Yes\n\tgpgsign = 0\n\tgpgsign =\n[warden \"gpg.format\"]\n\
    \treplaced = {\\\"values\\\":[\\\"a\\\\nb\\\"]}\n[includeIf \"gitdir:~/Work/\"]\n\tpath = ~/work.inc\n\
    [include]\n\tpath = more\n[tag] gpgsign = true\n";

/// A home with a repository in it, where git runs.
struct Home {
    root: tempfile::TempDir,
}

impl Home {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        make_repository(&root.path().join("work/repo"));
        Self { root }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.root.path().join(name)
    }

    fn write(&self, name: &str, contents: impl AsRef<[u8]>) {
        let file = self.file(name);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, contents).unwrap();
    }

    /// A machine that finds its global configuration from `HOME`.
    fn machine(&self, git: Git) -> Machine {
        let home = self.root.path();
        Machine::new(git, &self.file("work/repo"), &[("HOME", home)])
    }
}

fn run(machine: &Machine, args: &[&str], input: Option<&str>) -> Output {
    let call = GitCall {
        args,
        input: input.map(str::as_bytes),
        ..GitCall::default()
    };
    machine.git(call).unwrap()
}

/// What warden goes by of an exit code: success, nothing found, or a failure.
fn kind(out: &Output) -> i32 {
    out.status.code().unwrap().min(2)
}

/// Checks that both gits answer each of `calls` alike in `home`, and gives back the codes.
fn same_answers(home: &Home, calls: &[&[&str]]) -> Vec<i32> {
    thread::scope(|threads| {
        let answers: Vec<_> = calls
            .iter()
            .map(|args| {
                threads.spawn(move || {
                    let [real, fake] = BOTH.map(|git| run(&home.machine(git), args, None));
                    let shown = |out: &Output| {
                        let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
                        (kind(out), stdout)
                    };
                    assert_eq!(shown(&fake), shown(&real), "{args:?}");
                    kind(&real)
                })
            })
            .collect();
        let codes = answers.into_iter().map(|answer| answer.join().unwrap());
        codes.collect()
    })
}

#[test]
fn a_file_is_listed_alike() {
    let home = Home::new();
    home.write("config", WRITTEN);
    let config = home.file("config");
    let file = ["config", "--file", config.to_str().unwrap()];
    let all = "^(gpg\\.|user\\.signingkey|warden\\.|include).*$";
    let calls: [&[&str]; 9] = [
        &["--list"],
        &["--null", "--get-regexp", all],
        &[
            "--show-scope",
            "--show-origin",
            "--null",
            "--get-regexp",
            all,
        ],
        &["--null", "--get-all", "commit.gpgSign"],
        &["--type=bool", "--null", "--get-all", "commit.gpgsign"],
        &[
            "--type=bool",
            "--null",
            "--get-regexp",
            "^commit\\.gpgsign$",
        ],
        &[
            "--type=path",
            "--null",
            "--get-regexp",
            "^include(if\\..*)?\\.path$",
        ],
        &["--get", "gpg.ssh.defaultKeyCommand"],
        &["--get-all", "gpg.program"],
    ];
    let calls = calls.map(|call| [&file[..], call].concat());
    let codes = same_answers(&home, &calls.each_ref().map(Vec::as_slice));
    assert_eq!(codes, [0, 0, 0, 0, 0, 0, 0, 0, 1]);
}

/// The global files, the repository's and the worktree's, with what they include, in the
/// order git reads them.
#[test]
fn the_files_git_reads_are_alike() {
    let home = Home::new();
    let include = |name: &str| format!("[include]\n\tpath = {name}\n");
    let when =
        |condition: &str, name: &str| format!("[includeIf \"{condition}\"]\n\tpath = {name}\n");
    let key = |value: &str| format!("[user]\n\tsigningkey = {value}\n");
    let global = [
        key("home"),
        when("gitdir:~/work/", "~/held"),
        when("gitdir:~/elsewhere/", "~/not-held"),
        when("onbranch:release/", "~/not-held"),
        include("no-such-file"),
        key("below"),
    ];
    home.write(".config/git/config", key("xdg"));
    home.write(".gitconfig", global.concat());
    home.write("held", include("deeper") + &key("held"));
    home.write("deeper", key("deeper"));
    home.write("not-held", key("not-held"));
    let config = fs::read_to_string(home.file("work/repo/.git/config")).unwrap();
    let local = [
        &config,
        "[extensions]\n\tworktreeConfig = true\n",
        &include("more"),
    ]
    .concat();
    home.write("work/repo/.git/config", local + &key("local"));
    home.write("work/repo/.git/more", key("more"));
    home.write("work/repo/.git/config.worktree", key("worktree"));
    let list = ["--show-scope", "--show-origin", "--null"];
    let pattern = ["--get-regexp", "^user\\.signingkey$"];
    let calls = [
        &[][..],
        &["--global"],
        &["--local"],
        &["--global", "--includes"],
    ]
    .map(|from| [&["config"], &list[..], from, &pattern].concat());
    let codes = same_answers(&home, &calls.each_ref().map(Vec::as_slice));
    assert_eq!(codes, [0; 4]);

    // Without `~/.gitconfig`, the other one is the global configuration.
    fs::remove_file(home.file(".gitconfig")).unwrap();
    same_answers(&home, &[&calls[0], &calls[1]]);
    let dirs = BOTH.map(|git| {
        let dir = common_dir(&home.machine(git)).unwrap();
        home.file("work/repo").join(dir).canonicalize().unwrap()
    });
    assert_eq!(dirs[0], dirs[1]);
}

#[test]
fn what_git_cannot_read_is_alike() {
    let home = Home::new();
    home.write("open-section", "[user\n\tname = x\n");
    home.write("open-quote", "[user]\n\tname = \"x\n");
    home.write("no-section", "name = x\n");
    home.write("banana", "[commit]\n\tgpgsign = banana\n");
    home.write("user", "[include]\n\tpath = ~no-such-user/x\n");
    home.write("cycle", "[include]\n\tpath = cycle\n");
    home.write("fine", "[user]\n\tname = x\n");
    let config = |name: &str, args: &[&str]| -> Vec<String> {
        let file = home.file(name).display().to_string();
        let start = ["config", "--file", &file];
        start.iter().chain(args).map(ToString::to_string).collect()
    };
    let bools = ["--type=bool", "--get-all", "commit.gpgsign"];
    let calls = [
        config("open-section", &["--get-all", "user.name"]),
        config("open-quote", &["--get-all", "user.name"]),
        config("no-section", &["--get-all", "user.name"]),
        config("banana", &bools),
        config("banana", &bools[1..]),
        config("user", &["--type=path", "--get-all", "include.path"]),
        config("cycle", &["--includes", "--get-all", "user.name"]),
        config("no-such-file", &["--get-all", "user.name"]),
        config("no-such-file", &["--list"]),
        config("fine", &["--get-all", "user.email"]),
    ];
    let calls = calls.each_ref().map(|call| {
        let args: Vec<&str> = call.iter().map(String::as_str).collect();
        args
    });
    let codes = same_answers(&home, &calls.each_ref().map(Vec::as_slice));
    assert_eq!(codes, [2, 2, 1, 2, 0, 2, 2, 1, 2, 1]);
    // Nor is there a repository everywhere.
    let outside = tempfile::tempdir().unwrap();
    for git in BOTH {
        let machine = Machine::new(git, outside.path(), &[("HOME", outside.path())]);
        assert!(common_dir(&machine).is_err(), "{git:?}");
    }
}

/// Why git cannot read a file that is there.
#[derive(Debug, Clone, Copy)]
enum Fault {
    Denied,
    Malformed,
    Directory,
}

impl Fault {
    fn bring_on(self, file: &Path) {
        match self {
            Self::Denied => fs::set_permissions(file, fs::Permissions::from_mode(0o000)).unwrap(),
            Self::Malformed => fs::write(file, "[user\n").unwrap(),
            Self::Directory => {
                fs::remove_file(file).unwrap();
                fs::create_dir(file).unwrap();
            }
        }
    }
}

/// Git goes on without a global configuration that it may not read, as if there were none. A
/// repository's own, or one that another includes, stops it whatever it was asked.
#[test]
fn a_file_that_git_may_not_read_is_alike() {
    let of_another_file: &[&str] = &["config", "--file", "../../fine", "--get-all", "user.name"];
    let add: &[&str] = &["config", "--global", "--add", "user.name", "y"];
    let calls = [
        of_another_file,
        add,
        &["config", "--get-all", "user.name"],
        &["config", "--global", "--get-all", "user.name"],
        &["config", "--global", "--list"],
        &["config", "--global", "--unset-all", "user.name"],
    ];
    // (the file, what is wrong with it, what is asked, how each of that ends)
    let cases = [
        (
            ".gitconfig",
            Fault::Denied,
            &calls[..],
            &[0, 2, 1, 1, 2, 2][..],
        ),
        (".gitconfig", Fault::Malformed, &calls[..2], &[2, 2]),
        ("more", Fault::Denied, &calls[..2], &[2, 2]),
        ("more", Fault::Directory, &calls[..2], &[2, 2]),
        ("work/repo/.git/config", Fault::Denied, &calls[..2], &[2, 2]),
    ];
    thread::scope(|threads| {
        for (name, fault, calls, expected) in cases {
            threads.spawn(move || {
                let home = Home::new();
                home.write("fine", "[user]\n\tname = x\n");
                home.write("more", "[user]\n\temail = x\n");
                home.write(
                    ".gitconfig",
                    "[user]\n\tname = x\n[include]\n\tpath = more\n",
                );
                fault.bring_on(&home.file(name));
                // Git changes a file by putting another in its place.
                let global = || {
                    let meta = fs::metadata(home.file(".gitconfig")).unwrap();
                    (meta.ino(), meta.mode(), meta.len())
                };
                let before = global();
                assert_eq!(same_answers(&home, calls), expected, "{name}: {fault:?}");
                let has_dir = BOTH.map(|git| common_dir(&home.machine(git)).is_ok());
                assert_eq!(has_dir, [expected[0] == 0; 2], "{name}: {fault:?}");
                assert_eq!(global(), before, "{name}: {fault:?}");
            });
        }
    });
}

/// `text` without the quotes around a value, which not every version of git writes.
fn without_quotes(text: &str) -> String {
    let mut kept = String::new();
    for character in text.chars() {
        if character != '"' || kept.ends_with('\\') {
            kept.push(character);
        }
    }
    kept
}

/// (a file, the changes made to it one after the other, whether each works).
type Changes<'a> = (&'a str, &'a [(&'a [&'a str], bool)]);

/// Checks that both gits leave the same file after each of the changes.
fn same_changes(all: &[Changes<'_>]) {
    thread::scope(|threads| {
        for (start, changes) in all {
            threads.spawn(move || {
                let home = Home::new();
                for name in ["Real", "Fake"] {
                    home.write(name, start);
                }
                for (args, works) in *changes {
                    let [real, fake] = BOTH.map(|git| {
                        let file = home.file(&format!("{git:?}"));
                        let call = [&["config", "--file", file.to_str().unwrap()], *args].concat();
                        let out = run(&home.machine(git), &call, None);
                        assert_eq!(out.status.success(), *works, "{git:?} {args:?}: {out:?}");
                        without_quotes(&fs::read_to_string(file).unwrap())
                    });
                    assert_eq!(fake, real, "{args:?} from:\n{start}");
                }
            });
        }
    });
}

#[test]
fn values_are_written_alike() {
    same_changes(&[
        (
            "",
            &[
                (
                    &["--add", "warden.gpg.ssh.program.wrote", "/opt/bin/warden"],
                    true,
                ),
                (&["gpg.ssh.defaultKeyCommand", "ssh-add -L; true"], true),
                (
                    &["--replace-all", "gpg.format", "a'b\"c\\d $(x)\te\nf"],
                    true,
                ),
                (&["--add", "user.signingkey", ""], true),
            ],
        ),
        // A section without an end of line, one that comes twice, and one with a comment.
        (
            "[user]\n\tname = x\n[gpg]\n\tformat = ssh\n[user]\n\temail = y\n# mine\n[commit]",
            &[
                (&["--add", "user.signingkey", "A"], true),
                (&["--add", "user.signingkey", " B "], true),
                (&["commit.gpgsign", "true"], true),
                // Several are there.
                (&["user.signingkey", "C"], false),
                (&["--replace-all", "user.signingkey", "C"], true),
            ],
        ),
        (
            "[commit]\n\tgpgsign = false\n\tgpgsign = true\n[commit]\n\tgpgsign\n",
            &[(&["--replace-all", "commit.gpgsign", "true"], true)],
        ),
    ]);
}

#[test]
fn values_are_removed_alike() {
    same_changes(&[
        (
            "[user]\n\tname = x\n\tsigningkey = A\n[gpg \"ssh\"]\n\tprogram = a\n\tprogram = b\n\
             [commit]\n\tgpgsign = true\n",
            &[
                (&["--unset", "gpg.ssh.program"], false),
                (&["--unset-all", "gpg.ssh.program"], true),
                (&["--unset-all", "gpg.ssh.program"], false),
                (&["--unset", "user.signingkey"], true),
                (&["--unset-all", "commit.gpgsign"], true),
            ],
        ),
        // A comment keeps its section.
        (
            "[gpg]\n\t# mine\n\tformat = ssh\n[commit]\n\tgpgsign = true\n# below\n[user]\n\
             \tname = x\n",
            &[
                (&["--unset-all", "gpg.format"], true),
                (&["--unset-all", "commit.gpgsign"], true),
                (&["--add", "gpg.format", "ssh"], true),
            ],
        ),
        // Spread over sections of the same name, with another key in one of them.
        (
            "[user]\n\tsigningkey = A\n[user]\n\tsigningkey = B\n[gpg]\n\tformat = ssh\n[user]\n\
             \tsigningkey = C\n\tname = x\n",
            &[(&["--unset-all", "user.signingkey"], true)],
        ),
        ("[user\n", &[(&["--unset-all", "user.name"], false)]),
    ]);
}

/// Another git command, or one that was killed, holds the file.
#[test]
fn a_locked_file_is_not_changed() {
    let home = Home::new();
    // From 2.56 on, git looks again for a second before it gives up, unless it is told not to.
    let config = "[core]\n\tconfigLockTimeout = 0\n[user]\n\tname = x\n";
    for git in BOTH {
        home.write(".gitconfig", config);
        home.write(".gitconfig.lock", "");
        let out = run(
            &home.machine(git),
            &["config", "--global", "--unset-all", "user.name"],
            None,
        );
        assert_eq!(kind(&out), 2, "{git:?}");
        let kept = fs::read_to_string(home.file(".gitconfig")).unwrap();
        assert_eq!(kept, config, "{git:?}");
        assert!(home.file(".gitconfig.lock").exists(), "{git:?}");
    }
}

#[test]
fn a_url_has_the_same_sections() {
    let home = Home::new();
    let home = &home;
    thread::scope(|threads| {
        for (pattern, url, is_for) in [
            ("https://github.com", "https://github.com", true),
            ("https://GITHUB.com", "https://github.com", true),
            ("https://*.com", "https://github.com", true),
            ("https://*.github.com", "https://github.com", false),
            ("https://gitlab.com", "https://github.com", false),
            ("http://github.com", "https://github.com", false),
            ("https://github.com/a/b", "https://github.com/a/b", true),
            ("https://github.com/a/", "https://github.com/a/b", true),
            ("https://github.com/a", "https://github.com/ab", false),
            ("https://github.com/a", "https://github.com", false),
            ("https://me@github.com", "https://me@github.com", true),
            ("https://me@github.com", "https://github.com", false),
        ] {
            threads.spawn(move || {
                let config = format!("[credential \"{pattern}\"]\n\thelper = x\n");
                let key = "credential.helper";
                let args = ["config", "--file", "-", "--get-urlmatch", key, url];
                let answers = BOTH.map(|git| {
                    let out = run(&home.machine(git), &args, Some(&config));
                    (kind(&out), out.stdout)
                });
                let expected = if is_for {
                    (0, b"x\n".to_vec())
                } else {
                    (1, Vec::new())
                };
                assert_eq!(answers, [expected.clone(), expected], "{pattern} {url}");
            });
        }
    });
}

/// Whatever the locale: in most, a condition that is no text there matches no pattern.
#[test]
fn a_condition_that_is_not_text_is_listed() {
    let home = Home::new();
    home.write(
        "config",
        b"[includeIf \"gitdir:~/w\xffrk/\"]\n\tpath = work.inc\n",
    );
    let config = home.file("config");
    for git in BOTH {
        let mut machine = home.machine(git);
        // One that every system has.
        machine.vars.insert("LC_ALL", "C.UTF-8".into());
        let found = includes(&machine, config.to_str().unwrap()).unwrap();
        let paths: Vec<&str> = found.iter().map(|include| include.path.as_str()).collect();
        assert_eq!(paths, ["work.inc"], "{git:?}");
    }
}
