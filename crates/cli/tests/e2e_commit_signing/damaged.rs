//! A record of `warden setup git` that someone changed so that it cannot be read: setup and
//! undo refuse before they change anything, and say what to do.

use std::fs;

use super::text;
use super::undo::{all_in, file, run, succeeded, with_grant};

const OWN: &str = "[user]\n\tsigningkey = ABCDEF\n[gpg]\n\tformat = openpgp\n\
                   [commit]\n\tgpgsign = false\n";

const REPLACED_SIGN: &str = "warden.commit.gpgsign.replaced";

#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_record_is_refused_before_anything_is_changed() {
    let s = with_grant().await;
    let machine = &s.machine;
    for scope in ["--global", "--local"] {
        let config = file(machine, scope);
        let path = config.to_str().unwrap();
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
        let mut damaged = vec![(REPLACED_SIGN, unquoted)];
        for (key, value) in [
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
        ] {
            fs::write(&config, &written).unwrap();
            machine.git_ok(&["config", "--file", path, "--replace-all", key, value]);
            damaged.push((key, fs::read_to_string(&config).unwrap()));
        }
        // Each fine by itself.
        for (key, value) in [
            (REPLACED_SIGN, r#"{"values":["true"]}"#),
            ("warden.signers.found", "undone"),
        ] {
            fs::write(&config, &written).unwrap();
            machine.git_ok(&["config", "--file", path, "--add", key, value]);
            damaged.push((key, fs::read_to_string(&config).unwrap()));
        }

        for (key, contents) in damaged {
            for action in [&[][..], &["--undo"]] {
                fs::write(&config, &contents).unwrap();
                let out = run(machine, &[local, action].concat());
                let said = text(&out.stderr);
                assert_eq!(out.status.code(), Some(1), "{contents}\n{said}");
                let remove = format!("`git config {scope} --unset-all {key}`");
                for part in ["nothing was changed", path, &remove] {
                    assert!(said.contains(part), "{part}: {said}");
                }
                assert_eq!(fs::read_to_string(&config).unwrap(), contents, "{action:?}");
            }
            // What it says to do is enough.
            machine.git_ok(&["config", scope, "--unset-all", key]);
            succeeded(&run(machine, &[local, &["--undo"]].concat()));
            let left = fs::read_to_string(&config).unwrap();
            assert!(!left.contains("[warden"), "{key}: {left}");
        }
        fs::write(&config, start).unwrap();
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
