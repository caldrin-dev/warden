use std::process::Command;

use super::{Source, capture, disabled, source};

fn source_of(listed: &str) -> Result<Source, String> {
    source(listed.as_bytes(), "v1.2.3")
}

#[test]
fn finds_no_marketplace_among_others() {
    for listed in [
        "[]",
        r#"[{"name":"other","source":"directory","path":"/srv/other"}]"#,
        r#"[{"name":"other","source":{"kind":"new"},"path":7}]"#,
    ] {
        assert_eq!(source_of(listed), Ok(Source::Absent), "{listed}");
    }
}

#[test]
fn only_this_repository_at_the_tag_is_the_wanted_source() {
    let wanted = r#"[{"name":"other"},
        {"name":"warden","source":"github","repo":"caldrin-dev/warden","ref":"v1.2.3","new":[1]}]"#;
    assert_eq!(source_of(wanted), Ok(Source::Wanted));
    for listed in [
        r#"[{"name":"warden","source":"github","repo":"caldrin-dev/warden","ref":"v1.2.2"}]"#,
        r#"[{"name":"warden","source":"github","repo":"caldrin-dev/warden"}]"#,
        r#"[{"name":"warden","source":"github","repo":"other/warden","ref":"v1.2.3"}]"#,
        r#"[{"name":"warden","source":"git","url":"https://git.example/w.git","ref":"v1.2.3"}]"#,
    ] {
        assert_eq!(source_of(listed), Ok(Source::OtherGit), "{listed}");
    }
}

#[test]
fn a_local_source_has_a_path() {
    for kind in ["directory", "file"] {
        let listed = format!(r#"[{{"name":"warden","source":"{kind}","path":"/srv/plugin"}}]"#);
        assert_eq!(
            source_of(&listed),
            Ok(Source::Local("/srv/plugin".to_owned()))
        );
        let listed = format!(r#"[{{"name":"warden","source":"{kind}"}}]"#);
        assert_eq!(source_of(&listed), Ok(Source::Unknown));
    }
}

#[test]
fn does_not_guess_at_another_kind_of_source() {
    for listed in [
        r#"[{"name":"warden"}]"#,
        r#"[{"name":"warden","source":"url"}]"#,
        r#"[{"name":"warden","source":{"kind":"git"}}]"#,
    ] {
        assert_eq!(source_of(listed), Ok(Source::Unknown), "{listed}");
    }
}

#[test]
fn refuses_what_is_not_one_list_of_marketplaces() {
    for listed in [
        "",
        "warden",
        r#"{"name":"warden","source":"git"}"#,
        r#"[{"source":"git"}]"#,
        r#"[{"name":"warden","source":"git"},{"name":"warden","source":"git"}]"#,
    ] {
        assert!(source_of(listed).is_err(), "{listed}");
    }
}

#[test]
fn a_plugin_is_disabled_only_if_it_is_installed_at_user_scope_and_off() {
    for (listed, expected) in [
        ("[]", false),
        (r#"[{"id":"other@warden","enabled":7}]"#, false),
        (
            r#"[{"id":"warden@warden","scope":"user","enabled":true}]"#,
            false,
        ),
        (
            r#"[{"id":"warden@warden","scope":"project","enabled":false}]"#,
            false,
        ),
        (
            r#"[{"id":"warden@warden","scope":"project","enabled":true},
                {"id":"warden@warden","version":"1.2.2","scope":"user","enabled":false}]"#,
            true,
        ),
    ] {
        assert_eq!(disabled(listed.as_bytes()), Ok(expected), "{listed}");
    }
}

#[test]
fn does_not_guess_whether_the_plugin_is_disabled() {
    for listed in [
        "",
        r#"{"id":"warden@warden","scope":"user","enabled":true}"#,
        r#"[{"scope":"user","enabled":true}]"#,
        r#"[{"id":"warden@warden","enabled":true}]"#,
        r#"[{"id":"warden@warden","scope":"user"}]"#,
        r#"[{"id":"warden@warden","scope":"user","enabled":"no"}]"#,
    ] {
        assert!(disabled(listed.as_bytes()).is_err(), "{listed}");
    }
}

/// `sh -c script`, which needs no file of its own to run.
fn shell(script: &str) -> Command {
    let mut command = Command::new("/bin/sh");
    command.args(["-c", script]);
    command
}

#[test]
fn captures_the_output_up_to_the_limit_with_no_input() {
    // `cat` ends at once only if there is no input to wait for.
    assert_eq!(
        capture(&mut shell("cat; printf 1234"), 4),
        Ok(b"1234".to_vec())
    );
}

#[test]
fn refuses_output_over_the_limit_and_stops_the_program() {
    for script in ["printf 12345", "while :; do echo 12345; done"] {
        let reason = capture(&mut shell(script), 4).unwrap_err();
        assert!(reason.contains("too long"), "{reason}");
    }
}

#[test]
fn a_program_that_fails_or_cannot_start_gives_no_output() {
    let reason = capture(&mut shell("echo '[]'; exit 3"), 64).unwrap_err();
    assert!(reason.starts_with("it failed"), "{reason}");
    let reason = capture(&mut Command::new("/nonexistent/claude"), 64).unwrap_err();
    assert!(reason.starts_with("it could not be run"), "{reason}");
}
