//! `warden-server launcher configure`.

use std::io::Write as _;
use std::process::{Output, Stdio};

use warden_broker::store;
use warden_broker::testkit::{break_audit_log, with_database};

use super::{Server, stderr, waiting, with_apps};

const COMMIT: &str = r#"[{"project":"33333333333333333333333333333333","repository":"example/service","permission":{"kind":"commit"}}]"#;

/// `launcher configure <app>` with `input` on its standard input.
fn configure(server: &Server, app: &str, input: &str) -> Output {
    let mut child = server
        .command(&["launcher", "configure", app])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // A command that refuses may end before it reads this.
    let _ = child.stdin.take().unwrap().write_all(input.as_bytes());
    child.wait_with_output().unwrap()
}

/// How many permissions the launchers have.
fn enrolled(server: &Server) -> i64 {
    with_database(&server.path("db.sqlite"), async |pool| {
        sqlx::query_scalar("SELECT count(*) FROM proxy_launcher_policy")
            .fetch_one(pool)
            .await
            .unwrap()
    })
}

#[test]
fn a_launcher_is_enrolled_from_standard_input_and_it_is_on_record() {
    let server = with_apps();
    let done = configure(&server, "desk-app", COMMIT);
    let said = stderr(&done);
    assert!(done.status.success(), "{said}");
    assert!(said.contains("desk-app") && said.contains('1'), "{said}");
    assert_eq!(enrolled(&server), 1);
    assert_eq!(server.audited("launcher_enrolment"), 1);

    // It says which entry is wrong, and not what it holds.
    let second = COMMIT.replace(']', r#",{"project":"33333333333333333333333333333333","repository":"example/service","permission":{"kind":"ssh","target":"nas","user":"root"}}]"#);
    let long = "x".repeat(256 * 1024 + 1);
    for (app, input, why) in [
        ("desk-app", second.as_str(), "entry 2"),
        ("desk-app", "", "line 1"),
        ("desk-app", r#"[{"note":"unusual"}]"#, "line 1"),
        ("desk-app", long.as_str(), "256 KiB"),
        ("old-app", COMMIT, "no trusted app is named old-app"),
        ("build-agent", COMMIT, "no trusted app is named build-agent"),
    ] {
        let refused = configure(&server, app, input);
        let said = stderr(&refused);
        assert_eq!(refused.status.code(), Some(1), "{app}: {said}");
        assert!(said.contains(why), "{why}: {said}");
        assert!(!said.contains("unusual"), "{said}");
    }
    assert_eq!(enrolled(&server), 1);
    assert_eq!(server.audited("launcher_enrolment"), 1);
}

/// To end access needs no log, and to give any does.
#[tokio::test]
async fn an_enrolment_can_be_ended_when_the_audit_log_takes_no_entry() {
    let server = with_apps();
    assert!(configure(&server, "desk-app", COMMIT).status.success());
    break_audit_log(&store::open(&server.path("db.sqlite")).await.unwrap()).await;

    let fetch = r#"[{"project":"33333333333333333333333333333333","repository":"example/service","repository_id":1001,"permission":{"kind":"fetch"}}]"#;
    assert!(!configure(&server, "desk-app", fetch).status.success());
    assert_eq!(enrolled(&server), 1);
    assert_eq!(waiting(&server), [] as [String; 0]);

    let ended = configure(&server, "desk-app", "[]");
    let said = stderr(&ended);
    assert_eq!(ended.status.code(), Some(1), "{said}");
    assert!(said.contains("NOT in the audit log"), "{said}");
    assert!(said.contains("launcher_enrolment"), "{said}");
    assert_eq!(enrolled(&server), 0);
    assert_eq!(waiting(&server).len(), 1);

    assert!(!configure(&server, "desk-app", COMMIT).status.success());
    assert_eq!(enrolled(&server), 0);
}
