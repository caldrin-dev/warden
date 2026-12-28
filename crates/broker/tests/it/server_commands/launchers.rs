//! `warden-server launcher configure|show|from-delegate`.

use std::io::Write as _;
use std::process::{Output, Stdio};

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use warden_broker::store;
use warden_broker::testkit::{break_audit_log, with_database};

use super::{Server, stderr, stdout, waiting, with_apps};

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

/// `count` entries that take `size` bytes as a list in compact JSON.
fn list_of(count: usize, size: usize) -> String {
    let entry = |i: usize, fill: usize| {
        let prefix = format!("/{i:04}{}", "x".repeat(fill));
        json!({"project":"33333333333333333333333333333333","repository":"example/service",
            "permission":{"kind":"api","service":"home-api","method":"GET","prefix":prefix}})
    };
    // Each entry has a comma after it or, the last one, the end of the list. The start is one more.
    let bare = entry(0, 0).to_string().len() + 1;
    let fill = size - 1 - count * bare;
    let list: Vec<Value> = (0..count)
        .map(|i| entry(i, fill / count + usize::from(i < fill % count)))
        .collect();
    let list = json!(list).to_string();
    assert_eq!(list.len(), size);
    list
}

/// The rows of the launchers, whole, and the audit log.
fn everything(server: &Server) -> (Vec<String>, String) {
    let rows = with_database(&server.path("db.sqlite"), async |pool| {
        sqlx::query_scalar(
            "SELECT row_to_json(p)::text FROM proxy_launcher_policy p
             UNION ALL SELECT row_to_json(l)::text FROM delegate_limits l ORDER BY 1",
        )
        .fetch_all(pool)
        .await
        .unwrap()
    });
    (rows, server.audit())
}

/// The digest in the audit log's last entry about an enrolment.
fn last_digest(server: &Server) -> Value {
    let log = server.audit();
    let last = log
        .lines()
        .rfind(|line| line.contains(r#""type":"launcher_enrolment""#))
        .unwrap();
    let last: Value = serde_json::from_str(last).unwrap();
    last["event"]["digest"].clone()
}

/// What `launcher show` prints is what `launcher configure` reads, also at the largest size, and
/// without its line feeds it is the text that the audit log has the digest of.
#[test]
fn what_show_prints_is_the_list_that_configure_takes() {
    let server = with_apps();
    let show = ["launcher", "show", "desk-app"];
    let empty = server.succeeds(&show);
    assert_eq!(stdout(&empty), "[]\n");

    let two = json!([
        {"project":"33333333333333333333333333333333","repository":"example/service",
            "repository_id":1001,"permission":{"kind":"fetch"}},
        {"project":"33333333333333333333333333333333","repository":"example/service",
            "permission":{"kind":"commit"}},
    ])
    .to_string();
    for input in [two, list_of(1024, 256 * 1024)] {
        let done = configure(&server, "desk-app", &input);
        assert!(done.status.success(), "{}", stderr(&done));
        let before = everything(&server);

        let shown = server.succeeds(&show);
        assert_eq!(stderr(&shown), "");
        let list = stdout(&shown);
        assert_eq!(everything(&server), before, "show changes nothing");
        let digest = hex::encode(Sha256::digest(list.replace('\n', "")));
        assert_eq!(last_digest(&server), json!(digest));

        let again = configure(&server, "desk-app", &list);
        assert!(again.status.success(), "{}", stderr(&again));
        assert_eq!(everything(&server).0, before.0);
        assert_eq!(last_digest(&server), json!(digest));
    }

    let refused = server.run(&["launcher", "show", "old-app"]);
    assert_eq!(refused.status.code(), Some(1));
    assert_eq!(stdout(&refused), "");
    let said = stderr(&refused);
    assert!(said.contains("no trusted app is named old-app"), "{said}");
}

/// The list alone is on standard output, so that it can go into a file or a pipe.
#[tokio::test]
async fn from_delegate_prints_the_list_and_apart_from_it_what_it_leaves_out() {
    let server = with_apps();
    let pool = store::open(&server.path("db.sqlite")).await.unwrap();
    sqlx::raw_sql(
        r#"INSERT INTO delegates (name, digest, created) VALUES ('controller', 'hash', 1);
           INSERT INTO delegate_limits (delegate, policy, revision) VALUES ('controller',
             '[{"project":"33333333-3333-4333-8333-333333333333","repository":"example/service",
                "permission":{"kind":"commit"}},
               {"project":"33333333-3333-4333-8333-333333333333","repository":"example/service",
                "session":"11111111-1111-4111-8111-111111111111","permission":{"kind":"commit"}}]',
             1)"#,
    )
    .execute(&pool)
    .await
    .unwrap();
    let before = everything(&server);

    let done = server.succeeds(&["launcher", "from-delegate", "controller"]);
    let list = stdout(&done);
    assert_eq!(
        list,
        "[\n{\"project\":\"33333333333343338333333333333333\",\"repository\":\"example/service\",\
         \"permission\":{\"kind\":\"commit\"}}\n]\n"
    );
    let said = stderr(&done);
    assert!(said.contains("left out"), "{said}");
    assert!(
        said.contains("11111111-1111-4111-8111-111111111111"),
        "{said}"
    );
    assert_eq!(everything(&server), before, "it changes nothing");
    assert!(configure(&server, "desk-app", &list).status.success());

    let refused = server.run(&["launcher", "from-delegate", "tablet"]);
    assert_eq!(refused.status.code(), Some(1));
    assert_eq!(stdout(&refused), "");
    let said = stderr(&refused);
    assert!(said.contains("unknown or revoked delegate"), "{said}");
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
