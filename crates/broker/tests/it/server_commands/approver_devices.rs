//! `warden-server approver-device list` and `remove`.

use warden_broker::store;
use warden_broker::testkit::{SoftDevice, break_audit_log, with_database};

use super::{Server, stderr, stdout, waiting, with_apps};

const LIVE: &str = "00112233445566778899aabbccddeeff";
const REMOVED: &str = "ffeeddccbbaa99887766554433221100";

/// The apps of [`with_apps`], and two phones that `desk-app` enrolled, one of them removed.
fn with_phones() -> Server {
    let server = with_apps();
    with_database(&server.path("db.sqlite"), async |pool| {
        for (id, label, removed_at) in [(LIVE, "Test phone", None), (REMOVED, "Old phone", Some(5))]
        {
            sqlx::query(
                "INSERT INTO approver_devices
                     (id, kind, label, public_key, receipt_key, app_id, passkey_id, created_at,
                      removed_at)
                 VALUES ($1, 'phone', $2, $3, 'SHA256:receipt',
                         '0123456789abcdef0123456789abcdef', 'p', 1, $4)",
            )
            .bind(id)
            .bind(label)
            .bind(SoftDevice::new().public().sec1().as_slice())
            .bind(removed_at.map(i64::from))
            .execute(pool)
            .await
            .unwrap();
        }
    });
    server
}

fn listed(server: &Server) -> String {
    stdout(&server.succeeds(&["approver-device", "list"]))
}

#[test]
fn removing_an_approver_device_ends_it_and_is_on_record() {
    let server = with_phones();
    let before = listed(&server);
    let lines: Vec<Vec<&str>> = before.lines().map(|l| l.split('\t').collect()).collect();
    assert_eq!(lines.len(), 2, "{before}");
    for (line, id, state, label) in [
        (&lines[0], LIVE, "trusted", "Test phone"),
        (&lines[1], REMOVED, "removed@5", "Old phone"),
    ] {
        assert_eq!(line[..3], [id, "created@1", state], "{before}");
        assert_eq!(line[3].len(), 64, "{before}");
        assert_eq!(line[4..], ["SHA256:receipt", "desk-app", label], "{before}");
    }

    let removed = server.succeeds(&["approver-device", "remove", LIVE]);
    let said = stderr(&removed);
    assert!(said.contains(LIVE), "{said}");
    assert!(!listed(&server).contains("\ttrusted\t"));
    let unknown = "0".repeat(32);
    for id in [LIVE, REMOVED, &unknown] {
        let again = server.run(&["approver-device", "remove", id]);
        assert_eq!(again.status.code(), Some(1), "{id}");
        let said = stderr(&again);
        assert!(said.contains("is enrolled"), "{said}");
    }
    assert!(listed(&server).contains("\tremoved@5\t"));
    assert_eq!(server.audited("approver_device_removed"), 1);
    assert_eq!(waiting(&server), [] as [String; 0]);
}

/// Four rules: one that the phone saved and one that it saved before the owner paused it, one
/// that a passkey saved and one that another phone did. The first cannot be read, which does not
/// hide it.
const RULES: &str = "INSERT INTO automatic_rules (id, agent, repository, extras, revision, state,
                                                  generation)
     VALUES ('00000000000000000000000000000001', 'build-agent', 'a', '', 1, 'enabled', 1),
            ('00000000000000000000000000000002', 'build-agent', 'b', '', 1, 'paused', 1),
            ('00000000000000000000000000000003', 'build-agent', 'c', '', 1, 'enabled', 1),
            ('00000000000000000000000000000004', 'build-agent', 'd', '', 1, 'enabled', 1);
     INSERT INTO automatic_rule_versions (rule_id, revision, scope, passkey_id,
                                          approver_device_id, created_at)
     VALUES ('00000000000000000000000000000001', 1, '{}', NULL,
             '00112233445566778899aabbccddeeff', 1),
            ('00000000000000000000000000000002', 1, '{}', NULL,
             '00112233445566778899aabbccddeeff', 1),
            ('00000000000000000000000000000003', 1, '{}', 'p', NULL, 1),
            ('00000000000000000000000000000004', 1, '{}', NULL,
             'ffeeddccbbaa99887766554433221100', 1)";

/// What removing a phone does not end, which the command says each time.
const STAYS: &str = "Removing a phone ends neither the rules it saved nor the access it approved. \
                     End those on Access.";

#[test]
fn removing_an_approver_device_lists_the_rules_that_it_leaves() {
    let server = with_phones();
    server.change(RULES);
    let removed = server.succeeds(&["approver-device", "remove", LIVE]);
    let said = stderr(&removed);
    for part in [
        "1 rule that it saved still approves requests",
        "build-agent has a rule that cannot be read",
        "/grants",
        STAYS,
    ] {
        assert_eq!(said.matches(part).count(), 1, "{part}: {said}");
    }

    let without = with_phones();
    let removed = without.succeeds(&["approver-device", "remove", LIVE]);
    let said = stderr(&removed);
    assert!(!said.contains("that it saved"), "{said}");
    assert_eq!(said.matches(STAYS).count(), 1, "{said}");
}

/// The phone is removed all the same, and the owner is told where to look.
#[test]
fn removing_an_approver_device_says_that_its_rules_cannot_be_listed() {
    let server = with_phones();
    server.change("ALTER TABLE automatic_rule_versions RENAME COLUMN created_at TO out_of_reach");
    let removed = server.succeeds(&["approver-device", "remove", LIVE]);
    let said = stderr(&removed);
    for part in ["cannot be listed", "Saved rules", "/grants", STAYS] {
        assert_eq!(said.matches(part).count(), 1, "{part}: {said}");
    }
    assert!(!listed(&server).contains("\ttrusted\t"));
    assert_eq!(server.audited("approver_device_removed"), 1);
}

/// As for an app: nothing about the log can keep the phone.
#[tokio::test]
async fn an_approver_device_is_removed_even_if_the_audit_log_cannot_be_opened() {
    let server = with_phones();
    break_audit_log(&store::open(&server.path("db.sqlite")).await.unwrap()).await;
    let output = server.run(&["approver-device", "remove", LIVE]);
    assert_eq!(output.status.code(), Some(1));
    let said = stderr(&output);
    assert!(said.contains("NOT in the audit log"), "{said}");
    assert!(said.contains("approver_device_removed"), "{said}");
    assert_eq!(waiting(&server).len(), 1);
    assert!(!listed(&server).contains("\ttrusted\t"));
}
