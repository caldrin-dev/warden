//! Entries of older versions are read, and written again, byte for byte.

use super::AuditEvent;
use crate::audit::verify_file;

/// Two chained lines as 0.27.0 wrote them, before `by` and `committer`. The
/// hashes were computed apart from this code.
const V0_27_0: &str = r#"{"seq":1,"ts":1800000000,"prev":"0000000000000000000000000000000000000000000000000000000000000000","event":{"type":"request_created","id":"00112233445566778899aabbccddeeff","agent":"build-agent","fingerprint":"42d5-403c-c2f0","summary":"commit signing for 30d: sign my commits"},"hash":"c78234784bb8c6c4fed5c8bd221a6b30ca2676f75fd05eaf36b15bbe6a00f33e"}
{"seq":2,"ts":1800000000,"prev":"c78234784bb8c6c4fed5c8bd221a6b30ca2676f75fd05eaf36b15bbe6a00f33e","event":{"type":"commit_signed","grant_id":"00112233445566778899aabbccddeeff","agent":"build-agent","commit":"2222222222222222222222222222222222222222","payload_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","parents":["1111111111111111111111111111111111111111"],"tree":"4b825dc642cb6eb9a060e54bf8d69288fbee4904","author":"build-agent <build-agent@example.com> 1800000000 +0000","key_fingerprint":"SHA256:example"},"hash":"5b132eff0618151d72552886e0247073f016074c09613823d415328a41cf42d9"}
"#;

/// Each hash covers the event as written again, so this fails if an old entry
/// gains, loses or reorders a byte.
#[test]
fn a_v0_27_0_log_still_verifies() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.jsonl");
    std::fs::write(&path, V0_27_0).unwrap();
    assert_eq!(verify_file(&path).unwrap().seq, 2);
}

/// The fields of these entries moved to types of their own after 0.38.0.
#[test]
fn an_entry_for_a_daily_limit_of_0_38_0_is_written_again_as_it_was() {
    const HOLDER: &str = "00112233445566778899aabbccddeeff";
    for (kind, holder) in [
        ("commit_signing_limit", "grant_id"),
        ("proxy_call_limit", "grant_id"),
        ("relay_session_limit", "grant_id"),
        ("launch_call_limit", "rule_id"),
    ] {
        for entry in [
            format!(
                r#"{{"type":"{kind}_reached","{holder}":"{HOLDER}","agent":"build-agent","limit":5}}"#
            ),
            format!(r#"{{"type":"{kind}_notified","{holder}":"{HOLDER}","channel":"ntfy"}}"#),
        ] {
            let event: AuditEvent = serde_json::from_str(&entry).unwrap();
            assert_eq!(serde_json::to_string(&event).unwrap(), entry);
        }
    }
}

/// An app came to the entry of a stopped rule later, and only for the rules it stops itself.
#[test]
fn an_entry_for_a_stopped_rule_has_the_app_only_if_one_stopped_it() {
    const WITHOUT: &str = r#"{"type":"automatic_rule_stopped","rule_id":"00112233445566778899aabbccddeeff","revision":1,"deleted":false,"needs_review":false}"#;
    let app = r#"false,"app_id":"ffeeddccbbaa99887766554433221100","app":"desk-app"}"#;
    let by_app = WITHOUT.replace("false}", app);
    for entry in [WITHOUT, by_app.as_str()] {
        let event: AuditEvent = serde_json::from_str(entry).unwrap();
        assert_eq!(serde_json::to_string(&event).unwrap(), entry);
    }
}

/// 0.28.0 wrote the approval of an API grant without its methods.
#[test]
fn an_approved_entry_of_0_28_0_is_written_again_as_it_was() {
    let entry = r#"{"type":"approved","id":"00112233445566778899aabbccddeeff","grant_id":"ffeeddccbbaa99887766554433221100","window_secs":1800,"passkey_id":"passkey"}"#;
    let event: AuditEvent = serde_json::from_str(entry).unwrap();
    assert_eq!(serde_json::to_string(&event).unwrap(), entry);
}
