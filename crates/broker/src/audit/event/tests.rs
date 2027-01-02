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

/// The entries of automatic approval rules, of trusted apps, of approver devices and of proxied
/// calls, as they were written while their fields were part of `AuditEvent` itself. Each has every
/// field that its event can leave out or write as null, both ways.
const FIELDS_ONCE_IN_THE_EVENT: &[&str] = &[
    r#"{"type":"permission_approved","id":"00112233445566778899aabbccddeeff","rule_id":"ffeeddccbbaa99887766554433221100","revision":1,"until":1800000000,"passkey_id":"passkey"}"#,
    r#"{"type":"permission_approved","id":"00112233445566778899aabbccddeeff","rule_id":"ffeeddccbbaa99887766554433221100","revision":1,"passkey_id":"passkey"}"#,
    r#"{"type":"permission_approved","id":"00112233445566778899aabbccddeeff","rule_id":"ffeeddccbbaa99887766554433221100","revision":1,"until":1800000000,"approver_device_id":"0123456789abcdef0123456789abcdef"}"#,
    r#"{"type":"permission_approved","id":"00112233445566778899aabbccddeeff","rule_id":"ffeeddccbbaa99887766554433221100","revision":1,"approver_device_id":"0123456789abcdef0123456789abcdef"}"#,
    r#"{"type":"automatic_rule_enabled","rule_id":"ffeeddccbbaa99887766554433221100","revision":2,"passkey_id":"passkey","scope":"build-agent: commit signing for 30d"}"#,
    r#"{"type":"automatic_rule_enabled","rule_id":"ffeeddccbbaa99887766554433221100","revision":2,"approver_device_id":"0123456789abcdef0123456789abcdef","scope":"build-agent: commit signing for 30d"}"#,
    r#"{"type":"automatic_rule_stopped","rule_id":"ffeeddccbbaa99887766554433221100","revision":0,"deleted":true,"needs_review":false}"#,
    r#"{"type":"automatic_rule_stopped","rule_id":"ffeeddccbbaa99887766554433221100","revision":2,"deleted":false,"needs_review":true}"#,
    r#"{"type":"automatic_rule_stopped","rule_id":"ffeeddccbbaa99887766554433221100","revision":2,"deleted":true,"needs_review":false,"app_id":"0123456789abcdef0123456789abcdef","app":"desk-app"}"#,
    r#"{"type":"automatically_approved","id":"00112233445566778899aabbccddeeff","grant_id":"0123456789abcdef0123456789abcdef","rule_id":"ffeeddccbbaa99887766554433221100","revision":2,"requested_secs":3600,"granted_secs":1800,"permissions":"contents:read","reused":false}"#,
    r#"{"type":"automatically_approved","id":"00112233445566778899aabbccddeeff","grant_id":"0123456789abcdef0123456789abcdef","rule_id":"ffeeddccbbaa99887766554433221100","revision":2,"requested_secs":1800,"granted_secs":1800,"permissions":"contents:read","reused":true}"#,
    r#"{"type":"github_rule_reduced","rule_id":"ffeeddccbbaa99887766554433221100","revision":2,"permissions":"contents:read"}"#,
    r#"{"type":"trusted_app_enabled","id":"00112233445566778899aabbccddeeff","app_id":"0123456789abcdef0123456789abcdef","app":"desk-app","role":"launcher","key_fingerprint":"SHA256:example","ends_at":1800000000,"passkey_id":"passkey"}"#,
    r#"{"type":"trusted_app_enabled","id":"00112233445566778899aabbccddeeff","app_id":"0123456789abcdef0123456789abcdef","app":"desk-app","role":"approval_screen","key_fingerprint":"SHA256:example","ends_at":1800000000,"passkey_id":"passkey"}"#,
    r#"{"type":"trusted_app_removed","app_id":"0123456789abcdef0123456789abcdef","app":"desk-app","role":null}"#,
    r#"{"type":"trusted_app_removed","app_id":"0123456789abcdef0123456789abcdef","app":"desk-app","role":"launcher"}"#,
    r#"{"type":"trusted_app_removed","app_id":"0123456789abcdef0123456789abcdef","app":"desk-app","role":"approval_screen"}"#,
    r#"{"type":"approver_device_enrolled","device_id":"0123456789abcdef0123456789abcdef","label":"example phone","key_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","app":"desk-app","passkey_id":"passkey"}"#,
    r#"{"type":"approver_device_removed","device_id":"0123456789abcdef0123456789abcdef"}"#,
    r#"{"type":"approver_device_removed","device_id":"0123456789abcdef0123456789abcdef","app":"desk-app"}"#,
    r#"{"type":"proxy_call_started","grant_id":"0123456789abcdef0123456789abcdef","method":"GET","url":"https://api.example.com/items"}"#,
    r#"{"type":"proxy_call","grant_id":"0123456789abcdef0123456789abcdef","method":"GET","url":"https://api.example.com/items","status":200,"response_bytes":512,"redactions":1,"outcome":"ok"}"#,
    r#"{"type":"proxy_call","grant_id":"0123456789abcdef0123456789abcdef","method":"invalid","url":"invalid","status":null,"response_bytes":0,"redactions":0,"outcome":"refused"}"#,
    r#"{"type":"proxy_call","grant_id":"0123456789abcdef0123456789abcdef","method":"POST","url":"https://api.example.com/items","status":null,"response_bytes":0,"redactions":0,"outcome":"grant revoked during the call","aborted":"revoked"}"#,
    r#"{"type":"proxy_call","grant_id":"0123456789abcdef0123456789abcdef","method":"GET","url":"https://api.example.com/items","status":200,"response_bytes":512,"redactions":0,"outcome":"grant expired during the call","aborted":"expired"}"#,
    r#"{"type":"proxy_call","grant_id":"0123456789abcdef0123456789abcdef","method":"GET","url":"https://api.example.com/items","status":200,"response_bytes":512,"redactions":0,"outcome":"grant state unavailable during the call","aborted":"grant_state_unavailable"}"#,
];

/// A stored line is refused unless it is written again as it was, and each hash covers those bytes.
#[test]
fn entries_whose_fields_moved_to_types_of_their_own_are_written_again_as_they_were() {
    for entry in FIELDS_ONCE_IN_THE_EVENT {
        let event: AuditEvent = serde_json::from_str(entry).unwrap();
        assert_eq!(&serde_json::to_string(&event).unwrap(), entry);

        let fields = entry.strip_suffix('}').unwrap();
        let added = format!(r#"{fields},"added":1}}"#);
        let refusal = serde_json::from_str::<AuditEvent>(&added)
            .unwrap_err()
            .to_string();
        assert!(
            refusal.starts_with("unknown field `added`"),
            "{added}: {refusal}"
        );
    }
}
