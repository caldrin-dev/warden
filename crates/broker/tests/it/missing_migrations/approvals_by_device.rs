//! A database without 0017, which lets an approver device stand behind a rule and a call.

use sqlx::postgres::PgQueryResult;

use super::{
    APP_LAUNCHES, BY_DEVICE, BrokerLease, ENROLMENT, GIVING, LAUNCH_CALL_USES, LAUNCH_CALLS,
    LAUNCHER_RULES, LEFT_CALLS, NOT_FIRST, REMOVE_PASSKEY, Server, UNDO_CHILDREN, UNDO_DEVICES,
    undo_app_launches, undo_by_device, undo_enrolment, undo_launch_call_uses, undo_launch_calls,
    undo_launcher_rules, undo_left_calls, with_database,
};

const UNDO_BY_DEVICE: &str = concat!(
    undo_by_device!(),
    "ALTER TABLE broker_identity DROP CONSTRAINT broker_identity_version_check; \
     UPDATE broker_identity SET version = 8; \
     ALTER TABLE broker_identity \
         ADD CONSTRAINT broker_identity_version_check CHECK (version = 8)"
);

const PHONE_ID: &str = "00112233445566778899aabbccddeeff";
/// The phone [`PHONE_ID`], whose enrolment an app carried.
const PHONE: &str = "INSERT INTO trusted_apps (id, name, public_key, key_fingerprint, created_at)
         VALUES ('app', 'phone-app', 'key', 'SHA256:one', 1);
     INSERT INTO approver_devices (id, kind, label, public_key, receipt_key, app_id, passkey_id,
                                   created_at)
         SELECT '00112233445566778899aabbccddeeff', 'phone', 'Test phone',
                decode(repeat(md5(random()::text), 4) || '00', 'hex'), 'SHA256:receipt', 'app',
                'passkey-1', 1";

#[test]
fn without_0017_a_change_that_gives_access_names_it_and_the_others_work() {
    let server = Server::new(&[UNDO_BY_DEVICE]);
    for args in GIVING {
        server.names(args, "0017_approvals_by_device.sql");
    }
    server.succeeds(&["audit", "verify"]);
    server.succeeds(&["app", "list"]);
    server.succeeds(&["approver-device", "list"]);
    // No phone could save a rule yet, so there is none to list.
    server.change(PHONE);
    let removed = server.run(&["approver-device", "remove", PHONE_ID]);
    assert!(removed.status.success(), "{removed:?}");
    let said = String::from_utf8_lossy(&removed.stderr);
    assert!(!said.contains("rule"), "{said}");
    server.succeeds(REMOVE_PASSKEY);
    server.succeeds(&["agent", "revoke", "bot"]);
    server.change(BY_DEVICE);
    server.change(ENROLMENT);
    server.change(APP_LAUNCHES);
    server.change(LAUNCH_CALLS);
    server.change(LAUNCH_CALL_USES);
    server.change(LAUNCHER_RULES);
    server.change(LEFT_CALLS);
    server.succeeds(&["agent", "add", "other"]);
}

#[test]
fn the_database_refuses_0017_where_it_does_not_belong() {
    let version = "SELECT version FROM broker_identity";
    Server::new(&[]).refuses(BY_DEVICE, "already applied");
    for (undo, left) in [(UNDO_DEVICES, 7), (UNDO_CHILDREN, 6)] {
        let earlier = Server::new(&[undo]);
        earlier.refuses(BY_DEVICE, "lacks migration 0016");
        assert_eq!(earlier.count(version), left);
    }

    let server = Server::new(&[UNDO_BY_DEVICE]);
    // An earlier broker would serve on beside it until it loses its connections.
    with_database(&server.db(), async |pool| {
        let running = BrokerLease::claim(pool, || ()).await.unwrap();
        server.refuses(BY_DEVICE, "a broker");
        drop(running);
    });
    for path in NOT_FIRST {
        server.refuses_after(path, BY_DEVICE, "put the state schema");
    }
    assert_eq!(server.count(version), 8);
    let added = "SELECT count(*) FROM pg_attribute WHERE attname = 'approver_device_id'
                 AND attrelid IN ('automatic_rule_versions'::regclass,
                                  'proxy_operations'::regclass) AND NOT attisdropped";
    assert_eq!(server.count(added), 0);
}

/// A database made by 0001 to 0016 and one made with 0017 have the same.
#[test]
fn applying_0017_leaves_what_a_new_database_has() {
    let new = Server::new(&[]).schema();
    let earlier = Server::new(&[UNDO_BY_DEVICE]);
    assert_ne!(earlier.schema(), new);
    earlier.change(BY_DEVICE);
    earlier.change(ENROLMENT);
    earlier.change(APP_LAUNCHES);
    earlier.change(LAUNCH_CALLS);
    earlier.change(LAUNCH_CALL_USES);
    earlier.change(LAUNCHER_RULES);
    earlier.change(LEFT_CALLS);
    assert_eq!(earlier.schema(), new);
    for line in [
        "automatic_rule_versions_approver_device_id_fkey FOREIGN KEY",
        "proxy_operations_approver_device_id_fkey FOREIGN KEY",
        "requests_approver_device_id_fkey FOREIGN KEY",
        "requests_denied_app_id_fkey FOREIGN KEY",
        // Only a passkey trusts an app or an approver device.
        "trusted_app_roles passkey_id text NO",
        "approver_devices passkey_id text NO",
    ] {
        assert!(new.iter().any(|has| has.starts_with(line)), "{new:#?}");
    }
    for table in ["trusted_app_roles", "approver_devices"] {
        let column = format!("{table} approver_device_id ");
        assert!(!new.iter().any(|has| has.starts_with(&column)), "{new:#?}");
    }
}

/// Exactly one of the two stands behind a rule and a call, and what stood behind them stays.
#[test]
fn a_rule_and_a_call_have_one_approver() {
    let rule = "INSERT INTO automatic_rules (id, agent, repository, extras, revision, state,
                                             generation)
                VALUES ('rule', 'bot', 'nas', '', 1, 'enabled', 1);
                INSERT INTO automatic_rule_versions (rule_id, revision, scope, passkey_id,
                                                     created_at)
                VALUES ('rule', 1, '{}', 'passkey-1', 1)";
    let server = Server::new(&[UNDO_BY_DEVICE, rule, BY_DEVICE, PHONE]);
    let kept = "SELECT count(*) FROM automatic_rule_versions
                WHERE passkey_id = 'passkey-1' AND approver_device_id IS NULL";
    assert_eq!(server.count(kept), 1);

    with_database(&server.db(), async |pool| {
        let rule = "INSERT INTO automatic_rule_versions
                        (rule_id, revision, scope, created_at, passkey_id, approver_device_id)
                    VALUES ('rule', $1, '{}', 1, $2, $3)";
        let call = "INSERT INTO proxy_operations
                        (operation, nonce, principal, generation, revision, envelope, digest, phase,
                         changed, live_until, parent, deployment, passkey_id, approver_device_id)
                    VALUES ($1::bigint::text, $1::bigint::text, 'agent:bot', 'launch', 1, '',
                            repeat('0', 64), 'approved', 1, 2, $1::bigint::text, false, $2, $3)";
        let (passkey, phone) = (Some("passkey-1"), Some(PHONE_ID));
        for (sql, limit) in [
            (rule, "automatic_rule_versions_approver"),
            (call, "proxy_operations_approver"),
        ] {
            for (row, passkey, phone, refused_by) in [
                (2_i64, passkey, None, None),
                (3, None, phone, None),
                (4, passkey, phone, Some(limit.to_owned())),
                (5, None, None, Some(limit.to_owned())),
                (
                    6,
                    None,
                    Some("unknown"),
                    Some(format!("{limit}_device_id_fkey")),
                ),
            ] {
                let stored = sqlx::query(sql)
                    .bind(row)
                    .bind(passkey)
                    .bind(phone)
                    .execute(pool)
                    .await;
                assert_eq!(refused_for(stored), refused_by, "{limit}: row {row}");
            }
        }
    });
}

/// The constraint that refused a change, if one did.
fn refused_for(changed: Result<PgQueryResult, sqlx::Error>) -> Option<String> {
    changed.err().map(|refused| {
        let refused = refused.into_database_error().unwrap();
        refused.constraint().unwrap_or(refused.message()).to_owned()
    })
}

/// It was approved by a phone, denied in an app, or decided on warden's own page.
#[test]
fn a_request_is_decided_through_one_thing_at_most() {
    let request = "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body,
                                         approval_token_hash, status, created_at, expires_at)
                   VALUES ('asked', 'bot', 'fp', 'asked', '{}', 'asked', 'approved', 1, 2)";
    let server = Server::new(&[UNDO_BY_DEVICE, request, BY_DEVICE, PHONE]);
    with_database(&server.db(), async |pool| {
        let (phone, app) = (Some(PHONE_ID), Some("app"));
        let limit = Some("requests_decided_through".to_owned());
        for (phone, app, refused_by) in [
            (None, None, None),
            (phone, None, None),
            (None, app, None),
            (phone, app, limit),
        ] {
            let decided = "UPDATE requests SET approver_device_id = $1, denied_app_id = $2";
            let decided = sqlx::query(decided).bind(phone).bind(app).execute(pool);
            assert_eq!(refused_for(decided.await), refused_by, "{phone:?} {app:?}");
        }
    });
}
