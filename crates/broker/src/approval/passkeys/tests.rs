use std::sync::Arc;

use sqlx::Row as _;
use url::Url;

use super::{PasskeyError, Passkeys, normalize_code, valid_label};
use crate::audit::AuditLog;
use crate::requests::SystemClock;

/// A passkey service over a fresh database holding one row `p1` whose
/// credential text is `"c0"` and whose counter is `counter`. `store_counter`
/// treats the credential as opaque text, so no real passkey is needed.
async fn service_with_passkey(
    dir: &tempfile::TempDir,
    counter: i64,
) -> (Passkeys, std::path::PathBuf) {
    let pool = crate::store::open(&dir.path().join("warden.db"))
        .await
        .unwrap();
    let audit_path = dir.path().join("audit.jsonl");
    let audit = Arc::new(AuditLog::open(&audit_path).await.unwrap());
    sqlx::query(
        "INSERT INTO passkeys (id, label, credential, created_at, counter) \
                 VALUES ('p1', 'l', 'c0', 1, $1)",
    )
    .bind(counter)
    .execute(&pool)
    .await
    .unwrap();
    let url = Url::parse("https://warden.example.test/").unwrap();
    let service = Passkeys::new(pool, audit, &url, Arc::new(SystemClock)).unwrap();
    (service, audit_path)
}

async fn row(service: &Passkeys) -> (String, i64) {
    let row = sqlx::query("SELECT credential, counter FROM passkeys WHERE id = 'p1'")
        .fetch_one(&service.pool)
        .await
        .unwrap();
    (row.get("credential"), row.get("counter"))
}

#[tokio::test]
async fn counter_not_lowered_by_late_finish() {
    let dir = tempfile::tempdir().unwrap();
    let (service, audit_path) = service_with_passkey(&dir, 0).await;
    // Two finishes verified against the same old credential; 5 lands
    // first, 3 arrives late.
    service.store_counter("p1", "c5", 5).await.unwrap();
    let late = service.store_counter("p1", "c3", 3).await;
    assert!(
        matches!(late, Err(PasskeyError::CounterRegressed)),
        "{late:?}"
    );
    assert_eq!(row(&service).await, ("c5".to_owned(), 5));
    // Replaying the stored counter is refused too.
    let replay = service.store_counter("p1", "c5b", 5).await;
    assert!(matches!(replay, Err(PasskeyError::CounterRegressed)));
    assert_eq!(row(&service).await, ("c5".to_owned(), 5));
    // A higher one still lands, and each refusal was audited.
    service.store_counter("p1", "c6", 6).await.unwrap();
    assert_eq!(row(&service).await, ("c6".to_owned(), 6));
    let log = std::fs::read_to_string(audit_path).unwrap();
    assert_eq!(log.matches("passkey_counter_regressed").count(), 2, "{log}");
}

#[tokio::test]
async fn counter_regression_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (service, _) = service_with_passkey(&dir, 4).await;
    // A non-zero authenticator reporting 0 is a regression as well.
    for counter in [0, 3, 4] {
        let refused = service.store_counter("p1", "bad", counter).await;
        assert!(
            matches!(refused, Err(PasskeyError::CounterRegressed)),
            "{counter}: {refused:?}"
        );
    }
    assert_eq!(row(&service).await, ("c0".to_owned(), 4));
    // A passkey removed meanwhile is not mistaken for a clone.
    let gone = service.store_counter("nope", "x", 9).await;
    assert!(matches!(gone, Err(PasskeyError::UnknownCredential)));
}

#[tokio::test]
async fn zero_counter_authenticators_still_work() {
    let dir = tempfile::tempdir().unwrap();
    let (service, audit_path) = service_with_passkey(&dir, 0).await;
    // Platform passkeys report 0 forever: accepted every time, with the
    // credential (backup flags) still stored.
    service.store_counter("p1", "c-a", 0).await.unwrap();
    service.store_counter("p1", "c-b", 0).await.unwrap();
    assert_eq!(row(&service).await, ("c-b".to_owned(), 0));
    // An authenticator that starts counting later is accepted.
    service.store_counter("p1", "c-c", 1).await.unwrap();
    assert_eq!(row(&service).await, ("c-c".to_owned(), 1));
    assert!(
        !std::fs::read_to_string(audit_path)
            .unwrap()
            .contains("passkey_counter_regressed")
    );
}

#[test]
fn codes_ignore_case_spaces_and_dashes() {
    assert_eq!(normalize_code(" abcd-efgh ijkl\n"), "ABCDEFGHIJKL");
}

#[test]
fn labels_are_trimmed_and_bounded() {
    assert_eq!(valid_label("  phone ").unwrap(), "phone");
    assert_eq!(valid_label(&"é".repeat(64)).unwrap().chars().count(), 64);
    for bad in ["", "  ", "a\u{7}b", "line\nbreak"] {
        assert!(
            matches!(valid_label(bad), Err(PasskeyError::BadLabel)),
            "{bad:?}"
        );
    }
    assert!(matches!(
        valid_label(&"é".repeat(65)),
        Err(PasskeyError::BadLabel)
    ));
}
