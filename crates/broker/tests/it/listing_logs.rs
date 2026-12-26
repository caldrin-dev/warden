//! An item left out of the listing is logged with the reason, and never with a value
//! of the item. nextest gives it a process of its own, which it needs: the
//! subscriber is the whole process's, because the local backend reads its files on
//! another thread.

use std::io;
use std::sync::{Arc, Mutex};

use secrecy::SecretString;
use serde_json::json;
use url::Url;
use warden_broker::audit::AuditLog;
use warden_broker::policy::{LocalBackend, OnePasswordConnect, SecretBackend as _};
use warden_broker::testkit::HttpsUpstream;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::local_backend_support;
use local_backend_support::{CREDENTIAL, Files, api_entry, backend_audit};

const VAULT: &str = "vault0000000000000000000a1";
const ITEM: &str = "api00000000000000000000g00";
/// Not a valid prefix, and must not be repeated either.
const BAD_PREFIX: &str = "/do-not-repeat/%E9";
const REASON: &str = "item \"svc\": field \"path_prefix\": must hold only";

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl io::Write for Logs {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Logs {
    /// What was logged since the last call.
    fn take(&self) -> String {
        String::from_utf8(std::mem::take(&mut *self.0.lock().unwrap())).unwrap()
    }
}

fn assert_reason_only(logged: &str) {
    assert!(logged.contains("item left out of the listing"), "{logged}");
    assert!(logged.contains(REASON), "{logged}");
    assert!(!logged.contains(CREDENTIAL), "the credential is logged");
    assert!(!logged.contains("do-not-repeat"), "a value is logged");
}

/// A Connect server whose only item is an API secret with [`BAD_PREFIX`].
async fn connect() -> MockServer {
    let server = MockServer::start().await;
    let item = json!({
        "id": ITEM, "title": "svc", "vault": {"id": VAULT}, "tags": ["warden:api-secret"],
        "urls": [{"primary": true, "href": "https://api.example.com"}],
        "fields": [
            {"id": "credential", "label": "credential", "value": CREDENTIAL},
            {"id": "f1", "label": "path_prefix", "value": BAD_PREFIX},
        ],
    });
    for (at, body) in [
        (
            "/v1/vaults".to_owned(),
            json!([{"id": VAULT, "name": "Warden"}]),
        ),
        (format!("/v1/vaults/{VAULT}/items"), json!([item])),
        (format!("/v1/vaults/{VAULT}/items/{ITEM}"), item.clone()),
    ] {
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
    }
    server
}

#[tokio::test]
async fn an_item_left_out_is_logged_with_its_reason_and_no_value() {
    let logs = Logs::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer({
            let logs = logs.clone();
            move || logs.clone()
        })
        .with_ansi(false)
        .with_max_level(tracing::Level::WARN)
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();

    let server = connect().await;
    let backend = OnePasswordConnect::new(
        Url::parse(&server.uri()).unwrap(),
        SecretString::from("test-connect-token".to_owned()),
        "Warden".to_owned(),
    )
    .unwrap();
    assert!(backend.list_api_secrets().await.unwrap().is_empty());
    assert_reason_only(&logs.take());

    let upstream = HttpsUpstream::start().await;
    let files = Files::new();
    files.policy(&api_entry(&upstream, ""));
    files.secret("svc-token", CREDENTIAL);
    let audit = AuditLog::open(&local_backend_support::backend_database(&files).await)
        .await
        .unwrap();
    let backend = LocalBackend::open(&files.settings, Arc::new(audit))
        .await
        .unwrap();
    // The server does not start on such an entry; it can only appear later.
    files.policy(&api_entry(
        &upstream,
        &format!("path_prefix = \"{BAD_PREFIX}\""),
    ));
    assert!(backend.list_api_secrets().await.unwrap().is_empty());
    assert_reason_only(&logs.take());
    assert!(!backend_audit(&files).await.contains(CREDENTIAL));
}
