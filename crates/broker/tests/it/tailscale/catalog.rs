//! A tailnet in the approved catalog, which the real binary makes with `stage-catalog`.

use serde_json::json;
use wiremock::matchers::path;
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::common::own_database::OwnDatabase;

/// Stage a vault that holds one tailnet, with `tailnet` and one more field. Whether it was
/// accepted, and what was said.
async fn stage(tailnet: &str, kind: &str, more: (&str, &str)) -> (bool, String) {
    let summary = json!({"id": "tailnet1", "title": "tailnet-01", "tags": ["warden:tailscale"]});
    let mut item = summary.clone();
    item["version"] = json!(1);
    item["vault"] = json!({"id": "vault1"});
    item["fields"] = json!([
        {"id": "one", "type": "STRING", "label": "tailnet", "value": tailnet},
        {"id": "two", "type": "STRING", "label": "parent", "value": "TexampleCNTRL-k1CNTRL"},
        {"id": "three", "type": kind, "label": more.0, "value": more.1},
    ]);
    let server = MockServer::start().await;
    for (at, body) in [
        ("/v1/vaults", json!([{"id": "vault1", "name": "Warden"}])),
        ("/v1/vaults/vault1/items", json!([summary])),
        ("/v1/vaults/vault1/items/tailnet1", item),
    ] {
        Mock::given(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
    }
    let url = server.uri();
    let settings = [
        ("WARDEN_OP_CONNECT_URL", url.as_str()),
        ("WARDEN_OP_CONNECT_TOKEN", "connect-token"),
    ];
    let database = OwnDatabase::new().await;
    let output = database.run(&settings, &["stage-catalog", "--commit"]);
    let said = [output.stdout, output.stderr].concat();
    (output.status.success(), String::from_utf8(said).unwrap())
}

/// Staging reads each item back from the catalog, as the broker does.
#[tokio::test(flavor = "multi_thread")]
async fn a_tailnet_is_staged_without_a_credential() {
    let note = ("description", "the lab");
    let (staged, said) = stage("example.ts.net", "STRING", note).await;
    assert!(staged && said.contains("revision "), "{said}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_tailnet_that_cannot_be_used_is_not_staged() {
    let note = ("description", "the lab");
    let (staged, said) = stage("../keys", "STRING", note).await;
    assert!(!staged, "{said}");
    // It is always at Tailscale.
    let elsewhere = ("origin", "https://api.example.org");
    let (staged, said) = stage("example.ts.net", "URL", elsewhere).await;
    assert!(!staged, "{said}");
    // A secret has no place in it, whatever its label.
    let (staged, said) = stage("example.ts.net", "CONCEALED", note).await;
    assert!(!staged && !said.contains("the lab"), "{said}");
}
