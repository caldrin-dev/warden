//! `warden-server issuer files`, the real binary, on a catalog that `stage-catalog` made.

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Output;

use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use wiremock::matchers::path;
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::common::own_database::{OwnDatabase, run_server};

const URL: &str = "https://issuer.example.org";
const TOKEN: &str = "connect-token-do-not-leak-0123456789";
const CATALOG: &str = include_str!("../../postgres/0002_catalog.sql");
const KINDS: &str = include_str!("../../postgres/0013_federation_kinds.sql");

/// A Connect server whose vault holds one item, the issuer with `key`.
async fn connect(key: &str) -> MockServer {
    let summary = json!({"id": "issuer1", "title": "issuer", "tags": ["warden:issuer"]});
    let mut item = summary.clone();
    item["version"] = json!(1);
    item["vault"] = json!({"id": "vault1"});
    item["fields"] = json!([
        {"id": "url", "type": "STRING", "label": "issuer", "value": URL},
        {"id": "signer", "type": "CONCEALED", "label": "jwt_key", "value": key},
    ]);
    let server = MockServer::start().await;
    for (at, body) in [
        ("/v1/vaults", json!([{"id": "vault1", "name": "Warden"}])),
        ("/v1/vaults/vault1/items", json!([summary])),
        ("/v1/vaults/vault1/items/issuer1", item),
    ] {
        Mock::given(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
    }
    server
}

fn said(output: &Output) -> String {
    String::from_utf8([&output.stdout[..], &output.stderr[..]].concat()).unwrap()
}

fn read(path: &Path) -> Value {
    let mode = fs::metadata(path).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o644, "{}", path.display());
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn issuer_files_writes_both_files() {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
    let next = rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
    let server = connect(&key.serialize_pem()).await;
    let database = OwnDatabase::new().await;
    let url = server.uri();
    let mut settings = vec![
        ("WARDEN_OP_CONNECT_URL", url.as_str()),
        ("WARDEN_OP_CONNECT_TOKEN", TOKEN),
    ];
    let staged = database.run(&settings, &["stage-catalog", "--commit"]);
    assert!(staged.status.success(), "{}", said(&staged));
    let staged = said(&staged);
    let revision = staged
        .lines()
        .find_map(|line| line.strip_prefix("revision "));
    settings.push(("WARDEN_CATALOG_REVISION", revision.unwrap()));

    let dir = tempfile::tempdir().unwrap();
    let shown = dir.path().join("public").display().to_string();
    let files = dir.path().join("public/.well-known");
    let keys = files.join("jwks.json");
    let secret = key.serialize_pem().lines().nth(1).unwrap().to_owned();
    let write = |also: &[&str]| {
        let output = database.run(&settings, &[&["issuer", "files", &shown], also].concat());
        assert!(!said(&output).contains(&secret), "{}", said(&output));
        output
    };
    let output = write(&[]);
    assert!(output.status.success(), "{}", said(&output));
    assert_eq!(output.stdout, format!("{URL}\n").as_bytes());
    // Another user's web server reads them, whatever the umask of who writes them.
    for made in [files.parent().unwrap(), &files] {
        let mode = fs::metadata(made).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o755, "{}", made.display());
    }
    let discovery = read(&files.join("openid-configuration"));
    assert_eq!(discovery["issuer"], URL);
    assert_eq!(
        discovery["jwks_uri"],
        format!("{URL}/.well-known/jwks.json")
    );
    let alone = read(&keys);
    assert_eq!(alone["keys"].as_array().unwrap().len(), 1);

    // The next key beside it, then a refusal that changes nothing.
    let public = dir.path().join("next.pem");
    fs::write(&public, next.public_key_pem()).unwrap();
    let public = public.display().to_string();
    let output = write(&["--also", &public]);
    assert!(output.status.success(), "{}", said(&output));
    let both = read(&keys);
    assert_eq!(both["keys"].as_array().unwrap().len(), 2);
    assert_eq!(both["keys"][0], alone["keys"][0]);
    fs::write(&public, next.serialize_pem()).unwrap();
    let output = write(&["--also", &public]);
    assert!(!output.status.success());
    assert!(said(&output).contains("private key"), "{}", said(&output));
    assert_eq!(read(&keys), both);

    // And without it, in place of the files that are there.
    assert!(write(&[]).status.success());
    assert_eq!(read(&keys), alone);
    assert_eq!(fs::read_dir(&files).unwrap().count(), 2);
}

/// Each names the tag, and no file is written.
#[tokio::test(flavor = "multi_thread")]
async fn no_issuer_or_two_of_them_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let shown = dir.path().display().to_string();
    let args = ["issuer", "files", &shown];
    let refused = |output: &Output| {
        assert!(!output.status.success(), "{}", said(output));
        assert!(said(output).contains("warden:issuer"), "{}", said(output));
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    };
    // The catalog is read from the database, and says enough without Connect.
    let settings = |revision| {
        [
            ("WARDEN_OP_CONNECT_URL", "http://127.0.0.1:9"),
            ("WARDEN_OP_CONNECT_TOKEN", TOKEN),
            ("WARDEN_CATALOG_REVISION", revision),
        ]
    };
    // The one that the other tests share has only a certificate authority.
    refused(&run_server(&settings(crate::doctor::REVISION), &args, &[]));

    let database = OwnDatabase::new().await;
    for sql in [
        CATALOG,
        KINDS,
        r#"INSERT INTO warden_catalog.entries SELECT id, 'vault1', 'warden:issuer', id,
               '{"issuer":"https://issuer.example.org"}' FROM unnest(ARRAY['one','two']) id;
           INSERT INTO warden_catalog.bindings
               SELECT item_id, 'jwt_key', 'signer', 'CONCEALED' FROM warden_catalog.entries"#,
    ] {
        database.change(sql).await;
    }
    let entry = |id: &str| {
        format!(
            r#""{id}":{{"vault":"vault1","name":"{id}","kind":"warden:issuer","policy":{{"issuer":"{URL}"}},"slots":{{"jwt_key":["signer","CONCEALED"]}}}}"#
        )
    };
    let catalog = format!("{{{},{}}}", entry("one"), entry("two"));
    let revision = hex::encode(Sha256::digest(catalog));
    let output = database.run(&settings(&revision), &args);
    refused(&output);
    assert!(said(&output).contains("2 items"), "{}", said(&output));
}
