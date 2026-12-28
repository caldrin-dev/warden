//! `stage-catalog --extend`, the real binary, on a deployment with approvals that are in force.

use std::fs;
use std::process::Output;
use std::sync::atomic::{AtomicU64, Ordering};

use rcgen::{CertificateParams, KeyPair, PKCS_RSA_SHA256};
use serde_json::{Value, json};
use wiremock::matchers::path;
use wiremock::{Mock, MockServer, Request, ResponseTemplate};

use crate::common::own_database::OwnDatabase;

const URL: &str = "https://issuer.example.org";
const TOKEN: &str = "connect-token-do-not-leak-0123456789";
const SECRET: &str = "synthetic-credential-value";
const CA: &str = include_str!("../fixtures/throwaway-test-only-ca.pem");

/// What the owner approved, all of it in force: a grant, a rule, a request that waits and a
/// launcher.
const APPROVED: &str = "
    INSERT INTO agents(name,key_hash,created_at) VALUES('agent','h',1);
    INSERT INTO automatic_rules(id,agent,repository,extras,revision,state,generation)
        VALUES('rule','agent','Org/Repo','[]',1,'enabled',1);
    INSERT INTO automatic_rule_versions(rule_id,revision,scope,passkey_id,created_at)
        VALUES('rule',1,'{}','key',1);
    INSERT INTO requests(id,agent,fingerprint,dedupe_key,body,approval_token_hash,status,created_at,
        expires_at) VALUES('used','agent','f','d1','{}','t1','approved',1,4102444800),
        ('waiting','agent','f','d2','{}','t2','pending',1,4102444800);
    INSERT INTO grants(id,request_id,agent,window_secs,not_before,not_after,view)
        VALUES('grant','used','agent',3600,1,4102444800,'{}');
    INSERT INTO proxy_launcher_policy(agent,fingerprint,project,repository,target,origin)
        VALUES('agent','f','p','org/repo','manager','https://cluster.example:4646');
";

fn rsa() -> String {
    let key = KeyPair::generate_for(&PKCS_RSA_SHA256).unwrap();
    key.serialize_pem()
}

fn item(id: &str, tag: &str, title: &str, fields: &[(&str, &str, &str)]) -> Value {
    let fields: Vec<_> = fields
        .iter()
        .map(|(id, label, value)| {
            let kind = if ["credential", "jwt_key", "identity_pem"].contains(label) {
                "CONCEALED"
            } else {
                "STRING"
            };
            json!({"id": id, "label": label, "type": kind, "value": value})
        })
        .collect();
    json!({
        "id": id, "title": title, "tags": [tag], "version": 1, "vault": {"id": "vault1"},
        "urls": [{"href": "https://api.example.com"}], "fields": fields,
    })
}

fn nomad(id: &str, name: &str, key: &str) -> Value {
    let tls = KeyPair::generate().unwrap();
    let cert = CertificateParams::new(vec!["broker.example".to_owned()])
        .unwrap()
        .self_signed(&tls)
        .unwrap();
    let identity = format!("{}{}", cert.pem(), tls.serialize_pem());
    let (tls_field, key_field) = (format!("tls{name}"), format!("jwt{name}"));
    let fields = [
        ("a", "origin", "https://cluster.example:4646"),
        ("b", "ca_pem", CA),
        ("c", "auth_method", name),
        ("d", "audience", name),
        ("e", "mode", "management"),
        (&tls_field, "identity_pem", &identity),
        (&key_field, "jwt_key", key),
    ];
    item(id, "warden:nomad", name, &fields)
}

/// The entry of a catalog document for `item`.
fn entry(item: &Value) -> Value {
    let (mut policy, mut slots) = (json!({}), json!({}));
    for field in item["fields"].as_array().unwrap() {
        let label = field["label"].as_str().unwrap();
        if field["type"] == "CONCEALED" {
            slots[label] = json!([field["id"], "CONCEALED"]);
        } else {
            policy[label] = field["value"].clone();
        }
    }
    json!({
        "vault": "vault1", "name": item["title"], "kind": item["tags"][0],
        "policy": policy, "slots": slots,
    })
}

fn said(output: &Output) -> String {
    let said = [&output.stdout[..], &output.stderr[..]].concat();
    let said = String::from_utf8(said).unwrap();
    assert!(
        !said.contains("PRIVATE KEY") && !said.contains(SECRET),
        "{said}"
    );
    said
}

fn revision(output: &Output) -> String {
    let said = said(output);
    assert!(output.status.success(), "{said}");
    let found = said
        .lines()
        .find_map(|line| line.strip_prefix("revision "))
        .unwrap();
    found.to_owned()
}

/// A deployment with [`APPROVED`], whose approved catalog holds an API secret and a cluster.
struct Deployment {
    server: MockServer,
    database: OwnDatabase,
    setting: String,
    pin: String,
    /// The approved catalog, as a document.
    document: Value,
    /// The cluster's signing key.
    cluster_key: String,
    folder: tempfile::TempDir,
}

impl Deployment {
    async fn new() -> Self {
        let cluster_key = rsa();
        let api = item(
            "api1",
            "warden:api-secret",
            "home-api",
            &[("f1", "credential", SECRET)],
        );
        let items = [api, nomad("nomad1", "manager", &cluster_key)];
        let server = MockServer::start().await;
        for (at, body) in [
            ("/v1/vaults", json!([{"id": "vault1", "name": "Warden"}])),
            ("/v1/vaults/vault1/items", json!(items)),
        ] {
            Mock::given(path(at))
                .respond_with(ResponseTemplate::new(200).set_body_json(body))
                .mount(&server)
                .await;
        }
        let database = OwnDatabase::new().await;
        let mut made = Self {
            server,
            database,
            setting: String::new(),
            pin: String::new(),
            document: json!({"version": 1, "entries": {}}),
            cluster_key,
            folder: tempfile::tempdir().unwrap(),
        };
        for item in &items {
            made.hold(item).await;
            made.document["entries"][item["id"].as_str().unwrap()] = entry(item);
        }
        made.document["entries"]["api1"]["policy"]["origin"] = json!("https://api.example.com");

        let output = made.database.run(&[], &["init-database"]);
        let setting = said(&output);
        assert!(output.status.success(), "{setting}");
        let setting = setting.trim_end().strip_prefix("WARDEN_DEPLOYMENT=");
        setting.unwrap().clone_into(&mut made.setting);
        made.pin = revision(&made.run(&["stage-catalog", "--commit"]));
        let schema = made.setting.split_once(':').unwrap().0;
        sqlx::query("SELECT set_config('search_path', $1, false)")
            .bind(schema)
            .execute(&made.database.pool)
            .await
            .unwrap();
        sqlx::query("UPDATE broker_identity SET catalog = $1")
            .bind(&made.pin)
            .execute(&made.database.pool)
            .await
            .unwrap();
        made.database.change(APPROVED).await;
        made
    }

    /// Have Connect hold `item`, which its list does not name.
    async fn hold(&self, item: &Value) {
        let at = format!("/v1/vaults/vault1/items/{}", item["id"].as_str().unwrap());
        Mock::given(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_json(item))
            .mount(&self.server)
            .await;
    }

    fn run(&self, args: &[&str]) -> Output {
        let url = self.server.uri();
        let mut settings = vec![
            ("WARDEN_OP_CONNECT_URL", url.as_str()),
            ("WARDEN_OP_CONNECT_TOKEN", TOKEN),
            ("WARDEN_DEPLOYMENT", &self.setting),
        ];
        if !self.pin.is_empty() {
            settings.push(("WARDEN_CATALOG_REVISION", &self.pin));
        }
        self.database.run(&settings, args)
    }

    /// Run `stage-catalog` with `more` on the approved catalog with `added`.
    fn stage(&self, added: &[&Value], more: &[&str]) -> Output {
        let mut document = self.document.clone();
        for item in added {
            document["entries"][item["id"].as_str().unwrap()] = entry(item);
        }
        let file = self.folder.path().join("catalog.json");
        fs::write(&file, document.to_string()).unwrap();
        let file = file.display().to_string();
        self.run(&[&["stage-catalog", "--from", &file], more].concat())
    }

    fn extend(&self, added: &[&Value], more: &[&str]) -> Output {
        self.stage(added, &[&["--extend", &self.pin], more].concat())
    }

    /// Every row that says what is approved.
    async fn approved(&self) -> Vec<Value> {
        let mut rows = Vec::new();
        for table in [
            "agents",
            "requests",
            "grants",
            "automatic_rules",
            "automatic_rule_versions",
            "proxy_launcher_policy",
        ] {
            let sql = format!("SELECT to_jsonb(t) FROM {table} t ORDER BY t::text");
            let found: Vec<Value> = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
                .fetch_all(&self.database.pool)
                .await
                .unwrap();
            assert!(!found.is_empty(), "{table}");
            rows.extend(found);
        }
        rows
    }

    async fn pinned(&self) -> String {
        sqlx::query_scalar("SELECT catalog FROM broker_identity")
            .fetch_one(&self.database.pool)
            .await
            .unwrap()
    }
}

fn issuer(key: &str) -> Value {
    let fields = [("url", "issuer", URL), ("signer", "jwt_key", key)];
    item("issuer1", "warden:issuer", "issuer", &fields)
}

fn tailnet(id: &str, name: &str) -> Value {
    let fields = [
        ("one", "tailnet", "example.ts.net"),
        ("two", "parent", "TexampleCNTRL-k1CNTRL"),
    ];
    item(id, "warden:tailscale", name, &fields)
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_approved_survives_a_new_issuer_tailnet_and_cluster() {
    let mut deployment = Deployment::new().await;
    let approved = deployment.approved().await;
    let (issuer, tailnet_1) = (issuer(&rsa()), tailnet("tailnet1", "tailnet-01"));
    let cluster = nomad("nomad2", "second", &rsa());
    for item in [&issuer, &tailnet_1, &cluster] {
        deployment.hold(item).await;
    }
    let all = [&issuer, &tailnet_1, &cluster];

    // The other way to change the catalog refuses, because of what is approved.
    let replaced = deployment.stage(&all, &["--replace", &deployment.pin]);
    assert!(!replaced.status.success(), "{}", said(&replaced));

    // The preview says what would be added, and changes nothing.
    let preview = deployment.extend(&all, &[]);
    let next = revision(&preview);
    let text = said(&preview);
    for part in [
        URL,
        "can pose as warden to every service that trusts it",
        "\"tailnet-01\": tailnet example.ts.net, parent identity TexampleCNTRL-k1CNTRL",
        "Nomad management target \"second\" at https://cluster.example:4646",
        "rolled back 5 catalog entries",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
    assert_eq!(deployment.pinned().await, deployment.pin);

    assert_eq!(revision(&deployment.extend(&all, &["--commit"])), next);
    assert_eq!(deployment.pinned().await, next);
    assert_eq!(deployment.approved().await, approved);
    let changes: (String, String, Vec<String>) = sqlx::query_as(
        "SELECT previous, revision, changed FROM warden_catalog.changes ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&deployment.database.pool)
    .await
    .unwrap();
    let ids = ["issuer1", "nomad2", "tailnet1"].map(str::to_owned);
    assert_eq!(
        changes,
        (deployment.pin.clone(), next.clone(), ids.to_vec())
    );
    let verified = deployment.run(&["stage-catalog", "--verify", &next]);
    assert!(verified.status.success(), "{}", said(&verified));

    // Another tailnet can follow, now that there is an issuer.
    deployment.pin.clone_from(&next);
    for item in all {
        deployment.document["entries"][item["id"].as_str().unwrap()] = entry(item);
    }
    let another = tailnet("tailnet2", "tailnet-02");
    let added = deployment.extend(&[&another], &["--commit"]);
    assert_eq!(deployment.pinned().await, revision(&added));
    assert_eq!(deployment.approved().await, approved);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_extension_says_why_and_changes_nothing() {
    let deployment = Deployment::new().await;
    let approved = deployment.approved().await;
    let shared = issuer(&deployment.cluster_key);
    deployment.hold(&shared).await;
    let mut slash = tailnet("tailnet1", "tailnet-01");
    slash["fields"][0]["value"] = json!("../keys");
    let mut origin = tailnet("tailnet1", "tailnet-01");
    origin["fields"][1]["label"] = json!("origin");
    let clash = tailnet("tailnet1", "Manager");
    let alone = tailnet("tailnet1", "tailnet-01");
    for (added, why) in [
        // Two items with one key: what signs for one could be made to sign for the other.
        (vec![&shared], "a Nomad item has this key too"),
        (vec![&shared, &clash], "has the name of \"manager\""),
        (vec![&alone], "needs an issuer"),
        (vec![&origin], "invalid policy field"),
    ] {
        let refused = deployment.extend(&added, &["--commit"]);
        let text = said(&refused);
        assert!(!refused.status.success() && text.contains(why), "{text}");
    }
    let good = Deployment::new().await;
    let own = issuer(&rsa());
    good.hold(&own).await;
    let refused = good.extend(&[&own, &slash], &["--commit"]);
    let text = said(&refused);
    assert!(
        !refused.status.success() && text.contains("tailnet"),
        "{text}"
    );
    assert_eq!(good.pinned().await, good.pin);
    assert_eq!(deployment.pinned().await, deployment.pin);
    assert_eq!(deployment.approved().await, approved);
}

/// Its key was compared with those of the other items, and may be another one since.
#[tokio::test(flavor = "multi_thread")]
async fn an_issuer_that_is_edited_during_the_check_is_refused() {
    let deployment = Deployment::new().await;
    let own = issuer(&rsa());
    let (edited, version) = (own.clone(), AtomicU64::new(1));
    Mock::given(path("/v1/vaults/vault1/items/issuer1"))
        .respond_with(move |_: &Request| {
            let mut item = edited.clone();
            item["version"] = json!(version.fetch_add(1, Ordering::Relaxed));
            ResponseTemplate::new(200).set_body_json(item)
        })
        .mount(&deployment.server)
        .await;
    let refused = deployment.extend(&[&own], &["--commit"]);
    let text = said(&refused);
    assert!(
        !refused.status.success() && text.contains("refused or interrupted"),
        "{text}"
    );
    assert_eq!(deployment.pinned().await, deployment.pin);
}

/// The catalog of 0.38.0 cannot hold an issuer: the migration is named.
#[tokio::test(flavor = "multi_thread")]
async fn without_0013_an_issuer_is_refused_with_its_name() {
    let deployment = Deployment::new().await;
    deployment
        .database
        .change(
            "ALTER TABLE warden_catalog.entries DROP CONSTRAINT entries_kind_check, \
             ADD CONSTRAINT entries_kind_check CHECK (kind IN ('warden:api-secret','warden:nomad'))",
        )
        .await;
    let own = issuer(&rsa());
    deployment.hold(&own).await;
    let refused = deployment.extend(&[&own], &["--commit"]);
    let text = said(&refused);
    assert!(
        !refused.status.success() && text.contains("0013_federation_kinds.sql"),
        "{text}"
    );
    assert_eq!(deployment.pinned().await, deployment.pin);
}
