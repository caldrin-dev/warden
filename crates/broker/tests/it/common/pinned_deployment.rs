//! A deployment with an approved catalog, for the offline changes of it with the real binary.

use std::collections::BTreeMap;
use std::fs;
use std::process::Output;

use rcgen::{CertificateParams, KeyPair};
use serde_json::{Value, json};
use warden_broker::testkit::another_rsa_key as rsa;
use warden_broker_proto::Id;
use wiremock::matchers::path;
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::own_database::OwnDatabase;

const TOKEN: &str = "connect-token-do-not-leak-0123456789";
pub(crate) const SECRET: &str = "synthetic-credential-value";
const CA: &str = include_str!("../../fixtures/throwaway-test-only-ca.pem");

pub(crate) fn item(id: &str, tag: &str, title: &str, fields: &[(&str, &str, &str)]) -> Value {
    let fields: Vec<_> = fields
        .iter()
        .map(|(id, label, value)| {
            let secret = ["credential", "jwt_key", "identity_pem", "private_key"];
            let kind = if secret.contains(label) {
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

pub(crate) fn nomad(id: &str, name: &str, key: &str) -> Value {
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

fn app(id: &str, tag: &str, app_id: &str, key: &str) -> Value {
    let key_field = format!("key{id}");
    let mut fields = vec![
        ("a", "app_id", app_id),
        (key_field.as_str(), "private_key", key),
    ];
    if tag == "warden:github-app" {
        fields.push(("b", "installation_id", "7"));
    }
    item(id, tag, id, &fields)
}

/// The entry of a catalog document for `item`.
pub(crate) fn entry(item: &Value) -> Value {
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

pub(crate) fn said(output: &Output) -> String {
    let said = [&output.stdout[..], &output.stderr[..]].concat();
    let said = String::from_utf8(said).unwrap();
    assert!(
        !said.contains("PRIVATE KEY") && !said.contains(SECRET),
        "{said}"
    );
    said
}

pub(crate) fn revision(output: &Output) -> String {
    let said = said(output);
    assert!(output.status.success(), "{said}");
    let found = said
        .lines()
        .find_map(|line| line.strip_prefix("revision "))
        .unwrap();
    found.to_owned()
}

/// A deployment whose approved catalog holds the API secret `home-api` (item `api1`), a
/// cluster and both kinds of GitHub App, and whatever more it was made with.
pub(crate) struct Deployment {
    pub(crate) server: MockServer,
    pub(crate) database: OwnDatabase,
    pub(crate) setting: String,
    pub(crate) pin: String,
    /// The approved catalog, as a document.
    pub(crate) document: Value,
    /// The items of the approved catalog, by ID.
    pub(crate) items: BTreeMap<String, Value>,
    /// The cluster's signing key.
    pub(crate) cluster_key: String,
    /// The role that runs the server's commands, if it is not that of the tests.
    owner: Option<String>,
    folder: tempfile::TempDir,
}

impl Deployment {
    pub(crate) async fn with(more: &[Value]) -> Self {
        Self::with_keys(more, (rsa(), rsa())).await
    }

    /// One with nothing more, and `N` other RSA keys, which are made in the meantime.
    pub(crate) async fn and_keys<const N: usize>() -> (Self, [String; N]) {
        let own = (rsa(), rsa());
        let others = [(); N].map(|()| tokio::task::spawn_blocking(rsa));
        let made = Self::with_keys(&[], own).await;
        let others = futures_util::future::join_all(others).await;
        let others: Vec<_> = others.into_iter().map(Result::unwrap).collect();
        (made, others.try_into().unwrap())
    }

    async fn with_keys(more: &[Value], (cluster_key, app_key): (String, String)) -> Self {
        // Two Apps must have different keys. Nothing compares that of a cluster with them, and a
        // third key would have to be made.
        let api = item(
            "api1",
            "warden:api-secret",
            "home-api",
            &[("f1", "credential", SECRET)],
        );
        let mut items = vec![
            api,
            nomad("nomad1", "manager", &cluster_key),
            app("app1", "warden:github-app", "123456", &cluster_key),
            app("app2", "warden:github-release-app", "654321", &app_key),
        ];
        items.extend_from_slice(more);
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
            items: BTreeMap::new(),
            cluster_key,
            owner: None,
            folder: tempfile::tempdir().unwrap(),
        };
        for item in &items {
            made.hold(item).await;
            let id = item["id"].as_str().unwrap();
            made.document["entries"][id] = entry(item);
            if item["tags"][0] == "warden:api-secret" {
                made.document["entries"][id]["policy"]["origin"] = json!("https://api.example.com");
            }
            made.items.insert(id.to_owned(), item.clone());
        }

        // At once: each makes a schema of its own, and a catalog is staged for no deployment.
        let (output, staged) = std::thread::scope(|scope| {
            let made = &made;
            let staged = scope.spawn(move || {
                let url = made.server.uri();
                let connect = [
                    ("WARDEN_OP_CONNECT_URL", url.as_str()),
                    ("WARDEN_OP_CONNECT_TOKEN", TOKEN),
                ];
                let args = ["stage-catalog", "--commit"];
                made.database.run(&connect, &args)
            });
            let output = made.database.run(&[], &["init-database"]);
            (output, staged.join().unwrap())
        });
        let setting = said(&output);
        assert!(output.status.success(), "{setting}");
        let setting = setting.trim_end().strip_prefix("WARDEN_DEPLOYMENT=");
        setting.unwrap().clone_into(&mut made.setting);
        made.pin = revision(&staged);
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
        made
    }

    /// Make a role that is no superuser the owner of both schemas and all in them, as the
    /// documents have it, and run the server's commands as that role from now on.
    pub(crate) async fn give_to_an_owner(&mut self) {
        let owner = format!("owner_{}", Id::random());
        let give = format!(
            "CREATE ROLE {owner} LOGIN;
             DO $$ DECLARE made record; BEGIN
                 FOR made IN SELECT nspname AS name FROM pg_namespace
                     WHERE nspname IN (current_schema(), 'warden_catalog') LOOP
                     EXECUTE format('ALTER SCHEMA %I OWNER TO {owner}', made.name);
                 END LOOP;
                 FOR made IN SELECT c.oid::regclass AS name FROM pg_class c
                     JOIN pg_namespace n ON n.oid = c.relnamespace
                     WHERE n.nspname IN (current_schema(), 'warden_catalog')
                         AND c.relkind IN ('r', 'v') LOOP
                     EXECUTE format('ALTER TABLE %s OWNER TO {owner}', made.name);
                 END LOOP;
                 FOR made IN SELECT p.oid::regprocedure AS name FROM pg_proc p
                     JOIN pg_namespace n ON n.oid = p.pronamespace
                     WHERE n.nspname IN (current_schema(), 'warden_catalog') LOOP
                     EXECUTE format('ALTER FUNCTION %s OWNER TO {owner}', made.name);
                 END LOOP;
             END $$"
        );
        sqlx::raw_sql(sqlx::AssertSqlSafe(give))
            .execute(&self.database.pool)
            .await
            .unwrap();
        self.owner = Some(owner);
    }

    /// Let the owner of [`Self::give_to_an_owner`] have `most` sessions at once.
    pub(crate) async fn limit_the_owner(&self, most: u8) {
        let owner = self.owner.as_ref().unwrap();
        self.database
            .change(format!("ALTER ROLE {owner} CONNECTION LIMIT {most}"))
            .await;
    }

    /// Have Connect hold `item`, which its list does not name.
    pub(crate) async fn hold(&self, item: &Value) {
        let at = format!("/v1/vaults/vault1/items/{}", item["id"].as_str().unwrap());
        Mock::given(path(at))
            .respond_with(ResponseTemplate::new(200).set_body_json(item))
            .mount(&self.server)
            .await;
    }

    pub(crate) fn run(&self, args: &[&str]) -> Output {
        self.run_with(&[], args)
    }

    /// Run the broker on this deployment, to its end: for a start that must fail.
    pub(crate) fn serve(&self) -> Output {
        let topic = format!("{}/topic", self.server.uri());
        let settings = [
            ("WARDEN_PUBLIC_URL", "https://warden.example.ts.net"),
            ("WARDEN_OWNER_LOGIN", "owner@example.com"),
            ("WARDEN_NOTIFY", "ntfy"),
            ("WARDEN_NOTIFY_NTFY_URL", &topic),
            ("WARDEN_API_LISTEN", "127.0.0.1:0"),
            ("WARDEN_APPROVAL_LISTEN", "127.0.0.1:0"),
        ];
        self.run_with(&settings, &["serve"])
    }

    /// [`run`](Self::run) with the settings `more`.
    pub(crate) fn run_with(&self, more: &[(&str, &str)], args: &[&str]) -> Output {
        let url = self.server.uri();
        let mut settings = vec![
            ("WARDEN_OP_CONNECT_URL", url.as_str()),
            ("WARDEN_OP_CONNECT_TOKEN", TOKEN),
            ("WARDEN_DEPLOYMENT", &self.setting),
        ];
        if let Some(owner) = &self.owner {
            settings.push(("PGUSER", owner));
        }
        if !self.pin.is_empty() {
            settings.push(("WARDEN_CATALOG_REVISION", &self.pin));
        }
        settings.extend_from_slice(more);
        self.database.run(&settings, args)
    }

    /// Run `stage-catalog` with `more` on the approved catalog with `added`.
    pub(crate) fn stage(&self, added: &[&Value], more: &[&str]) -> Output {
        let mut document = self.document.clone();
        for item in added {
            document["entries"][item["id"].as_str().unwrap()] = entry(item);
        }
        let file = self.folder.path().join("catalog.json");
        fs::write(&file, document.to_string()).unwrap();
        let file = file.display().to_string();
        self.run(&[&["stage-catalog", "--from", &file], more].concat())
    }

    pub(crate) fn extend(&self, added: &[&Value], more: &[&str]) -> Output {
        self.stage(added, &[&["--extend", &self.pin], more].concat())
    }

    pub(crate) async fn pinned(&self) -> String {
        sqlx::query_scalar("SELECT catalog FROM broker_identity")
            .fetch_one(&self.database.pool)
            .await
            .unwrap()
    }
}
