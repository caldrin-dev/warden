//! What doctor reports of the issuer's public files, which a real HTTPS server on this host
//! serves.

use serde_json::{Value, json};
use warden_broker_proto::doctor::{Check, Status};
use zeroize::Zeroizing;

use super::{Fake, check, run};
use crate::github_http;
use crate::issuer::{Issuer, Published};
use crate::policy::ItemsProbe;
use crate::testkit::github_app::RSA2048_PKCS8;
use crate::testkit::upstream::{HttpsUpstream, Scripted};

/// Another key than that of [`issuer`].
const NEXT_KEY: &str = include_str!("../../../tests/fixtures/throwaway-test-only-rsa-pkcs8.key");

const NAME: &str = "issuer.files";
const DISCOVERY: &str = "/.well-known/openid-configuration";
const JWKS: &str = "/.well-known/jwks.json";

fn issuer() -> Issuer {
    Issuer::parse("issuer", |label| {
        Ok(Zeroizing::new(match label {
            "issuer" => "https://issuer.example.org".to_owned(),
            _ => String::from_utf8(RSA2048_PKCS8.to_vec()).unwrap(),
        }))
    })
    .unwrap()
}

struct Site {
    server: HttpsUpstream,
    published: Published,
}

impl Site {
    async fn new() -> Self {
        let server = HttpsUpstream::start().await;
        let published = Published {
            issuer: server.origin(),
            discovery: server.url(DISCOVERY).parse().unwrap(),
            jwks: server.url(JWKS).parse().unwrap(),
            key: issuer().published().key,
        };
        Self { server, published }
    }

    fn discovery(&self) -> Value {
        json!({
            "issuer": self.published.issuer,
            "jwks_uri": self.published.jwks.as_str(),
            "id_token_signing_alg_values_supported": ["RS256"],
            "response_types_supported": ["id_token"],
            "subject_types_supported": ["public"],
        })
    }

    /// Doctor's check of what the server answers to each request, in order.
    async fn check(&self, answers: impl IntoIterator<Item = (&str, Scripted)>) -> Check {
        for (path, answer) in answers {
            self.server.script_route(path, answer);
        }
        let ca = self.server.ca_pem().as_bytes();
        let fake = Fake {
            items: ItemsProbe {
                issuer: Some(self.published.clone()),
                ..ItemsProbe::default()
            },
            public: Some(github_http::client(Some(ca)).unwrap()),
            ..Fake::healthy()
        };
        check(&run(&fake).await, NAME).clone()
    }

    /// The check of a good discovery file and `jwks`.
    async fn check_keys(&self, jwks: Scripted) -> Check {
        self.check([(DISCOVERY, file(&self.discovery())), (JWKS, jwks)])
            .await
    }
}

fn file(content: &Value) -> Scripted {
    Scripted::with_body(200, content.to_string()).header("content-type", "application/json")
}

fn keys(also: Option<&[u8]>) -> Value {
    serde_json::from_str(&issuer().jwks(also).unwrap()).unwrap()
}

/// That the check failed and says each of `parts`.
fn failed(check: &Check, parts: &[&str]) {
    assert_eq!(check.status, Status::Fail, "{check:?}");
    for part in parts {
        assert!(check.detail.contains(part), "{check:?}");
    }
}

#[tokio::test]
async fn issuer_files_that_match_pass() {
    let site = Site::new().await;
    let passed = site.check_keys(file(&keys(None))).await;
    assert_eq!(passed.status, Status::Pass, "{passed:?}");
    let typed = Scripted::with_body(200, keys(None).to_string())
        .header("content-type", "application/jwk-set+json; charset=utf-8");
    let passed = site.check_keys(typed).await;
    assert_eq!(passed.status, Status::Pass, "{passed:?}");
}

/// Whoever holds it can sign as warden. Two are expected only while the key is replaced.
#[tokio::test]
async fn another_key_beside_the_issuers_fails() {
    let site = Site::new().await;
    let next = rcgen::KeyPair::from_pem(NEXT_KEY).unwrap();
    let mut both = keys(Some(next.public_key_pem().as_bytes()));
    let url = site.server.url(JWKS);
    let parts = [url.as_str(), "1 more", "sign as warden"];
    failed(&site.check_keys(file(&both)).await, &parts);
    // Of whatever type.
    both["keys"][1] = json!({"kty": "EC", "crv": "P-256", "x": "x", "y": "y"});
    failed(&site.check_keys(file(&both)).await, &parts);
}

/// A verifier may refuse it, or read a key from it that doctor does not.
#[tokio::test]
async fn a_file_of_keys_that_differs_from_what_warden_writes_fails() {
    let site = Site::new().await;
    let url = site.server.url(JWKS);
    let good = keys(None);
    let own = good["keys"][0].clone();
    let changed = |member: &str, value: Value| {
        let mut other = good.clone();
        other["keys"][0][member] = value;
        other.to_string()
    };
    let mut second_member = good.clone();
    second_member["Keys"] = json!([own]);
    for content in [
        changed("use", json!("enc")),
        changed("alg", json!("PS256")),
        changed("kty", json!("EC")),
        changed("x5u", json!("https://other.example.org")),
        second_member.to_string(),
        json!({"keys": [own, own]}).to_string(),
        // The last of a name that is there twice is not the one that every reader takes.
        format!(r#"{{"keys":[],"keys":[{own}]}}"#),
        good.to_string()
            .replacen(r#""n":"#, r#""n":"other","n":"#, 1),
    ] {
        let answer =
            Scripted::with_body(200, content.clone()).header("content-type", "application/json");
        let check = site.check_keys(answer).await;
        assert_eq!(check.status, Status::Fail, "{content}: {check:?}");
        assert!(check.detail.contains(&url), "{check:?}");
        assert!(!check.detail.contains("other.example"), "{check:?}");
    }
}

#[tokio::test]
async fn a_discovery_file_that_differs_from_what_warden_writes_fails() {
    let site = Site::new().await;
    let url = site.server.url(DISCOVERY);
    let good = site.discovery();
    let changed = |member: &str, value: Value| {
        let mut other = good.clone();
        other[member] = value;
        other.to_string()
    };
    for content in [
        changed("id_token_signing_alg_values_supported", json!(["HS256"])),
        changed("response_types_supported", json!(["code"])),
        changed("subject_types_supported", json!([])),
        changed("JWKS_URI", json!("https://other.example.org/keys")),
        good.to_string().replacen(
            r#""issuer":"#,
            r#""issuer":"https://other.example.org","issuer":"#,
            1,
        ),
    ] {
        let answer =
            Scripted::with_body(200, content.clone()).header("content-type", "application/json");
        let check = site.check([(DISCOVERY, answer)]).await;
        assert_eq!(check.status, Status::Fail, "{content}: {check:?}");
        assert!(check.detail.contains(&url), "{check:?}");
        assert!(!check.detail.contains("other.example"), "{check:?}");
    }
}

#[tokio::test]
async fn a_different_key_fails_and_names_the_url() {
    let site = Site::new().await;
    let next = rcgen::KeyPair::from_pem(NEXT_KEY).unwrap();
    let mut other = keys(Some(next.public_key_pem().as_bytes()));
    other["keys"].as_array_mut().unwrap().remove(0);
    let url = site.server.url(JWKS);
    let replaced = async |keys: &Value| {
        let check = site.check_keys(file(keys)).await;
        let kid = site.published.key.kid.as_str();
        failed(&check, &[&url, "does not list", kid, "sign as warden"]);
        let action = check.action.unwrap();
        assert!(action.contains("find out who changed"), "{action}");
    };
    replaced(&other).await;
    // Nor under the ID of the issuer's key.
    other["keys"][0]["kid"] = json!(site.published.key.kid);
    replaced(&other).await;
    // Nobody can sign with a file that lists no key.
    let empty = site.check_keys(file(&json!({"keys": []}))).await;
    failed(&empty, &[&url, "does not list"]);
    assert!(!empty.detail.contains("sign as warden"), "{empty:?}");
}

#[tokio::test]
async fn a_missing_file_fails() {
    let site = Site::new().await;
    let gone = || Scripted::status(404);
    let discovery = site.server.url(DISCOVERY);
    failed(
        &site.check([(DISCOVERY, gone())]).await,
        &[&discovery, "404"],
    );
    failed(
        &site.check_keys(gone()).await,
        &[&site.server.url(JWKS), "404"],
    );
}

/// The file it leads to would do, and is not asked for.
#[tokio::test]
async fn a_redirect_fails() {
    let site = Site::new().await;
    let moved = Scripted::status(302).header("location", "/moved");
    let refused = site.check_keys(moved).await;
    failed(&refused, &[&site.server.url(JWKS), "redirect"]);
    let asked = site.server.received();
    assert!(asked.iter().all(|r| r.path_and_query != "/moved"));
}

#[tokio::test]
async fn a_file_over_64_kib_fails() {
    let site = Site::new().await;
    let mut large = keys(None);
    large["more"] = json!("a".repeat(64 * 1024));
    let url = site.server.url(JWKS);
    for answer in [file(&large), file(&large).chunked()] {
        failed(&site.check_keys(answer).await, &[&url, "64 KiB"]);
    }
}

#[tokio::test]
async fn a_file_that_is_not_served_as_json_fails() {
    let site = Site::new().await;
    let url = site.server.url(JWKS);
    for kind in ["text/html", "application/octet-stream"] {
        let answer = Scripted::with_body(200, keys(None).to_string()).header("content-type", kind);
        failed(&site.check_keys(answer).await, &[&url, "application/json"]);
    }
    let page = Scripted::with_body(200, "<html>").header("content-type", "application/json");
    failed(&site.check_keys(page).await, &[&url, "JSON"]);
}

#[tokio::test]
async fn another_issuer_in_the_discovery_file_fails() {
    let site = Site::new().await;
    let url = site.server.url(DISCOVERY);
    for (member, value) in [
        ("issuer", "https://other.example.org"),
        (
            "jwks_uri",
            "https://other.example.org/.well-known/jwks.json",
        ),
    ] {
        let mut other = site.discovery();
        other[member] = json!(value);
        let refused = site.check([(DISCOVERY, file(&other))]).await;
        failed(&refused, &[&url, "another"]);
        assert!(!refused.detail.contains(value), "{refused:?}");
    }
}

#[tokio::test]
async fn no_issuer_item_reports_nothing() {
    let report = run(&Fake::healthy()).await;
    assert!(!report.checks.iter().any(|c| c.name == NAME));
}
