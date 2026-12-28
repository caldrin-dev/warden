//! The fake refuses what the real service refuses, so that a test of a call is not passed by a
//! token that could not make it.

use std::sync::Arc;

use http::{HeaderMap, Method};
use serde_json::{Value, json};
use warden_broker::issuer::Issuer;
use warden_broker::policy::TailscaleTarget;
use warden_broker::testkit::tailscale::{FakeTailscale, ISSUER_URL, issuer};
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{ManualClock, TEST_START};

const PARENT: &str = "warden:tailscale:parent";
const KEYS: &str = "tailnet/-/keys";

struct Setup {
    fake: FakeTailscale,
    issuer: Issuer,
    clock: Arc<ManualClock>,
    target: TailscaleTarget,
}

struct Answer {
    status: u16,
    headers: HeaderMap,
    body: Value,
}

impl Setup {
    async fn new() -> Self {
        let (issuer, clock) = (issuer(), Arc::new(ManualClock::new(TEST_START)));
        let fake = FakeTailscale::start_at(&issuer.jwks(None).unwrap(), clock.clone()).await;
        let target = fake.target("unused");
        Self {
            fake,
            issuer,
            clock,
            target,
        }
    }

    async fn send(&self, method: Method, path: &str, token: &str, body: &Value) -> Answer {
        let url = format!("{}/api/v2/{path}", self.fake.origin());
        let request = self.target.client.request(method, url).bearer_auth(token);
        let answer = request.json(body).send().await.unwrap();
        Answer {
            status: answer.status().as_u16(),
            headers: answer.headers().clone(),
            body: answer.json().await.unwrap(),
        }
    }

    /// The status of a call without a body.
    async fn status(&self, method: &str, path: &str, token: &str) -> u16 {
        let method = method.parse().unwrap();
        self.send(method, path, token, &Value::Null).await.status
    }

    /// Exchange `pass` for a token of the identity `id`, with one more field.
    async fn exchange(&self, id: &str, pass: &str) -> Answer {
        let url = format!("{}/api/v2/oauth/token-exchange", self.fake.origin());
        let form = format!("client_id={id}&jwt={pass}&scope=dns%3Aread");
        let request = self.target.client.post(url).body(form);
        let answer = request.send().await.unwrap();
        Answer {
            status: answer.status().as_u16(),
            headers: answer.headers().clone(),
            body: answer.json().await.unwrap(),
        }
    }

    fn pass(&self, id: &str) -> String {
        let audience = format!("api.tailscale.com/{id}");
        let pass = self.issuer.pass(PARENT, &audience, TEST_START).unwrap();
        pass.to_string()
    }

    /// A token with `scopes` and `tags`.
    async fn token(&self, scopes: &[&str], tags: &[&str]) -> String {
        let id = self.fake.add_parent(scopes, tags);
        let answer = self.exchange(&id, &self.pass(&id)).await;
        answer.body["access_token"].as_str().unwrap().to_owned()
    }
}

#[tokio::test]
async fn a_call_needs_the_scope_of_its_path() {
    let setup = Setup::new().await;
    let other = setup.token(&["users", "federated_keys"], &[]).await;
    for (method, path, scope) in [
        ("GET", "tailnet/-/devices", "devices:core:read"),
        ("GET", "tailnet/-/devices?fields=all", "devices:core:read"),
        ("GET", "device/1", "devices:core:read"),
        ("DELETE", "device/1", "devices:core"),
        ("POST", "device/1/authorized", "devices:core"),
        ("POST", "device/1/tags", "devices:core"),
        ("GET", "device/1/routes", "devices:routes:read"),
        ("POST", "device/1/routes", "devices:routes"),
        ("GET", "tailnet/-/dns/nameservers", "dns:read"),
        ("POST", "tailnet/-/dns/nameservers", "dns"),
        ("PATCH", "tailnet/-/dns/split-dns", "dns"),
        ("GET", "tailnet/-/acl", "policy_file:read"),
        ("POST", "tailnet/-/acl/validate", "policy_file:read"),
        ("POST", "tailnet/-/acl", "policy_file"),
        // Any other path, whatever it reads.
        ("GET", "tailnet/-/settings", "all"),
        ("POST", "device/1/unheard-of", "all"),
    ] {
        let tags: &[&str] = &["tag:ci"];
        let token = setup.token(&[scope], tags).await;
        assert_eq!(setup.status(method, path, &token).await, 200, "{path}");
        assert_eq!(setup.status(method, path, &other).await, 403, "{path}");
        if let Some(write) = scope.strip_suffix(":read") {
            let token = setup.token(&[write], tags).await;
            assert_eq!(setup.status(method, path, &token).await, 200, "{path}");
        } else if scope != "all" {
            let read = format!("{scope}:read");
            let token = setup.token(&[&read, "all:read"], tags).await;
            assert_eq!(setup.status(method, path, &token).await, 403, "{path}");
        }
    }
    let token = setup.token(&["all"], &[]).await;
    let elsewhere = "tailnet/other.example.org/devices";
    assert_eq!(setup.status("GET", elsewhere, &token).await, 404);
    assert_eq!(setup.status("GET", "device/1", "unknown").await, 401);
}

fn auth_key(tags: &[&str]) -> Value {
    json!({"keyType": "auth", "description": "one machine", "expirySeconds": 300,
        "capabilities": {"devices": {"create": {"reusable": false, "tags": tags}}}})
}

#[tokio::test]
async fn an_auth_key_needs_its_scope_and_tags_of_its_maker() {
    let setup = Setup::new().await;
    let token = setup.token(&["auth_keys"], &["tag:ci", "tag:lab"]).await;
    let post = async |token: &str, body: &Value| setup.send(Method::POST, KEYS, token, body).await;
    let mut body = auth_key(&["tag:ci"]);
    body["description"] = json!("one-machine");
    let made = post(&token, &body).await;
    assert_eq!(made.status, 200, "{}", made.body);
    assert!(
        made.body["key"]
            .as_str()
            .unwrap()
            .starts_with("tskey-auth-")
    );
    assert_eq!(made.body["expirySeconds"], 300);
    assert_eq!(made.body["capabilities"], body["capabilities"]);
    // It is the kind of a body that names none.
    body.as_object_mut().unwrap().remove("keyType");
    assert_eq!(post(&token, &body).await.body["keyType"], "auth");

    // The secret is said once.
    let path = format!("{KEYS}/{}", made.body["id"].as_str().unwrap());
    let read = setup.send(Method::GET, &path, &token, &Value::Null).await;
    assert_eq!((read.status, read.body.get("key")), (200, None));

    for tags in [&["tag:prod"][..], &["tag:ci", "tag:prod"], &[]] {
        let mut body = auth_key(tags);
        body["description"] = json!("one-machine");
        let refused = post(&token, &body).await;
        assert_eq!(refused.status, 400, "{tags:?}: {}", refused.body);
    }
    let no_devices = json!({"keyType": "auth", "capabilities": {}});
    assert_eq!(post(&token, &no_devices).await.status, 400);
    let other = setup
        .token(
            &["federated_keys", "oauth_keys", "auth_keys:read"],
            &["tag:ci"],
        )
        .await;
    assert_eq!(post(&other, &body).await.status, 403);
}

fn identity(scopes: &[&str]) -> Value {
    json!({"keyType": "federated", "description": "a-machine", "scopes": scopes, "tags": [],
        "issuer": ISSUER_URL, "subject": "someone"})
}

#[tokio::test]
async fn each_kind_of_key_has_a_scope_of_its_own() {
    let setup = Setup::new().await;
    let mut client = identity(&["dns"]);
    client["keyType"] = json!("client");
    let mut auth = auth_key(&["tag:ci"]);
    auth["description"] = json!("a-machine");
    let kinds = [
        ("auth_keys", auth, "auth"),
        ("oauth_keys", client, "client"),
        ("federated_keys", identity(&["dns"]), "federated"),
    ];
    for (scope, body, kind) in &kinds {
        let token = setup.token(&[scope, "dns"], &["tag:ci"]).await;
        let reader = setup.token(&[&format!("{scope}:read")], &["tag:ci"]).await;
        let post = async |token: &str| setup.send(Method::POST, KEYS, token, body).await;
        assert_eq!(post(&reader).await.status, 403, "{kind}");
        let made = post(&token).await;
        assert_eq!(made.status, 200, "{kind}: {}", made.body);
        let path = format!("{KEYS}/{}", made.body["id"].as_str().unwrap());

        for (other, ..) in kinds.iter().filter(|(other, ..)| other != scope) {
            let token = setup.token(&[other, "dns"], &["tag:ci"]).await;
            assert_eq!(post(&token).await.status, 403, "{kind} by {other}");
            for method in ["GET", "DELETE"] {
                let status = setup.status(method, &path, &token).await;
                assert_eq!(status, 403, "{method} {kind} by {other}");
            }
        }
        // The list has the kinds that the token may read.
        let listed = setup.send(Method::GET, KEYS, &reader, &Value::Null).await;
        let listed = listed.body["keys"].as_array().unwrap().clone();
        assert!(listed.iter().all(|key| key["keyType"] == *kind), "{kind}");
        assert!(listed.iter().any(|key| key["id"] == made.body["id"]));
        assert_eq!(setup.status("GET", &path, &reader).await, 200);
        assert_eq!(setup.status("DELETE", &path, &reader).await, 403);
        assert_eq!(setup.status("DELETE", &path, &token).await, 200);
    }
    let token = setup.token(&["dns"], &[]).await;
    assert_eq!(setup.status("GET", KEYS, &token).await, 403);
}

#[tokio::test]
async fn an_identity_that_the_service_would_not_make_is_refused() {
    let setup = Setup::new().await;
    let token = setup.token(&["all"], &[]).await;
    let post = async |body: &Value| setup.send(Method::POST, KEYS, &token, body).await.status;
    assert_eq!(post(&identity(&["dns"])).await, 200);
    let (longest, too_long) = ("a".repeat(50), "a".repeat(51));
    for (field, value, status) in [
        ("description", json!(longest), 200),
        ("description", json!(too_long), 400),
        ("description", json!("a_machine"), 400),
        ("scopes", json!([]), 400),
        ("scopes", json!(["dns", "dsn"]), 400),
        ("scopes", json!(["dns:read:read"]), 400),
        ("scopes", json!(["dns", 1]), 400),
        ("issuer", Value::Null, 400),
        ("issuer", json!("http://issuer.example.org"), 400),
        ("subject", Value::Null, 400),
        ("subject", json!(""), 400),
        ("keyType", json!("api"), 400),
    ] {
        let mut body = identity(&["dns"]);
        body[field] = value;
        assert_eq!(post(&body).await, status, "{body}");
    }
}

#[tokio::test]
async fn a_deleted_identity_is_answered_as_invalid_and_not_listed() {
    let setup = Setup::new().await;
    let token = setup.token(&["federated_keys", "dns"], &[]).await;
    let body = identity(&["dns"]);
    let made = setup.send(Method::POST, KEYS, &token, &body).await.body;
    let id = made["id"].as_str().unwrap();
    let path = format!("{KEYS}/{id}");
    let read = async || setup.send(Method::GET, &path, &token, &Value::Null).await;
    assert_eq!(read().await.body.get("invalid"), None);
    assert_eq!(setup.status("DELETE", &path, &token).await, 200);
    let read = read().await;
    assert_eq!((read.status, &read.body["invalid"]), (200, &json!(true)));
    assert_eq!(read.body["id"], id);
    let listed = setup.send(Method::GET, KEYS, &token, &Value::Null).await;
    assert!(!listed.body.to_string().contains(id), "{}", listed.body);
    assert!(setup.fake.identities().iter().all(|left| left.id != id));
    // Neither again, nor one that never was.
    assert_eq!(setup.status("DELETE", &path, &token).await, 404);
    let never = format!("{KEYS}/never");
    assert_eq!(setup.status("GET", &never, &token).await, 404);
}

#[tokio::test]
async fn a_chosen_answer_has_its_headers_and_still_needs_the_scope() {
    let setup = Setup::new().await;
    let policy = json!({"acls": []});
    setup
        .fake
        .answer_next_with_headers("/acl", &[("etag", "\"abc\"")], &policy);
    let token = setup.token(&["policy_file:read"], &[]).await;
    let read = async |token: &str| {
        let path = "tailnet/-/acl";
        setup.send(Method::GET, path, token, &Value::Null).await
    };
    let answer = read(&token).await;
    assert_eq!((answer.status, &answer.body), (200, &policy));
    assert_eq!(answer.headers["etag"], "\"abc\"");
    assert_eq!(read(&token).await.headers.get("etag"), None);

    let other = setup.token(&["dns"], &[]).await;
    setup.fake.answer_next("/acl", &policy);
    let refused = read(&other).await;
    assert_eq!(refused.status, 403);
    assert_ne!(refused.body, policy);
}

/// What the call does is done, and only its answer is late.
#[tokio::test]
async fn a_held_call_is_answered_when_the_test_lets_it() {
    let setup = Setup::new().await;
    let token = setup.token(&["federated_keys", "dns"], &[]).await;
    let gate = setup.fake.hold_next("/keys");
    let before = setup.fake.calls().len();
    let body = identity(&["dns"]);
    let mut held = Box::pin(setup.send(Method::POST, KEYS, &token, &body));
    let arrived = async {
        while setup.fake.calls().len() == before {
            tokio::task::yield_now().await;
        }
    };
    tokio::select! {
        biased;
        _ = &mut held => panic!("answered before it was let go"),
        () = within_hang("the held call", arrived) => {}
    }
    assert_eq!(setup.fake.identities().len(), 2);
    // Another call is not held.
    assert_eq!(setup.status("GET", KEYS, &token).await, 200);
    gate.open();
    assert_eq!(within_hang("its answer", held).await.status, 200);
}

#[tokio::test]
async fn a_pass_works_again_and_its_token_has_every_scope_for_an_hour() {
    let setup = Setup::new().await;
    let id = setup.fake.add_parent(&["dns", "users"], &[]);
    let pass = setup.pass(&id);
    let first = setup.exchange(&id, &pass).await;
    assert_eq!(first.body["expires_in"], 3600);
    // The scope that the form asked for is ignored.
    assert_eq!(first.body["scope"], "dns users");
    let second = setup.exchange(&id, &pass).await;
    assert_eq!(second.status, 200);
    assert_ne!(first.body["access_token"], second.body["access_token"]);

    let token = second.body["access_token"].as_str().unwrap();
    let path = "tailnet/-/dns/nameservers";
    assert_eq!(setup.status("POST", path, token).await, 200);
    setup.clock.advance(3599);
    assert_eq!(setup.status("POST", path, token).await, 200);
    setup.clock.advance(1);
    assert_eq!(setup.status("POST", path, token).await, 401);
    assert_eq!(setup.exchange(&id, &pass).await.status, 401);
}
