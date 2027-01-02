//! The built image, serving with nothing it can write. `scripts/test-image-serving.sh`
//! starts it and its database, and runs this test, which acts as the agent, the owner and
//! the operator, and restarts the container in between.

use std::process::Command;
use std::time::Duration;

use axum::http::StatusCode;
use reqwest::{Client, RequestBuilder};
use serde_json::{Value, json};
use ssh_key::Certificate;
use url::Url;
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{
    BaseUrls, SoftAuthenticator, TEST_ORIGIN, TEST_OWNER, TestBroker, TestResponse,
};
use warden_broker_proto::{CreatedResponse, GrantAccess, GrantView, Id, RequestStatus, Window};
use webauthn_authenticator_rs::WebauthnAuthenticator as _;
use webauthn_rs::prelude::CreationChallengeResponse;

/// What the script tells the test.
fn setting(name: &str) -> String {
    std::env::var(name)
        .unwrap_or_else(|_| panic!("{name} is not set: run scripts/test-image-serving.sh"))
}

/// Run `docker` and return what it prints on stdout.
fn docker(args: &[&str]) -> String {
    let out = Command::new("docker").args(args).output().unwrap();
    assert!(
        out.status.success(),
        "docker {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// The running container, and clients of its two listeners.
struct Image {
    container: String,
    client: Client,
    urls: BaseUrls,
}

impl Image {
    fn running(container: String) -> Self {
        // Docker may publish a restarted container on other ports.
        let published = |port| {
            let address = docker(&["port", &container, port]);
            let address = address.lines().next().expect("a published port");
            Url::parse(&format!("http://{address}/")).unwrap()
        };
        Self {
            urls: BaseUrls {
                api: published("8080/tcp"),
                approval: published("8081/tcp"),
            },
            client: Client::builder().no_proxy().build().unwrap(),
            container,
        }
    }

    /// Stop the container and start it again, and wait until it serves.
    async fn restart(self) -> Self {
        docker(&["restart", &self.container]);
        let image = Self::running(self.container);
        within_hang("the restarted image serving", async {
            let health = image.urls.api.join("healthz").unwrap();
            while !matches!(image.client.get(health.clone()).send().await,
                Ok(answer) if answer.status() == StatusCode::OK)
            {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        image
    }

    /// Run a `warden-server` command in the container, as an operator does.
    fn server(&self, args: &[&str]) -> String {
        docker(&[&["exec", &self.container, "/warden-server"], args].concat())
    }

    async fn owner_post(&self, path: &str, body: &Value) -> TestResponse {
        let url = self.urls.approval.join(path).unwrap();
        send(
            self.client
                .post(url)
                .header("Origin", TEST_ORIGIN)
                .json(body),
        )
        .await
    }

    async fn enroll_passkey(&self) -> SoftAuthenticator {
        let printed = self.server(&["enroll"]);
        let code = printed
            .lines()
            .find_map(|line| line.strip_prefix("enrollment code: "))
            .expect("an enrollment code");
        let begin = self
            .owner_post("enroll/begin", &json!({"code": code, "label": "soft"}))
            .await;
        assert_eq!(begin.status, StatusCode::OK, "{}", begin.body);
        let begin = begin.json();
        let options: CreationChallengeResponse =
            serde_json::from_value(begin["options"].clone()).unwrap();
        let mut passkey = SoftAuthenticator::new(true);
        let credential = passkey
            .do_registration(Url::parse(TEST_ORIGIN).unwrap(), options)
            .unwrap();
        let finish = json!({"ceremony": begin["ceremony"], "credential": credential});
        let finish = self.owner_post("enroll/finish", &finish).await;
        assert_eq!(finish.status, StatusCode::OK, "{}", finish.body);
        passkey
    }

    async fn request(&self, key: &str, goal: &str) -> Id {
        let request = TestBroker::pi_request(goal, Window::M30);
        let url = self.urls.api.join("v1/requests").unwrap();
        let created = send(self.client.post(url).bearer_auth(key).json(&request)).await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
        let id = serde_json::from_str::<CreatedResponse>(&created.body)
            .unwrap()
            .id;
        // Notification runs in the background. Wait for this request's delivery
        // before replacing its link or restarting the image (warden-2tpg).
        within_hang("the image recording notification", async {
            while !self.audit_entries().iter().any(|entry| {
                let event = &entry["event"];
                event["type"] == "notified" && event["id"] == id.as_str()
            }) {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
        id
    }

    /// Approve a request from the list of pending ones, with a passkey.
    async fn approve(&self, passkey: &mut SoftAuthenticator, id: &Id) {
        let opened = self
            .owner_post(&format!("pending/{id}/open"), &json!({}))
            .await;
        assert_eq!(opened.status, StatusCode::OK, "{}", opened.body);
        let link = Url::parse(opened.json()["link"].as_str().unwrap()).unwrap();
        let path = link.path().trim_start_matches('/');

        let page = send(self.client.get(self.urls.approval.join(path).unwrap())).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        let (_, target) = page.body.split_once(r#"data-target=""#).unwrap();
        let (target, _) = target.split_once('"').unwrap();
        let begin = json!({"window": Window::M30, "target": target});
        let begin = self.owner_post(&format!("{path}/begin"), &begin).await;
        let (ceremony, credential) = TestBroker::sign(passkey, &begin);
        let finish = json!({"ceremony": ceremony, "credential": credential});
        let finish = self.owner_post(&format!("{path}/finish"), &finish).await;
        assert_eq!(finish.status, StatusCode::OK, "{}", finish.body);
    }

    async fn api_get(&self, key: &str, path: &str) -> TestResponse {
        let url = self.urls.api.join(path).unwrap();
        let answer = send(self.client.get(url).bearer_auth(key)).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.body);
        answer
    }

    async fn status(&self, key: &str, id: &Id) -> RequestStatus {
        let answer = self.api_get(key, &format!("v1/requests/{id}")).await;
        serde_json::from_str(&answer.body).unwrap()
    }

    async fn granted(&self, key: &str, id: &Id) -> GrantView {
        match self.status(key, id).await {
            RequestStatus::Approved(grant) => grant,
            other => panic!("expected a grant, got {other:?}"),
        }
    }

    /// The agent's active grants.
    async fn grants(&self, key: &str) -> Vec<GrantView> {
        serde_json::from_str(&self.api_get(key, "v1/grants").await.body).unwrap()
    }

    async fn revoke(&self, key: &str, grant: &GrantView) {
        let path = format!("v1/grants/{}/revoke", grant.grant_id);
        let url = self.urls.api.join(&path).unwrap();
        let revoked = send(self.client.post(url).bearer_auth(key)).await;
        assert_eq!(revoked.status, StatusCode::NO_CONTENT, "{}", revoked.body);
    }

    fn audit_entries(&self) -> Vec<Value> {
        self.server(&["audit", "export"])
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// Verify the audit log in the container, and return the kinds of its entries.
    fn audited(&self) -> Vec<String> {
        let kinds: Vec<_> = self
            .audit_entries()
            .iter()
            .map(|entry| entry["event"]["type"].as_str().unwrap().to_owned())
            .collect();
        let verified = self.server(&["audit", "verify"]);
        let expected = format!("audit log ok: {} entries, ", kinds.len());
        assert!(verified.starts_with(&expected), "{verified}");
        kinds
    }
}

/// Send a request that Tailscale Serve would mark as the owner's.
async fn send(request: RequestBuilder) -> TestResponse {
    let request = request.header("Tailscale-User-Login", TEST_OWNER);
    let answer = request.send().await.unwrap();
    TestResponse {
        status: answer.status(),
        headers: answer.headers().clone(),
        body: answer.text().await.unwrap(),
    }
}

#[tokio::test]
#[ignore = "needs a built image and Docker: run scripts/test-image-serving.sh"]
async fn the_image_serves_and_keeps_its_state_with_nothing_writable() {
    let image = Image::running(setting("WARDEN_TEST_CONTAINER"));
    let key = image.server(&["agent", "add", "bot"]);
    let key = key.trim();
    let mut passkey = image.enroll_passkey().await;

    // One grant that is revoked, one that stays and one request that waits.
    let revoked = image.request(key, "revoked before the restart").await;
    image.approve(&mut passkey, &revoked).await;
    let grant = image.granted(key, &revoked).await;
    let GrantAccess::Ssh(ssh) = &grant.access else {
        panic!("expected an ssh grant");
    };
    let certificate = Certificate::from_openssh(&ssh.certificate).unwrap();
    let ca = setting("WARDEN_TEST_CA_FINGERPRINT").parse().unwrap();
    let now = u64::try_from(grant.not_before).unwrap();
    certificate.validate_at(now, &[ca]).unwrap();
    assert_eq!(certificate.valid_principals(), ["warden:pi:alice"]);
    image.revoke(key, &grant).await;

    let kept = image.request(key, "kept over the restart").await;
    image.approve(&mut passkey, &kept).await;
    let kept = image.granted(key, &kept).await;
    let waiting = image.request(key, "approved after the restart").await;
    let before = image.audited();

    let image = image.restart().await;

    assert_eq!(image.status(key, &revoked).await, RequestStatus::Revoked);
    assert_eq!(image.grants(key).await, std::slice::from_ref(&kept));
    assert_eq!(image.status(key, &waiting).await, RequestStatus::Pending);
    image.approve(&mut passkey, &waiting).await;
    let last = image.granted(key, &waiting).await;
    image.revoke(key, &kept).await;
    assert_eq!(image.grants(key).await, [last]);

    let after = image.audited();
    assert_eq!(after[..before.len()], before);
    let requested = ["request_created", "notified"];
    let approved = ["approval_link_replaced", "approved", "cert_issued"];
    let expected = [
        &["agent_added", "enrollment_code_created", "passkey_enrolled"][..],
        &requested,
        &approved,
        &["grant_revoked"],
        &requested,
        &approved,
        &requested,
        // The restart is here.
        &approved,
        &["grant_revoked"],
    ];
    assert_eq!(after, expected.concat());
}
