//! The demo has a receipt key, without which no approver device can be enrolled.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use ssh_encoding::Encode as _;
use ssh_key::private::Ed25519Keypair;
use ssh_key::{HashAlg, PrivateKey};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpStream;
use warden_broker::store;
use warden_broker_proto::AgentName;
use warden_broker_proto::signing::{
    AGENT_HEADER, NAMESPACE, NONCE_HEADER, Nonce, SIGNATURE_HEADER, SignedRequestParts,
    TIMESTAMP_HEADER, canonical_message,
};
use warden_demo::Demo;

const APP: &str = "desk-app";
const ENROLMENTS: &str = "/v1/approver/enrolments";

/// Trust `APP` with `key` as an approval screen, as if the owner had approved it at `now`.
async fn trust(pool: &PgPool, key: &PrivateKey, now: i64) {
    let public = key.public_key();
    sqlx::query(
        "INSERT INTO requests (id, agent, fingerprint, dedupe_key, body, approval_token_hash,
             status, created_at, expires_at)
         VALUES ('ask', 'demo-agent', 'fp', 'ask', '{}', 'ask', 'approved', $1, $1)",
    )
    .bind(now)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO trusted_apps (id, name, public_key, key_fingerprint, created_at)
         VALUES ('0123456789abcdef0123456789abcdef', $1, $2, $3, $4)",
    )
    .bind(APP)
    .bind(public.to_openssh().unwrap())
    .bind(public.fingerprint(HashAlg::Sha256).to_string())
    .bind(now)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO trusted_app_roles (request_id, app_id, role, passkey_id, approved_at, ends_at)
         VALUES ('ask', '0123456789abcdef0123456789abcdef', 'approval_screen', 'p', $1, $1 + 3600)",
    )
    .bind(now)
    .execute(pool)
    .await
    .unwrap();
}

/// `POST target` with `body`, signed by `key` as `APP` at `now`: the whole answer, as text.
async fn post(demo: &Demo, key: &PrivateKey, target: &str, body: &str, now: i64) -> String {
    let name: AgentName = APP.parse().unwrap();
    let audience = store::audience(demo.pool()).await.unwrap();
    let nonce = Nonce::random();
    let message = canonical_message(&SignedRequestParts {
        audience: &audience,
        agent: &name,
        method: "POST",
        target,
        timestamp: now,
        nonce: &nonce,
        body_sha256: Sha256::digest(body).into(),
    })
    .unwrap();
    let signature = key.sign(NAMESPACE, HashAlg::Sha512, message.as_bytes());
    let mut blob = Vec::new();
    signature.unwrap().encode(&mut blob).unwrap();
    let signature = STANDARD.encode(blob);
    let host = format!("127.0.0.1:{}", demo.api_url().port().unwrap());
    let request = format!(
        "POST {target} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\n\
         {AGENT_HEADER}: {APP}\r\n{TIMESTAMP_HEADER}: {now}\r\n{NONCE_HEADER}: {}\r\n\
         {SIGNATURE_HEADER}: {signature}\r\n\r\n{body}",
        body.len(),
        nonce.as_str(),
    );
    let mut stream = TcpStream::connect(&host).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    answer
}

#[tokio::test]
async fn an_enrolment_can_start_in_the_demo() {
    let demo = Demo::start().await.unwrap();
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).unwrap();
    let key = PrivateKey::new(Ed25519Keypair::from_seed(&seed).into(), "").unwrap();
    // The demo reads the clock of this machine.
    let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let now = i64::try_from(since.as_secs()).unwrap();
    trust(demo.pool(), &key, now).await;
    let body = serde_json::json!({
        "kind": "phone", "label": "Test phone", "commitment": "ab".repeat(32),
    })
    .to_string();
    let answer = post(&demo, &key, ENROLMENTS, &body, now).await;
    demo.finish().await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 201 "), "{answer}");
    let (_, body) = answer.split_once("\r\n\r\n").unwrap();
    let started: serde_json::Value = serde_json::from_str(body).unwrap();
    let receipt = STANDARD.decode(started["receipt_key"].as_str().unwrap());
    assert_eq!(receipt.unwrap().len(), 32, "{started}");
}
