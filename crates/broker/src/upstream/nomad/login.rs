//! A short JWT proves which native policy and role names the operator
//! authorized. The cluster maps claims to ACLs and must return exactly that set.
use super::{DelegateUse, Failure, NomadTarget, bounded};
use aws_lc_rs::{rand::SystemRandom, signature::RSA_PKCS1_SHA256};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Role {
    name: String,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Login<'a> {
    #[serde(rename = "Type")]
    kind: &'a str,
    #[serde(rename = "SecretID")]
    secret: &'a str,
    expiration_time: &'a str,
    create_time: Option<&'a str>,
    policies: Option<Vec<String>>,
    roles: Option<Vec<Role>>,
    global: bool,
}

// No agent API or native controller can construct an operation guard.
pub(crate) async fn management_login(
    guard: &crate::operation::Guard<'_>,
    target: &crate::policy::NomadManagement,
    state: &crate::AppState,
) -> Result<(Zeroizing<String>, i64), Option<u16>> {
    let scope = guard.scope();
    if scope.destination.as_str() != target.destination() {
        return Err(None);
    }
    let now = state.clock.now();
    let claims = json!({
        "iss":"warden", "aud":target.0.audience, "authority":"management",
        "sub":scope.operation, "session":scope.session, "generation":scope.generation,
        "iat":now, "exp":now.saturating_add(60).min(guard.live_until()),
        "jti":guard.digest()
    });
    let request =
        login_request(&target.0, &claims, state.config.proxy.timeout).map_err(|_| None)?;
    let response = request.send().await.map_err(|_| None)?;
    let status = response.status().as_u16();
    if status != 200 {
        return Err(Some(status));
    }
    let body = bounded(response, 65536).await.map_err(|_| None)?;
    management_token(&body, state).ok_or(None)
}

/// The secret and the end of the management token that a login answered with, if it is one
/// that warden may use.
fn management_token(body: &[u8], state: &crate::AppState) -> Option<(Zeroizing<String>, i64)> {
    let login: Login<'_> = serde_json::from_slice(body).ok()?;
    let issued = login.create_time?.parse::<jiff::Timestamp>().ok()?;
    let expires = login.expiration_time.parse::<jiff::Timestamp>().ok()?;
    let now = state.clock.now();
    let lifetime = expires.as_nanosecond() - issued.as_nanosecond();
    if login.kind != "management"
        || login.global
        || !login.policies.unwrap_or_default().is_empty()
        || !login.roles.unwrap_or_default().is_empty()
        || !(1..=120_000_000_000).contains(&lifetime)
        || issued.as_second() > now
        || expires.as_second() <= now
        || !valid_secret(login.secret)
    {
        return None;
    }
    Some((Zeroizing::new(login.secret.to_owned()), expires.as_second()))
}

fn assertion(
    target: &NomadTarget,
    claims: &serde_json::Value,
) -> Result<Zeroizing<String>, Failure> {
    let mut token = Zeroizing::new(format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256","typ":"JWT"}"#),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    ));
    let mut signature = Zeroizing::new(vec![0u8; target.issuer.public_modulus_len()]);
    target
        .issuer
        .sign(
            &RSA_PKCS1_SHA256,
            &SystemRandom::new(),
            token.as_bytes(),
            &mut signature,
        )
        .map_err(|_| Failure::Unavailable)?;
    token.push('.');
    URL_SAFE_NO_PAD.encode_string(&*signature, &mut token);
    Ok(token)
}

pub(super) async fn exchange(
    grant: &DelegateUse<'_>,
    target: &NomadTarget,
    rights: &[String],
) -> Result<Zeroizing<String>, Failure> {
    let i = &grant.entry.intent;
    let now = grant.state.clock.now();
    let claims = json!({"iss":"warden","aud":target.audience,"sub":grant.delegate.as_str(),
        "iat":now,"exp":now.saturating_add(60).min(i.expires),"jti":grant.entry.fingerprint,
        "session":i.session,"generation":i.generation,"repository":i.repository,
        "project":i.project,"rights":rights});
    let request = login_request(target, &claims, grant.state.config.proxy.timeout)?;
    grant.before_send().await?;
    receive(request, grant.state, rights).await
}

pub(super) fn login_request(
    target: &NomadTarget,
    claims: &serde_json::Value,
    timeout: std::time::Duration,
) -> Result<reqwest::RequestBuilder, Failure> {
    #[derive(serde::Serialize)]
    #[serde(rename_all = "PascalCase")]
    struct LoginRequest<'a> {
        auth_method_name: &'a str,
        login_token: &'a str,
    }
    let jwt = assertion(target, claims)?;
    let mut url = target.origin.clone();
    url.set_path("/v1/acl/login");
    let request = target
        .client
        .post(url)
        .timeout(timeout)
        .json(&LoginRequest {
            auth_method_name: target.auth_method.as_str(),
            login_token: &jwt,
        });
    Ok(request)
}

pub(super) async fn receive(
    request: reqwest::RequestBuilder,
    state: &crate::AppState,
    rights: &[String],
) -> Result<Zeroizing<String>, Failure> {
    let body = bounded(
        request.send().await.map_err(|_| Failure::Unavailable)?,
        65536,
    )
    .await?;
    let login: Login<'_> = serde_json::from_slice(&body).map_err(|_| Failure::Unavailable)?;
    let now = state.clock.now();
    let expiry = login
        .expiration_time
        .parse::<jiff::Timestamp>()
        .map_err(|_| Failure::Unavailable)?
        .as_second();
    let mut received: Vec<_> = login
        .policies
        .unwrap_or_default()
        .iter()
        .map(|s| format!("policy:{s}"))
        .chain(
            login
                .roles
                .unwrap_or_default()
                .iter()
                .map(|r| format!("role:{}", r.name)),
        )
        .collect();
    received.sort_unstable();
    if login.kind != "client"
        || login.global
        || expiry <= now
        || expiry > now.saturating_add(300)
        || received != rights
        || !valid_secret(login.secret)
    {
        return Err(Failure::Unavailable);
    }
    Ok(Zeroizing::new(login.secret.to_owned()))
}

fn valid_secret(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
