//! A regional AWS operation with one use of an attenuated STS session.
//! The controller never chooses an origin or receives the credentials.
use super::Failure;
use crate::{
    delegate::{intent::AwsRequest, run::DelegateUse},
    policy::{AwsKey, AwsTarget},
    proxy,
};
use aws_credential_types::Credentials;
use aws_sigv4::{
    http_request::{SignableBody, SignableRequest, SigningSettings, sign},
    sign::v4,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use reqwest::{
    Client, Request,
    header::{CONTENT_ENCODING, HeaderValue},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::time::{Duration, UNIX_EPOCH};
use warden_broker_proto::aws_policy::PolicyDocument;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    content_type: String,
    target: Option<String>,
    query: Vec<(String, String)>,
    body_b64: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Answer<'a> {
    #[serde(borrow)]
    assume_role_result: ResultBody<'a>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct ResultBody<'a> {
    #[serde(borrow)]
    credentials: TemporaryKeys<'a>,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct TemporaryKeys<'a> {
    access_key_id: &'a str,
    secret_access_key: &'a str,
    session_token: &'a str,
    expiration: &'a str,
}

fn unavailable<T>(_: T) -> Failure {
    Failure::Unavailable
}

fn origin(key: &AwsKey, service: &str) -> String {
    #[cfg(feature = "testkit")]
    if let Some((url, _)) = &key.fixture {
        return url.clone();
    }
    format!("https://{service}.{}.amazonaws.com", key.region)
}

fn client(grant: &DelegateUse<'_>, key: &AwsKey) -> Result<Client, Failure> {
    #[cfg(not(feature = "testkit"))]
    let _ = key;
    let builder = Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .timeout(grant.state.config.proxy.timeout);
    #[cfg(feature = "testkit")]
    let builder = if let Some((_, pem)) = &key.fixture {
        builder
            .tls_certs_only([reqwest::Certificate::from_pem(pem.as_bytes()).map_err(unavailable)?])
    } else {
        builder
    };
    builder.build().map_err(unavailable)
}

pub(crate) fn signed(
    req: Request,
    region: &str,
    service: &str,
    credentials: Credentials,
    now: i64,
) -> Result<Request, Failure> {
    signed_payload(req, region, service, credentials, now, None)
}

pub(crate) fn signed_payload(
    mut req: Request,
    region: &str,
    service: &str,
    credentials: Credentials,
    now: i64,
    hash: Option<String>,
) -> Result<Request, Failure> {
    let identity = credentials.into();
    let time = UNIX_EPOCH
        .checked_add(Duration::from_secs(now.try_into().map_err(unavailable)?))
        .ok_or(Failure::Unavailable)?;
    let mut settings = SigningSettings::default();
    if service == "s3" {
        use aws_sigv4::http_request::{
            PayloadChecksumKind, PercentEncodingMode, UriPathNormalizationMode,
        };
        settings.payload_checksum_kind = PayloadChecksumKind::XAmzSha256;
        settings.percent_encoding_mode = PercentEncodingMode::Single;
        settings.uri_path_normalization_mode = UriPathNormalizationMode::Disabled;
    }
    let params = v4::SigningParams::builder()
        .identity(&identity)
        .region(region)
        .name(service)
        .time(time)
        .settings(settings)
        .build()
        .map_err(unavailable)?
        .into();
    let headers = req
        .headers()
        .iter()
        .map(|(name, value)| Ok((name.as_str(), value.to_str().map_err(unavailable)?)))
        .collect::<Result<Vec<_>, Failure>>()?;
    let input = SignableRequest::new(
        req.method().as_str(),
        req.url().as_str(),
        headers.into_iter(),
        match hash {
            Some(digest) => SignableBody::Precomputed(digest),
            None => SignableBody::Bytes(
                req.body()
                    .and_then(reqwest::Body::as_bytes)
                    .ok_or(Failure::Invalid)?,
            ),
        },
    )
    .map_err(unavailable)?;
    let (instructions, _) = sign(input, &params).map_err(unavailable)?.into_parts();
    for (k, v) in instructions.headers() {
        let mut val = HeaderValue::from_str(v).map_err(unavailable)?;
        val.set_sensitive(true);
        req.headers_mut().insert(
            reqwest::header::HeaderName::from_bytes(k.as_bytes()).map_err(unavailable)?,
            val,
        );
    }
    Ok(req)
}

async fn send(
    grant: &DelegateUse<'_>,
    client: &Client,
    request: Request,
    limit: usize,
) -> Result<(u16, Zeroizing<Vec<u8>>), Failure> {
    grant.before_send().await?;
    let mut response = client.execute(request).await.map_err(unavailable)?;
    let code = response.status().as_u16();
    if !response.status().is_success() || response.headers().contains_key(CONTENT_ENCODING) {
        return Err(Failure::Unavailable);
    }
    let mut data = Zeroizing::new(Vec::new());
    while let Some(chunk) = response.chunk().await.map_err(unavailable)? {
        if chunk.len() > limit - data.len() {
            return Err(Failure::Unavailable);
        }
        data.extend_from_slice(&chunk);
    }
    Ok((code, data))
}

pub(crate) fn policy(r: &AwsRequest) -> Result<PolicyDocument, Failure> {
    // Explicit denies also constrain permissions from resource policies.
    let mut statements = vec![
        json!({"Effect":"Allow","Action":r.actions,"Resource":r.resource}),
        json!({"Effect":"Deny","NotAction":r.actions,"Resource":"*"}),
    ];
    if r.resource != "*" {
        statements.push(json!({"Effect":"Deny","Action":"*","NotResource":r.resource}));
    }
    PolicyDocument::parse(&json!({"Version":"2012-10-17","Statement":statements}).to_string())
        .map_err(|_| Failure::Invalid)
}

fn assume(
    client: &Client,
    key: &AwsKey,
    role: &AwsTarget,
    r: &AwsRequest,
    grant: &DelegateUse<'_>,
) -> Result<Request, Failure> {
    let doc = policy(r)?;
    let payload = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("Action", "AssumeRole")
        .append_pair("Version", "2011-06-15")
        .append_pair("RoleArn", role.role.as_str())
        .append_pair("DurationSeconds", "900")
        .append_pair("RoleSessionName", &grant.entry.fingerprint)
        .append_pair("SourceIdentity", &grant.entry.intent.session)
        .append_pair("Policy", doc.canonical())
        .finish();
    let request = client
        .post(origin(key, "sts"))
        .header("content-type", "application/x-www-form-urlencoded")
        .body(payload)
        .build()
        .map_err(unavailable)?;
    let source = Credentials::new(
        key.access_key_id.expose(),
        key.secret_access_key.expose(),
        None,
        None,
        "warden",
    );
    signed(request, &key.region, "sts", source, grant.state.clock.now())
}

fn operation(
    client: &Client,
    key: &AwsKey,
    service: &str,
    r: &AwsRequest,
    data: &[u8],
) -> Result<Request, Failure> {
    let invalid = |_| Failure::Invalid;
    let call: Call = serde_json::from_slice(data).map_err(invalid)?;
    if call.query.len() > 128
        || call
            .query
            .iter()
            .any(|(name, _)| name.to_ascii_lowercase().starts_with("x-amz-"))
        || call.content_type.len() > 128
        || call.target.as_ref().is_some_and(|s| s.len() > 256)
    {
        return Err(Failure::Invalid);
    }
    let mut url = url::Url::parse(&origin(key, service)).map_err(unavailable)?;
    url.set_path(&r.path);
    if url.path() != r.path {
        return Err(Failure::Invalid);
    }
    if !call.query.is_empty() {
        url.query_pairs_mut().extend_pairs(call.query);
    }
    let mut req = client
        .request(r.method.parse().map_err(|_| Failure::Invalid)?, url)
        .header("content-type", call.content_type);
    if let Some(target) = call.target {
        req = req.header("x-amz-target", target);
    }
    req.body(
        STANDARD
            .decode(call.body_b64)
            .map_err(|_| Failure::Invalid)?,
    )
    .build()
    .map_err(|_| Failure::Invalid)
}

pub(crate) async fn execute(
    grant: &DelegateUse<'_>,
    r: &AwsRequest,
    bytes: &[u8],
) -> Result<Value, Failure> {
    let state = grant.state;
    let key = state.backend.aws_key().await?.ok_or(Failure::Denied)?;
    let role = state.backend.aws_target(&r.target).await?;
    if key.destination(&role) != grant.entry.destination {
        return Err(Failure::Denied);
    }
    let service = role.service.as_deref().ok_or(Failure::Denied)?;
    let client = client(grant, &key)?;
    let op = operation(&client, &key, service, r, bytes)?;
    let request = assume(&client, &key, &role, r, grant)?;
    let (_, xml) = send(grant, &client, request, 64 * 1024).await?;
    let answer: Answer<'_> =
        quick_xml::de::from_str(std::str::from_utf8(&xml).map_err(unavailable)?)
            .map_err(unavailable)?;
    let session = answer.assume_role_result.credentials;
    let now = state.clock.now();
    let expires = session
        .expiration
        .parse::<jiff::Timestamp>()
        .map_err(unavailable)?
        .as_second();
    if expires <= now
        || expires > now.saturating_add(960)
        || !session.access_key_id.starts_with("ASIA")
        || session.secret_access_key.is_empty()
        || session.session_token.is_empty()
    {
        return Err(Failure::Unavailable);
    }
    let creds = Credentials::new(
        session.access_key_id,
        session.secret_access_key,
        Some(session.session_token.to_owned()),
        None,
        "sts",
    );
    let request = signed(op, &key.region, service, creds, now)?;
    let auth = request
        .headers()
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or(Failure::Unavailable)?;
    let credentials = proxy::Needles::new(session.session_token, auth);
    let keys = proxy::Needles::new(session.secret_access_key, session.access_key_id);
    let (status, body) = send(
        grant,
        &client,
        request,
        state.config.proxy.max_response_bytes,
    )
    .await?;
    if !role.return_body {
        return Ok(json!({"status":status}));
    }
    tokio::task::spawn_blocking(move || {
        if proxy::redact(&body, &credentials).1 != 0 || proxy::redact(&body, &keys).1 != 0 {
            return Err(Failure::Unavailable);
        }
        Ok(json!({"status":status,"body_b64":STANDARD.encode(&*body)}))
    })
    .await
    .map_err(unavailable)?
}
