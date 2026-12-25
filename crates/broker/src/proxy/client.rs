//! The outbound side of the proxy: sending a checked request with the secret
//! header to the policy's origin, and turning the answer into what the agent
//! may see.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use http::header::{
    ACCEPT_ENCODING, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_RANGE, CONTENT_TYPE,
    TRANSFER_ENCODING,
};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use reqwest::{Certificate, Client, redirect};
use tower::util::MapResponseLayer;
use warden_broker_proto::ProxyResponse;

use super::redact::{Needles, redact, redact_name};
use super::rules::{OUTBOUND_ACCEPT_ENCODING, Prepared};
use super::slots::CallProgress;
use super::watch::GrantChecks;
use crate::policy::{ApiSecretPolicy, SecretValue};

/// Size and time limits of one proxied call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxyLimits {
    /// Largest request body the agent may send, decoded.
    pub max_request_bytes: usize,
    /// Largest response body accepted from upstream.
    pub max_response_bytes: usize,
    /// Time allowed for the whole call: connecting, sending, and reading the
    /// full response.
    pub timeout: Duration,
    /// Time allowed for connecting (TCP and TLS).
    pub connect_timeout: Duration,
    /// Calls one agent may have in flight at once.
    pub max_calls_per_agent: usize,
    /// Calls in flight at once, across all agents.
    pub max_calls: usize,
    /// How a call in flight checks its grant, and how long the grant's state may
    /// stay unreadable before the call stops. No setting changes it.
    pub grant_checks: GrantChecks,
}

impl Default for ProxyLimits {
    /// 1 MiB each way, 30 s in total, 10 s to connect, 4 calls in flight per
    /// agent and 16 overall, and the default [`GrantChecks`].
    fn default() -> Self {
        Self {
            max_request_bytes: 1024 * 1024,
            max_response_bytes: 1024 * 1024,
            timeout: Duration::from_secs(30),
            connect_timeout: Duration::from_secs(10),
            max_calls_per_agent: 4,
            max_calls: 16,
            grant_checks: GrantChecks::default(),
        }
    }
}

/// An upstream response read in full, before redaction.
#[derive(Debug)]
pub struct Upstream {
    /// Status code.
    pub status: StatusCode,
    /// Response headers as received.
    pub headers: HeaderMap,
    /// The whole body, at most [`ProxyLimits::max_response_bytes`].
    pub body: Vec<u8>,
}

/// Why a call produced no response for the agent. The messages are fixed:
/// none carries upstream text, which could quote the secret. Whether the call may
/// have taken effect all the same is for [`CallProgress::sent`] to say, whatever
/// the error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ProxyError {
    /// No connection or TLS session could be made.
    #[error("upstream unreachable")]
    Unreachable,
    /// The connection was made, then broke or carried no valid HTTP answer.
    #[error("upstream connection failed")]
    Broken,
    /// The call did not finish within the time limit.
    #[error("upstream timed out")]
    Timeout,
    /// The response body is larger than the limit; nothing is returned.
    #[error("response exceeds {0} bytes")]
    TooLarge(usize),
    /// The response is compressed, so redaction could not see into it.
    #[error("compressed responses are not supported")]
    Compressed,
    /// The response is only a part, so the secret could be split between two.
    #[error("partial responses are not supported")]
    Partial,
    /// The response declares a charset redaction cannot read.
    #[error("the response's charset is not supported, ask for utf-8")]
    Charset,
    /// The policy's pinned CA could not be loaded.
    #[error("the pinned CA certificate is unusable")]
    PinnedCa,
    /// The secret cannot be written into an HTTP header.
    #[error("the secret is not a valid header value")]
    Credential,
    /// The HTTP client could not be built.
    #[error("the HTTP client could not be set up")]
    Client,
}

impl ProxyError {
    /// The status the agent gets: 504 for a timeout, 500 for a broker-side
    /// fault, 502 for everything upstream did wrong.
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        match self {
            Self::Timeout => StatusCode::GATEWAY_TIMEOUT,
            Self::Credential | Self::Client => StatusCode::INTERNAL_SERVER_ERROR,
            Self::Unreachable
            | Self::Broken
            | Self::TooLarge(_)
            | Self::Compressed
            | Self::Partial
            | Self::Charset
            | Self::PinnedCa => StatusCode::BAD_GATEWAY,
        }
    }
}

/// Send `prepared` to the policy's origin with the secret in the policy's
/// header, and read the whole response.
///
/// A fresh client is built for every call, trusting only the policy's
/// pinned CA when it has one (the system roots otherwise), so no trust
/// decision is shared between policies. Redirects are returned, never
/// followed; no proxy is used; requests are never retried; the response
/// must be uncompressed. The header value is marked sensitive.
///
/// `progress` follows the call: whether the request may have reached the
/// upstream, then the answer as it arrives. Dropping the returned future
/// stops the call: the client and its connection go with it, and what had
/// arrived of the response is dropped unseen.
///
/// # Errors
/// A [`ProxyError`]; nothing partial is returned.
pub async fn forward(
    policy: &ApiSecretPolicy,
    secret: &SecretValue,
    prepared: Prepared,
    limits: &ProxyLimits,
    progress: &Arc<CallProgress>,
) -> Result<Upstream, ProxyError> {
    let client = client_for(policy, limits, progress)?;
    forward_with_client(&client, policy, secret, prepared, limits, progress).await
}

/// Use an already pinned provider client while preserving the proxy's
/// outbound header handling, response limits and audit progress.
pub(crate) async fn forward_with_client(
    client: &Client,
    policy: &ApiSecretPolicy,
    secret: &SecretValue,
    prepared: Prepared,
    limits: &ProxyLimits,
    progress: &CallProgress,
) -> Result<Upstream, ProxyError> {
    let rendered = policy.format.render(secret.expose());
    let mut value = HeaderValue::from_str(&rendered).map_err(|_| ProxyError::Credential)?;
    value.set_sensitive(true);
    let mut headers = prepared.headers;
    headers.insert(policy.header.clone(), value);
    headers.insert(
        ACCEPT_ENCODING,
        HeaderValue::from_static(OUTBOUND_ACCEPT_ENCODING),
    );
    let request = client
        .request(prepared.method, prepared.url)
        .headers(headers)
        .body(prepared.body);
    let failed = |e| failed(e, progress);
    let call = async {
        let mut response = request.send().await.map_err(failed)?;
        // First, so that the audit entry has the status of a refused answer too.
        let status = response.status();
        progress.response_started(status);
        refuse_encoded(response.headers())?;
        refuse_partial(status, response.headers())?;
        let max = limits.max_response_bytes;
        if response
            .content_length()
            .is_some_and(|len| usize::try_from(len).map_or(true, |len| len > max))
        {
            return Err(ProxyError::TooLarge(max));
        }
        let headers = std::mem::take(response.headers_mut());
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(failed)? {
            if chunk.len() > max - body.len() {
                return Err(ProxyError::TooLarge(max));
            }
            body.extend_from_slice(&chunk);
            progress.received(chunk.len());
        }
        Ok(Upstream {
            status,
            headers,
            body,
        })
    };
    tokio::time::timeout(limits.timeout, call)
        .await
        .map_err(|_| ProxyError::Timeout)?
}

/// A client for one call under `policy`, which tells `progress` once it is
/// connected.
fn client_for(
    policy: &ApiSecretPolicy,
    limits: &ProxyLimits,
    progress: &Arc<CallProgress>,
) -> Result<Client, ProxyError> {
    let progress = Arc::clone(progress);
    let mut builder = Client::builder()
        // Runs when TCP and TLS are up, just before the request is written. The
        // error of a failed call cannot say as much: a time limit that passes
        // looks the same on either side of this point.
        .connector_layer(MapResponseLayer::new(move |connection| {
            progress.connected();
            connection
        }))
        .https_only(true)
        .redirect(redirect::Policy::none())
        .referer(false)
        .no_proxy()
        .retry(reqwest::retry::never())
        .connect_timeout(limits.connect_timeout)
        .timeout(limits.timeout);
    if let Some(pem) = &policy.ca_pem {
        let roots =
            Certificate::from_pem_bundle(pem.as_bytes()).map_err(|_| ProxyError::PinnedCa)?;
        if roots.is_empty() {
            return Err(ProxyError::PinnedCa);
        }
        // Only these roots: in reqwest 0.13, `tls_certs_only` takes the
        // `with_root_certificates` branch of the rustls setup, whose root
        // store starts empty and holds just `roots`; the platform verifier
        // (and with it the system roots) is not used. `add_root_certificate`
        // alone would merge with the system roots instead. Re-check this
        // on every reqwest upgrade.
        builder = builder.tls_certs_only(roots);
    }
    builder.build().map_err(|e| {
        tracing::error!(error = %e.without_url(), "building the proxy HTTP client failed");
        ProxyError::Client
    })
}

/// The fixed error for a failed send or body read. The detail goes to the
/// server log without the URL (its query is the agent's business).
fn failed(e: reqwest::Error, progress: &CallProgress) -> ProxyError {
    let timed_out = e.is_timeout();
    tracing::warn!(error = %e.without_url(), "proxied call failed");
    if timed_out {
        ProxyError::Timeout
    } else if progress.sent() {
        ProxyError::Broken
    } else {
        ProxyError::Unreachable
    }
}

/// Refuse a response whose body is encoded in a way redaction cannot see
/// through: any `Content-Encoding` other than `identity`, or a
/// `Transfer-Encoding` other than `chunked`/`identity`, or a declared charset
/// it has no reading for.
fn refuse_encoded(headers: &HeaderMap) -> Result<(), ProxyError> {
    if !super::charset::is_redactable(headers) {
        return Err(ProxyError::Charset);
    }
    let only = |name: HeaderName, allowed: &[&str]| {
        headers.get_all(name).iter().all(|value| {
            value.to_str().is_ok_and(|text| {
                text.split(',')
                    .map(str::trim)
                    .filter(|token| !token.is_empty())
                    .all(|token| allowed.iter().any(|ok| token.eq_ignore_ascii_case(ok)))
            })
        })
    };
    if only(CONTENT_ENCODING, &["identity"]) && only(TRANSFER_ENCODING, &["chunked", "identity"]) {
        Ok(())
    } else {
        Err(ProxyError::Compressed)
    }
}

/// Refuse a response that says it is a part of one, or a difference from an earlier
/// one, whatever was asked: status 206 or 226, an `IM` header, one of the types made of
/// byte ranges, or a `Content-Range` that [`is_page_range`] does not accept.
///
/// Status 206 is refused whatever its `Content-Range` says. RFC 9110 lets a server define
/// range units of its own, and nothing makes them end between two values of a body. A
/// range without a unit can as well be one of bytes from a server that left the unit out.
fn refuse_partial(status: StatusCode, headers: &HeaderMap) -> Result<(), ProxyError> {
    let of_ranges = headers.get_all(CONTENT_TYPE).iter().any(|value| {
        value.as_bytes().split(|b| b",;".contains(b)).any(|part| {
            let part = part.trim_ascii();
            part.eq_ignore_ascii_case(b"multipart/byteranges")
                || part.eq_ignore_ascii_case(b"multipart/x-byteranges")
        })
    });
    if matches!(status, StatusCode::PARTIAL_CONTENT | StatusCode::IM_USED)
        || !headers.get_all(CONTENT_RANGE).iter().all(is_page_range)
        || headers.contains_key("im")
        || of_ranges
    {
        Err(ProxyError::Partial)
    } else {
        Ok(())
    }
}

/// Whether a `Content-Range` is one that APIs page with on ordinary answers: a range in
/// a named unit other than bytes (Heroku: `id a..b`), or the form of `PostgREST`, which
/// names no unit (`0-14/*`). Anything else may count bytes, so it is not.
fn is_page_range(value: &HeaderValue) -> bool {
    let is_token = |c: char| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c);
    let Ok(value) = value.to_str() else {
        return false;
    };
    // At every comma, as several headers can have been joined into one.
    let counts_bytes = value.split(',').any(|part| {
        part.trim()
            .split(|c| !is_token(c))
            .next()
            .is_some_and(|unit| unit.eq_ignore_ascii_case("bytes"))
    });
    let names_unit = value.split_once(' ').is_some_and(|(unit, range)| {
        // A digit or `*` first is a range without its unit, not a unit.
        unit.starts_with(|c: char| c.is_ascii_alphabetic())
            && unit.chars().all(is_token)
            && !range.trim().is_empty()
    });
    !counts_bytes && (names_unit || is_postgrest_range(value))
}

/// Whether `value` is `<first>-<last>` or, for no rows, `*`, then `/` and the number of
/// rows or, when it was not counted, `*`.
fn is_postgrest_range(value: &str) -> bool {
    let is_number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
    value.split_once('/').is_some_and(|(range, size)| {
        let range_ok = range == "*"
            || range
                .split_once('-')
                .is_some_and(|(first, last)| is_number(first) && is_number(last));
        range_ok && (size == "*" || is_number(size))
    })
}

/// Response headers that describe the connection or the body's framing, not
/// the response: never passed on. `Content-Length` is dropped too, since
/// redaction may change the body's length.
const DROPPED_HEADERS: [&str; 9] = [
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

/// What the agent gets back: hop-by-hop headers (the fixed list, plus any
/// named in `Connection`), `Content-Length` and headers whose name holds
/// the secret dropped, every other header value and the body redacted, and
/// the total number of redactions (a dropped name counts its matches).
#[must_use]
pub fn redact_response(upstream: &Upstream, needles: &Needles) -> ProxyResponse {
    let named_by_connection: Vec<String> = upstream
        .headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|token| token.trim().to_ascii_lowercase())
        .collect();
    let mut redactions = 0_u32;
    let mut headers = Vec::with_capacity(upstream.headers.len());
    for (name, value) in &upstream.headers {
        let name = name.as_str();
        if name == CONTENT_LENGTH.as_str()
            || DROPPED_HEADERS.contains(&name)
            || named_by_connection.iter().any(|n| n == name)
        {
            continue;
        }
        // A name carrying the secret (in any letter case: names are
        // lowercased) cannot be redacted into a valid header name: the
        // whole header goes.
        let (_, in_name) = redact_name(name.as_bytes(), needles);
        if in_name > 0 {
            redactions = redactions.saturating_add(in_name);
            continue;
        }
        let (clean, count) = redact(value.as_bytes(), needles);
        redactions = redactions.saturating_add(count);
        headers.push((
            name.to_owned(),
            String::from_utf8_lossy(&clean).into_owned(),
        ));
    }
    let (body, count) = redact(&upstream.body, needles);
    redactions = redactions.saturating_add(count);
    ProxyResponse {
        status: upstream.status.as_u16(),
        headers,
        body_b64: STANDARD.encode(body),
        redactions,
    }
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD;
    use http::{HeaderMap, HeaderValue, StatusCode};

    use super::{ProxyError, Upstream, redact_response, refuse_encoded, refuse_partial};
    use crate::proxy::Needles;

    const SECRET: &str = "s3cr3t-value-0123";

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(*name, HeaderValue::from_str(value).unwrap());
        }
        map
    }

    #[test]
    fn encoded_responses_are_refused() {
        for ok in [
            headers(&[]),
            headers(&[("content-encoding", "identity")]),
            headers(&[("content-encoding", "IDENTITY")]),
            headers(&[("transfer-encoding", "chunked")]),
        ] {
            assert_eq!(refuse_encoded(&ok), Ok(()), "{ok:?}");
        }
        for bad in [
            headers(&[("content-encoding", "gzip")]),
            headers(&[("content-encoding", "identity, br")]),
            headers(&[
                ("content-encoding", "identity"),
                ("content-encoding", "zstd"),
            ]),
            headers(&[("transfer-encoding", "gzip, chunked")]),
        ] {
            assert_eq!(refuse_encoded(&bad), Err(ProxyError::Compressed), "{bad:?}");
        }
    }

    #[test]
    fn partial_responses_are_refused() {
        for ok in [
            headers(&[]),
            headers(&[("accept-ranges", "bytes")]),
            headers(&[("content-type", "multipart/form-data; boundary=byteranges")]),
        ] {
            assert_eq!(refuse_partial(StatusCode::OK, &ok), Ok(()), "{ok:?}");
        }
        for bad in [
            headers(&[("content-range", "bytes 0-9/40")]),
            headers(&[("im", "range")]),
            headers(&[("content-type", "multipart/byteranges; boundary=x")]),
            headers(&[("content-type", "Multipart/X-ByteRanges;boundary=x")]),
            headers(&[
                ("content-type", "text/plain"),
                ("content-type", "multipart/byteranges"),
            ]),
        ] {
            assert_eq!(
                refuse_partial(StatusCode::OK, &bad),
                Err(ProxyError::Partial),
                "{bad:?}"
            );
        }
        for status in [StatusCode::PARTIAL_CONTENT, StatusCode::IM_USED] {
            for any in [
                headers(&[]),
                headers(&[("content-range", "id a..b")]),
                headers(&[("content-range", "0-24/321")]),
            ] {
                assert_eq!(
                    refuse_partial(status, &any),
                    Err(ProxyError::Partial),
                    "{status} {any:?}"
                );
            }
        }
    }

    #[test]
    fn a_content_range_passes_only_when_it_does_not_count_bytes() {
        for ok in [
            // PostgREST names no unit, and sends the last two for an empty result.
            "0-14/*",
            "0-24/3573458",
            "*/0",
            "*/*",
            "id a..b",
            "items 0-14/100",
            "name bytes..words",
        ] {
            let ok = headers(&[("content-range", ok)]);
            assert_eq!(refuse_partial(StatusCode::OK, &ok), Ok(()), "{ok:?}");
        }
        for bad in [
            "bytes 0-9/40",
            "Bytes 0-9/40",
            "bytes */40",
            "bytes  0-9/40",
            "bytes\t0-9/40",
            "bytes=0-9/40",
            "bytes",
            // Several headers joined into one.
            "items 0-1/2, bytes 0-9/40",
            "0-14/*,BYTES 0-9/40",
            // No unit, and not PostgREST's form.
            "",
            "items",
            "0-9",
            "0-/40",
            "-9/40",
            "0-9/",
            "0-9/4x",
            "0-9 /40",
            "* /40",
            "\"bytes\" 0-9/40",
            "it(ems 0-9/40",
        ] {
            let bad = headers(&[("content-range", bad)]);
            assert_eq!(
                refuse_partial(StatusCode::OK, &bad),
                Err(ProxyError::Partial),
                "{bad:?}"
            );
        }
        let mixed = headers(&[
            ("content-range", "items 0-1/2"),
            ("content-range", "bytes 0-9/40"),
        ]);
        assert_eq!(
            refuse_partial(StatusCode::OK, &mixed),
            Err(ProxyError::Partial)
        );
    }

    #[test]
    fn responses_in_charsets_redaction_cannot_read_are_refused() {
        for ok in [
            "application/json",
            "application/json; charset=utf-8",
            "text/html;charset=\"UTF8\"",
            "text/html; charset='iso-8859-1'",
            "text/plain; charset=Windows-1252; format=flowed",
            "text/html; charset=Shift_JIS",
            "text/html; charset=gb18030",
            "text/html; charset=",
            // Redaction reads these.
            "text/plain; charset=utf-16",
            "text/plain; charset=UTF-16BE",
            "text/plain; charset=utf-32le",
            "text/plain; charset=ucs-2",
            "application/octet-stream",
            "image/png",
        ] {
            assert_eq!(
                refuse_encoded(&headers(&[("content-type", ok)])),
                Ok(()),
                "{ok}"
            );
        }
        for bad in [
            "text/plain; charset=utf-7",
            "text/plain; charset=ibm037",
            "text/plain; charset=IBM-1047",
            "text/plain; CharSet=\"cp500\"",
            "text/plain; charset=ebcdic-cp-us",
            "text/plain; charset=x-made-up",
            "text/plain; charset=hz-gb-2312",
            "text/plain; charset*=us-ascii''ibm037",
            "text/plain; charset=utf-8; charset=ibm037",
        ] {
            assert!(
                refuse_encoded(&headers(&[("content-type", bad)])).is_err(),
                "{bad}"
            );
        }
        assert!(
            refuse_encoded(&headers(&[
                ("content-type", "text/plain"),
                ("content-type", "text/plain; charset=utf-7"),
            ]))
            .is_err()
        );
    }

    #[test]
    fn response_drops_hop_headers_and_redacts_everything() {
        let needles = Needles::new(SECRET, &format!("Bearer {SECRET}"));
        let upstream = Upstream {
            status: StatusCode::FOUND,
            headers: headers(&[
                ("connection", "x-private, close"),
                ("x-private", "hop"),
                ("keep-alive", "timeout=5"),
                ("content-length", "40"),
                (
                    "location",
                    &format!("https://elsewhere.example/?t={SECRET}"),
                ),
                ("x-b64", &STANDARD.encode(SECRET)),
                ("x-plain", "fine"),
            ]),
            body: format!("token={SECRET}&again={SECRET}").into_bytes(),
        };
        let response = redact_response(&upstream, &needles);
        assert_eq!(response.status, 302);
        assert_eq!(
            response.headers,
            [
                (
                    "location".to_owned(),
                    "https://elsewhere.example/?t=[REDACTED]".to_owned()
                ),
                ("x-b64".to_owned(), "[REDACTED]".to_owned()),
                ("x-plain".to_owned(), "fine".to_owned()),
            ]
        );
        assert_eq!(
            STANDARD.decode(&response.body_b64).unwrap(),
            b"token=[REDACTED]&again=[REDACTED]"
        );
        assert_eq!(response.redactions, 4);
    }

    #[test]
    fn header_names_carrying_the_secret_are_dropped_and_counted() {
        let secret = "abcdef0123456789";
        let needles = Needles::new(secret, &format!("Bearer {secret}"));
        let upstream = Upstream {
            status: StatusCode::OK,
            headers: headers(&[
                ("x-abcdef0123456789", "v"),
                ("x-token-abcdef0123456789-end", "w"),
                ("x-plain", "fine"),
            ]),
            body: Vec::new(),
        };
        let response = redact_response(&upstream, &needles);
        assert_eq!(
            response.headers,
            [("x-plain".to_owned(), "fine".to_owned())]
        );
        assert_eq!(response.redactions, 2);
    }

    #[test]
    fn header_names_match_the_secret_case_insensitively() {
        // The HTTP stack lowercases names, so a mixed-case secret echoed
        // into a name arrives in lowercase.
        let secret = "MiXeD-Case-Cred42";
        let needles = Needles::new(secret, &format!("Bearer {secret}"));
        let upstream = Upstream {
            status: StatusCode::OK,
            headers: headers(&[("x-mixed-case-cred42", "v"), ("x-plain", "fine")]),
            body: Vec::new(),
        };
        let response = redact_response(&upstream, &needles);
        assert_eq!(
            response.headers,
            [("x-plain".to_owned(), "fine".to_owned())]
        );
        assert_eq!(response.redactions, 1);
    }

    #[test]
    fn error_statuses_and_messages_are_fixed() {
        assert_eq!(ProxyError::Timeout.status(), StatusCode::GATEWAY_TIMEOUT);
        assert_eq!(ProxyError::Unreachable.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(ProxyError::Compressed.status(), StatusCode::BAD_GATEWAY);
        assert_eq!(ProxyError::TooLarge(10).status(), StatusCode::BAD_GATEWAY);
        assert_eq!(
            ProxyError::TooLarge(10).to_string(),
            "response exceeds 10 bytes"
        );
        assert_eq!(
            ProxyError::Compressed.to_string(),
            "compressed responses are not supported"
        );
    }
}
