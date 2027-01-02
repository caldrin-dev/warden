//! The bodies and answers of the fake upstream: those that try to get a secret out, redirect,
//! stream too much or too slowly.

use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::response::Response;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use futures_util::StreamExt as _;
use http_body_util::Channel;
use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};

use super::{Abandonment, Gate, HUGE_BYTES, Rest, SLOW_PREFIX};

pub(super) fn respond(
    status: StatusCode,
    headers: &[(&'static str, String)],
    body: Body,
) -> Response {
    let mut response = Response::new(body);
    *response.status_mut() = status;
    for (name, value) in headers {
        if let Ok(value) = HeaderValue::from_str(value) {
            response
                .headers_mut()
                .append(HeaderName::from_static(name), value);
        }
    }
    response
}

/// Each header value raw, in standard and URL-safe base64, inside a larger
/// base64 blob (as HTTP Basic credentials are), percent-encoded in upper and
/// lower case, and JSON-escaped with `\/`; the body raw and in base64. The
/// same values, raw and in base64, come back as `x-echo-<name>` and
/// `x-echo-b64-<name>` headers.
pub(super) fn echo(headers: &HeaderMap, body: &[u8]) -> Response {
    let mut text = String::new();
    let mut out = HeaderMap::new();
    for (name, value) in headers {
        let raw = String::from_utf8_lossy(value.as_bytes()).into_owned();
        let pct = utf8_percent_encode(&raw, NON_ALPHANUMERIC).to_string();
        let json = serde_json::to_string(&raw)
            .unwrap_or_default()
            .replace('/', "\\/");
        let lines = [
            format!("raw {name}: {raw}"),
            format!("b64 {name}: {}", STANDARD.encode(&raw)),
            format!("b64url {name}: {}", URL_SAFE_NO_PAD.encode(&raw)),
            format!("b64blob {name}: {}", STANDARD.encode(format!("user:{raw}"))),
            format!("pct {name}: {pct}"),
            format!("pct-lower {name}: {}", lowercase_escapes(&pct)),
            format!("json {name}: {json}"),
        ];
        for line in lines {
            text.push_str(&line);
            text.push('\n');
        }
        for (prefix, echoed) in [
            ("x-echo-", raw.clone()),
            ("x-echo-b64-", STANDARD.encode(&raw)),
        ] {
            if let (Ok(n), Ok(v)) = (
                HeaderName::from_bytes(format!("{prefix}{name}").as_bytes()),
                HeaderValue::from_str(&echoed),
            ) {
                out.append(n, v);
            }
        }
    }
    text.push_str("body: ");
    text.push_str(&String::from_utf8_lossy(body));
    text.push_str("\nbody-b64: ");
    text.push_str(&STANDARD.encode(body));
    text.push('\n');
    let mut response = respond(StatusCode::OK, &[], Body::from(text));
    response.headers_mut().extend(out);
    response
}

/// `x-seen-<credential>: 1`, with the credential taken from `Authorization`,
/// and a harmless `x-plain` header.
pub(super) fn name_echo(headers: &HeaderMap) -> Response {
    let mut response = respond(
        StatusCode::OK,
        &[("x-plain", "fine".to_owned())],
        Body::empty(),
    );
    let credential = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.strip_prefix("Bearer ").unwrap_or(v));
    if let Some(name) =
        credential.and_then(|c| HeaderName::from_bytes(format!("x-seen-{c}").as_bytes()).ok())
    {
        response
            .headers_mut()
            .append(name, HeaderValue::from_static("1"));
    }
    response
}

fn lowercase_escapes(pct: &str) -> String {
    let mut out = String::with_capacity(pct.len());
    let mut hex_left = 0;
    for c in pct.chars() {
        if hex_left > 0 {
            out.push(c.to_ascii_lowercase());
            hex_left -= 1;
        } else {
            if c == '%' {
                hex_left = 2;
            }
            out.push(c);
        }
    }
    out
}

pub(super) fn redirect(headers: &HeaderMap) -> Response {
    let auth = headers
        .get(header::AUTHORIZATION)
        .map_or_default(|v| String::from_utf8_lossy(v.as_bytes()).into_owned());
    let location = format!(
        "https://elsewhere.example/collect?auth={}",
        utf8_percent_encode(&auth, NON_ALPHANUMERIC)
    );
    respond(
        StatusCode::FOUND,
        &[("location", location)],
        Body::from("moved"),
    )
}

/// `body` in chunks of `bytes`, so that its length is not known up front.
pub(super) fn in_chunks(body: Vec<u8>, bytes: usize) -> Body {
    let (mut tx, stream) = Channel::<Bytes>::new(1);
    tokio::spawn(async move {
        for chunk in body.chunks(bytes) {
            if tx.send_data(Bytes::copy_from_slice(chunk)).await.is_err() {
                return;
            }
        }
    });
    Body::new(stream)
}

/// Opens its gate when dropped, which is what happens to the body of an answer once it was sent or
/// its connection was closed.
struct OpensOnDrop(Gate);

impl Drop for OpensOnDrop {
    fn drop(&mut self) {
        self.0.open();
    }
}

/// `body`, and `rest` once its gate opens, or a broken connection then if it `breaks`.
pub(super) fn in_two(body: Vec<u8>, rest: Rest, breaks: bool) -> Body {
    let Rest {
        gate,
        done,
        body: last,
        end,
    } = rest;
    let done = OpensOnDrop(done);
    let end = async move {
        let _done = done;
        end.opened().await;
        // Hyper sends no empty chunk, so this is only the wait.
        Ok(Bytes::new())
    };
    let rest = async move {
        gate.opened().await;
        if breaks {
            Err(std::io::Error::from(std::io::ErrorKind::ConnectionReset))
        } else {
            Ok(Bytes::from(last))
        }
    };
    let first = futures_util::stream::iter([Ok(Bytes::from(body))]);
    let rest = futures_util::stream::once(rest);
    Body::from_stream(first.chain(rest).chain(futures_util::stream::once(end)))
}

/// [`HUGE_BYTES`] in 64 KiB chunks, with no `Content-Length`.
pub(super) fn huge_chunked() -> Body {
    let (mut tx, body) = Channel::<Bytes>::new(1);
    tokio::spawn(async move {
        let chunk = Bytes::from(vec![b'b'; 64 * 1024]);
        for _ in 0..HUGE_BYTES / chunk.len() {
            if tx.send_data(chunk.clone()).await.is_err() {
                return;
            }
        }
    });
    Body::new(body)
}

/// The `Authorization` value, then short chunks until the caller is gone, which
/// is what `abandonment` then records. A chunk this size every few milliseconds
/// stays under the response limit for far longer than any call may last.
pub(super) fn drip(headers: &HeaderMap, abandonment: Abandonment) -> Body {
    let echoed = headers
        .get(header::AUTHORIZATION)
        .map_or_default(|v| Bytes::copy_from_slice(v.as_bytes()));
    let (mut tx, body) = Channel::<Bytes>::new(1);
    tokio::spawn(async move {
        let _abandonment = abandonment;
        let mut next = echoed;
        while tx.send_data(next).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(5)).await;
            next = Bytes::from_static(b".");
        }
    });
    Body::new(body)
}

/// [`SLOW_PREFIX`], then a minute of silence before the rest.
pub(super) fn slow() -> Body {
    let (mut tx, body) = Channel::<Bytes>::new(1);
    tokio::spawn(async move {
        if tx.send_data(Bytes::from_static(SLOW_PREFIX)).await.is_ok() {
            tokio::time::sleep(Duration::from_secs(60)).await;
            let _ = tx.send_data(Bytes::from_static(b" and the rest")).await;
        }
    });
    Body::new(body)
}
