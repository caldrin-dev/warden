//! Translate one authenticated HTTP/1 request. The broker independently checks
//! scope and disclosure. No redirect, retry, or alternate credential path.

use std::{convert::Infallible, sync::atomic::Ordering};

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request, Response, StatusCode,
    body::{Bytes, Incoming},
    header::{HeaderName, HeaderValue},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use warden_broker_proto::launch::{self, Reply, Transport};

use super::Generation;
use crate::launch::tls::{Channel, host_matches};

use crate::launch::broker::{MAX, canonical};

async fn capture(req: Request<Incoming>, expected: &str) -> Result<launch::Request> {
    ensure!(
        host_matches(&req, expected)
            && req.uri().authority().is_none()
            && req.uri().scheme().is_none()
            && req.method() != hyper::Method::CONNECT,
        "invalid client destination"
    );
    let path = req
        .uri()
        .path_and_query()
        .context("missing target")?
        .as_str();
    ensure!(
        path.starts_with('/') && !path.starts_with("//") && !path.contains('\\'),
        "invalid path"
    );
    let mut headers = Vec::new();
    for (name, value) in req.headers() {
        match name.as_str() {
            "host" | "content-length" => {}
            "accept-encoding" => {
                // Stock Nomad offers gzip. Only accept simple lists that
                // also permit an uncompressed response.
                ensure!(
                    value.to_str()?.split(',').all(|item| {
                        let item = item.trim();
                        item.eq_ignore_ascii_case("gzip") || item.eq_ignore_ascii_case("identity")
                    }),
                    "unsupported compression preference"
                );
            }
            "connection"
                if value.as_bytes().eq_ignore_ascii_case(b"close")
                    || value.as_bytes().eq_ignore_ascii_case(b"keep-alive") => {}
            "authorization"
            | "cookie"
            | "connection"
            | "transfer-encoding"
            | "te"
            | "upgrade"
            | "keep-alive"
            | "proxy-authorization"
            | "proxy-connection"
            | "trailer"
            | "x-nomad-token"
            | "sec-websocket-key"
            | "sec-websocket-version" => anyhow::bail!("reserved header"),
            _ => headers.push((name.as_str().to_owned(), STANDARD.encode(value))),
        }
    }
    let path_and_query = path.to_owned();
    let method = req.method().to_string();
    let body = Limited::new(req.into_body(), MAX)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("invalid client body"))?;
    ensure!(body.trailers().is_none(), "unexpected trailers");
    canonical(launch::Request {
        transport: Transport::Http,
        method,
        path_and_query,
        headers,
        body_b64: STANDARD.encode(body.to_bytes()),
    })
}

fn response(reply: Reply) -> Result<Response<Full<Bytes>>> {
    let status = StatusCode::from_u16(reply.status)?;
    ensure!(
        status.is_success() || status.is_client_error() || status.is_server_error(),
        "invalid response status"
    );
    let body = STANDARD.decode(reply.body_b64)?;
    ensure!(body.len() <= MAX, "response too large");
    let mut result = Response::new(Full::new(Bytes::from(body)));
    *result.status_mut() = status;
    for (name, value) in reply.headers {
        ensure!(
            matches!(
                name.as_str(),
                "content-type"
                    | "x-nomad-index"
                    | "x-nomad-knownleader"
                    | "x-nomad-lastcontact"
                    | "x-nomad-nexttoken"
                    | "retry-after"
            ),
            "unapproved response header"
        );
        let name = HeaderName::from_bytes(name.as_bytes())?;
        let value = HeaderValue::from_bytes(&STANDARD.decode(value)?)?;
        ensure!(
            result.headers_mut().insert(name, value).is_none(),
            "duplicate response header"
        );
    }
    Ok(result)
}

async fn dispatch(
    req: Request<Incoming>,
    expected: &str,
    generation: &Generation<'_>,
) -> Result<Response<Full<Bytes>>> {
    let request = capture(req, expected).await?;
    let previous = generation.started.swap(true, Ordering::AcqRel);
    let reference = if let Some(approved) = &generation.upfront {
        ensure!(!previous, "upfront operation already used");
        approved.clone()
    } else {
        generation.broker.approve(&request, generation.end).await?
    };
    let body = super::Broker::prepare(reference, request)?;
    generation.sending.store(true, Ordering::Release);
    let reply = response(generation.broker.execute(&body).await?)?;
    generation.sending.store(false, Ordering::Release);
    Ok(reply)
}

pub(super) async fn serve(channel: Channel, generation: &Generation<'_>) -> Result<()> {
    let service = service_fn(|req| async {
        generation.failed.store(true, Ordering::Release);
        let result = dispatch(req, &channel.expected_host, generation).await;
        if result.is_ok() {
            generation.failed.store(false, Ordering::Release);
        }
        let response = result.unwrap_or_else(|_| {
            let mut denial = Response::new(Full::new(Bytes::new()));
            *denial.status_mut() = if generation.sending.load(Ordering::Acquire) {
                StatusCode::BAD_GATEWAY
            } else {
                StatusCode::FORBIDDEN
            };
            denial
        });
        Ok::<_, Infallible>(response)
    });
    http1::Builder::new()
        .keep_alive(false)
        .max_buf_size(32768)
        .serve_connection(TokioIo::new(channel.stream), service)
        .await?;
    Ok(())
}
