//! Translate one authenticated HTTP/1 request. The broker independently checks
//! scope and disclosure. No redirect, retry, or alternate credential path.

use std::{
    convert::Infallible,
    sync::{Mutex, atomic::Ordering},
};

use anyhow::{Context, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http_body_util::{BodyExt, Full, Limited, combinators::UnsyncBoxBody};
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
use crate::launch::broker::stream;
use tokio::sync::oneshot;
mod transfer;
type Body = UnsyncBoxBody<Bytes, Infallible>;
type JobSender = oneshot::Sender<transfer::Job>;
use crate::launch::tls::{Channel, host_matches};

use crate::launch::broker::{MAX, canonical};

async fn capture(
    req: Request<Incoming>,
    expected: &str,
    ws: bool,
    interactive: bool,
) -> Result<launch::Request> {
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
            "upgrade" | "connection" | "sec-websocket-version" | "sec-websocket-key" if ws => {}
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
    let mut path_and_query = path.to_owned();
    if ws {
        ensure!(
            stream::exec(path) && req.method() == hyper::Method::GET,
            "unsupported upgrade"
        );
        let query = req.uri().query().context("missing exec query")?;
        ensure!(
            !url::form_urlencoded::parse(query.as_bytes())
                .any(|(name, _)| name.eq_ignore_ascii_case("stdin")),
            "reserved exec parameter"
        );
        if interactive {
            path_and_query.push_str("&stdin=true");
        }
    }
    let method = req.method().to_string();
    let body = Limited::new(req.into_body(), MAX)
        .collect()
        .await
        .map_err(|_| anyhow::anyhow!("invalid client body"))?;
    ensure!(body.trailers().is_none(), "unexpected trailers");
    canonical(launch::Request {
        transport: if ws {
            Transport::WebSocket
        } else {
            Transport::Http
        },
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
    mut req: Request<Incoming>,
    expected: &str,
    generation: &Generation<'_>,
    sender: JobSender,
) -> Result<Response<Body>> {
    let upgrade = transfer::upgrade(&mut req)?;
    let input = if upgrade.is_some() {
        generation
            .stdin
            .lock()
            .map_err(|_| anyhow::anyhow!("input unavailable"))?
            .take()
    } else {
        None
    };
    let request = capture(req, expected, upgrade.is_some(), input.is_some()).await?;
    let streaming =
        upgrade.is_some() || (request.method == "GET" && stream::logs(&request.path_and_query));
    let previous = generation.started.swap(true, Ordering::AcqRel);
    let reference = if let Some(approved) = &generation.upfront {
        ensure!(!previous, "upfront operation already used");
        approved.clone()
    } else {
        generation.broker.approve(&request, generation.end).await?
    };
    let body = super::Broker::prepare(reference, request)?;
    generation.sending.fetch_add(1, Ordering::AcqRel);
    if streaming {
        return transfer::open(generation, &body, upgrade, input, sender).await;
    }
    let reply = response(generation.broker.execute(&body).await?)?;
    generation.sending.fetch_sub(1, Ordering::AcqRel);
    Ok(reply.map(BodyExt::boxed_unsync))
}

pub(super) async fn serve(channel: Channel, generation: &Generation<'_>) -> Result<()> {
    let (tx, mut rx) = oneshot::channel();
    let sender = Mutex::new(Some(tx));
    let failed = std::sync::atomic::AtomicBool::new(false);
    let service = service_fn(|req| async {
        generation.pending.fetch_add(1, Ordering::AcqRel);
        let next = sender.lock().ok().and_then(|mut value| value.take());
        let result = if let Some(tx) = next {
            dispatch(req, &channel.expected_host, generation, tx).await
        } else {
            Err(anyhow::anyhow!("unexpected pipelining"))
        };
        let response = result.unwrap_or_else(|_| {
            failed.store(true, Ordering::Release);
            let mut denial = Response::new(Full::new(Bytes::new()).boxed_unsync());
            *denial.status_mut() = if generation.sending.load(Ordering::Acquire) != 0 {
                StatusCode::BAD_GATEWAY
            } else {
                StatusCode::FORBIDDEN
            };
            denial
        });
        Ok::<_, Infallible>(response)
    });
    let server = http1::Builder::new()
        .keep_alive(false)
        .max_buf_size(32768)
        .serve_connection(TokioIo::new(channel.stream), service)
        .with_upgrades();
    tokio::pin!(server);
    let (job, finished) = tokio::select! {
        biased;
        job=&mut rx=>(job.ok(),false),
        result=&mut server=>{result?;(rx.try_recv().ok(),true)},
    };
    let finish = async {
        if !finished {
            server.await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    if let Some(job) = job {
        tokio::try_join!(finish, job.run())?;
        generation.sending.fetch_sub(1, Ordering::AcqRel);
    } else {
        finish.await?;
    }
    ensure!(
        !failed.load(Ordering::Acquire) && sender.lock().is_ok_and(|v| v.is_none()),
        "launch operation refused"
    );
    generation.pending.fetch_sub(1, Ordering::AcqRel);
    Ok(())
}
