//! An authenticated, empty GET commits to the exact first text message. A 101
//! alone conveys no permission to contact the provider. The caller is
//! authenticated, and the nonce of a signed request consumed, before switching
//! protocols.
use super::{
    AppState, Caller, Digest, Execute, Failure, Request, Transport, consume, denied, nomad,
    release, unavailable,
};
use crate::{
    load::WaitSlots,
    operation::{Guard, Sent},
    requests::sha256_hex,
    serve::Connection,
};
use axum::{
    Extension,
    extract::{
        Path, State,
        ws::{Message, WebSocket, WebSocketUpgrade},
    },
    response::Response,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::HeaderMap;
use std::time::Duration;
use tokio::{sync::mpsc, time::timeout};
use warden_broker_proto::{
    launch::{self, Control},
    operation::{Operation, Scope},
};

const MAX: usize = 65_536;
const TOTAL: usize = 1024 * 1024;
const OPEN: Duration = Duration::from_secs(5);

// Include the exact operation envelope and JSON escaping before creating
// a request, so that the owner never gets one that cannot be used.
pub(super) fn check_opening(
    scope: &Scope,
    request: Request<'_>,
    raw: launch::Request,
) -> Result<(), Failure> {
    let op = Operation::bind(scope, request, scope.issued).map_err(|_| denied())?;
    let opening = Execute {
        operation_b64: STANDARD.encode(op.encode()),
        request: raw,
    };
    let encoded = zeroize::Zeroizing::new(serde_json::to_vec(&opening).map_err(|_| denied())?);
    if encoded.len() > MAX {
        return Err(denied());
    }
    Ok(())
}

pub(in crate::api) async fn stream(
    State(state): State<AppState>,
    caller: Caller,
    Path(digest): Path<Digest>,
    Extension(waits): Extension<WaitSlots>,
    Extension(mut conn): Extension<Connection>,
    (headers, upgrade): (HeaderMap, WebSocketUpgrade),
    body: axum::body::Bytes,
) -> Result<Response, Failure> {
    if !body.is_empty()
        || headers.contains_key("origin")
        || headers.contains_key("sec-websocket-protocol")
    {
        return Err(denied());
    }
    let wait = waits.try_acquire(caller.agent()).ok_or_else(unavailable)?;
    let enrolled: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM proxy_launcher_policy WHERE agent=$1 AND fingerprint=$2)",
    )
    .bind(caller.agent().as_str())
    .bind(caller.key_fingerprint())
    .fetch_one(&state.pool)
    .await
    .map_err(|_| unavailable())?;
    if !enrolled {
        return Err(denied());
    }
    Ok(upgrade
        .max_message_size(MAX)
        .max_frame_size(MAX)
        .on_upgrade(move |mut socket| async move {
            tokio::select! {
                biased;
                _=conn.stopping.changed()=>{},
                _=run(&state,&caller,&digest,&mut socket)=>{},
            }
            drop((wait, conn));
        }))
}

async fn run(
    state: &AppState,
    caller: &Caller,
    digest: &Digest,
    socket: &mut WebSocket,
) -> Option<()> {
    let text = timeout(OPEN, async {
        loop {
            match socket.recv().await?.ok()? {
                Message::Text(text) => return Some(text),
                Message::Ping(_) | Message::Pong(_) => {}
                _ => return None,
            }
        }
    })
    .await
    .ok()??;
    if sha256_hex(&text) != digest.as_str() {
        return None;
    }
    let Execute {
        operation_b64,
        request,
    } = serde_json::from_str(&text).ok()?;
    let review = state
        .requests
        .reviews
        .authenticated(caller, &operation_b64)
        .ok()?;
    let bytes = review.launch.decode(&request, false).ok()?;
    let mut headers = Vec::new();
    let request = bytes.request(&mut headers);
    // Keep the same spend and deadline across heartbeats. No application
    // data may precede the confirmed upstream head.
    let spend = consume(state, &review, request, true);
    let deadline = tokio::time::sleep(OPEN);
    tokio::pin!(spend, deadline);
    let dispatch = loop {
        tokio::select! {
            biased;
            () = &mut deadline => return None,
            frame = socket.recv() => match frame?.ok()? {
                Message::Ping(_) | Message::Pong(_) => {},
                _ => return None,
            },
            result = &mut spend => break result.ok()?,
        }
    };
    let sent = dispatch
        .run(
            || review.live(state),
            async |guard| exchange(guard, request, socket).await,
        )
        .await;
    release(state, &review);
    sent.ok()?;
    // End means both the upstream exchange and the ledger completed.
    timeout(OPEN, control(socket, &Control::End)).await.ok()?
}

async fn control(socket: &mut WebSocket, msg: &Control) -> Option<()> {
    socket
        .send(Message::Text(serde_json::to_string(msg).ok()?.into()))
        .await
        .ok()
}

async fn exchange(guard: Guard<'_>, request: Request<'_>, socket: &mut WebSocket) -> Sent<u16> {
    let (input, rx) = mpsc::channel(2);
    let (tx, output) = mpsc::channel(2);
    let exec = matches!(request.transport, Transport::WebSocket);
    // The error is what the adapter knows, or nothing when the relay broke off.
    let done = tokio::try_join!(
        async {
            match nomad::stream(guard, request, rx, tx).await {
                Sent::Answered(status) => Ok(status),
                unanswered => Err(Some(unanswered)),
            }
        },
        async { relay(socket, exec, input, output).await.ok_or(None) },
    );
    match done {
        Ok((status, ())) => Sent::Answered(status),
        Err(unanswered) => unanswered.unwrap_or(Sent::Unknown),
    }
}

async fn relay(
    socket: &mut WebSocket,
    exec: bool,
    input: mpsc::Sender<Vec<u8>>,
    mut output: mpsc::Receiver<nomad::Frame>,
) -> Option<()> {
    let mut opened = false;
    let mut inbound = TOTAL;
    let mut outbound = TOTAL;
    let mut pending = None;
    loop {
        tokio::select! {
            biased;
            // Apply backpressure without blocking the opposite direction.
            permit = input.reserve(), if pending.is_some() => {
                permit.ok()?.send(pending.take()?);
            }
            incoming = socket.recv(), if pending.is_none() => match incoming?.ok()? {
                Message::Binary(data) if opened && exec && !data.is_empty() => {
                    inbound = inbound.checked_sub(data.len())?;
                    pending = Some(data.to_vec());
                }
                Message::Ping(_) | Message::Pong(_) => {},
                _ => return None,
            },
            frame = output.recv() => match frame? {
                nomad::Frame::Head { status, headers } if !opened => {
                    let headers = headers.into_iter().map(|(name,value)| (name, STANDARD.encode(value))).collect();
                    control(socket, &Control::Head { status, headers }).await?;
                    opened = true;
                }
                nomad::Frame::Data(data) if opened && data.len() <= MAX => {
                    outbound = outbound.checked_sub(data.len())?;
                    socket.send(Message::Binary(data.into())).await.ok()?;
                }
                nomad::Frame::End if opened => return Some(()),
                _ => return None,
            }
        }
    }
}
