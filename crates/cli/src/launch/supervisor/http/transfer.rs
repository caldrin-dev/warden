//! No detached readers or writers. Losing the caller or launch drops both
//! halves of the transfer, including while backpressure stalls a write.
use super::{Body, Generation, JobSender, response};
use crate::{
    launch::broker::{
        MAX,
        stream::{self, Stream},
    },
    launch::caller::Caller,
    unix_now,
};
use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures_util::{SinkExt as _, StreamExt as _};
use http_body_util::{BodyExt, Full, StreamBody};
use hyper::{
    Request, Response,
    body::{Bytes, Frame, Incoming},
    upgrade::OnUpgrade,
};
use hyper_util::rt::TokioIo;
use std::{convert::Infallible, time::Duration};
use tokio::{
    process::ChildStdin,
    sync::mpsc,
    time::{Instant, timeout_at},
};
use tokio_stream::wrappers::ReceiverStream;
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{Message, handshake::derive_accept_key, protocol::Role},
};
use warden_broker_proto::{
    launch::{Control, Execute, LIVE_SECS, Reply},
    operation::Operation,
};

pub(super) struct Upgrade {
    accept: String,
    connection: OnUpgrade,
}

pub(super) fn upgrade(req: &mut Request<Incoming>) -> Result<Option<Upgrade>> {
    let headers = req.headers();
    if !headers.contains_key("upgrade") {
        return Ok(None);
    }
    stream::check_upgrade(headers)?;
    let key = stream::single(headers, "sec-websocket-key")?;
    ensure!(
        req.version() == hyper::Version::HTTP_11
            && stream::single(headers, "sec-websocket-version")? == b"13"
            && STANDARD.decode(key)?.len() == 16,
        "invalid handshake"
    );
    Ok(Some(Upgrade {
        accept: derive_accept_key(key),
        connection: hyper::upgrade::on(req),
    }))
}

type Sender = mpsc::Sender<Result<Frame<Bytes>, Infallible>>;
enum Client {
    Logs(Sender),
    Exec(OnUpgrade, Option<ChildStdin>),
}
pub(super) struct Job {
    socket: Stream,
    client: Client,
    deadline: Instant,
}

pub(super) async fn open(
    generation: &Generation<'_>,
    body: &Execute,
    opening: stream::Opening,
    upgrade: Option<Upgrade>,
    input: Option<ChildStdin>,
    sender: JobSender,
) -> Result<Response<Body>> {
    let now = unix_now();
    let operation = Operation::parse(&STANDARD.decode(&body.operation_b64)?, now)?;
    // The broker ends the stream this long after the approval, which was not later than now.
    let end = operation.scope().end_before.min(now + LIVE_SECS);
    let deadline = Instant::now() + Duration::from_secs(u64::try_from(end - now)?);
    let (socket, status, headers) = timeout_at(deadline, async {
        let mut socket = generation.broker.stream(opening).await?;
        let Message::Text(text) = next(&mut socket).await? else {
            bail!("missing stream head")
        };
        let Control::Head { status, headers } = control(&text)? else {
            bail!("stream ended before head")
        };
        Ok::<_, anyhow::Error>((socket, status, headers))
    })
    .await??;
    let (reply, client) = if let Some(upgrade) = upgrade {
        ensure!(
            status == 101 && headers.is_empty(),
            "the exec did not open (status {status})"
        );
        let reply = Response::builder()
            .status(101)
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-accept", upgrade.accept)
            .body(Full::new(Bytes::new()).boxed_unsync())?;
        (reply, Client::Exec(upgrade.connection, input))
    } else {
        ensure!(
            status == 200,
            "the log stream did not open (status {status})"
        );
        let head = Reply {
            status,
            headers,
            body_b64: String::new(),
        };
        let head = response(
            head,
            generation.broker.rules(),
            &body.request.method,
            &body.request.path_and_query,
        )?;
        let (tx, rx) = mpsc::channel(32);
        let reply = head.map(|_| StreamBody::new(ReceiverStream::new(rx)).boxed_unsync());
        (reply, Client::Logs(tx))
    };
    sender
        .send(Job {
            socket,
            client,
            deadline,
        })
        .map_err(|_| anyhow::anyhow!("client disconnected"))?;
    Ok(reply)
}

fn control(text: &str) -> Result<Control> {
    serde_json::from_str(text).map_err(|_| anyhow::anyhow!("invalid stream control"))
}

impl Job {
    pub(super) async fn run(mut self, caller: &Caller) -> Result<()> {
        timeout_at(self.deadline, async {
            match self.client {
                // An exec reads from its tool, so it sees the end by itself.
                Client::Logs(tx) => tokio::select! {
                    biased;
                    done = logs(&mut self.socket, tx) => done,
                    () = caller.gone() => bail!("log reader disconnected"),
                },
                Client::Exec(upgrade, input) => exec(&mut self.socket, upgrade, input).await,
            }
        })
        .await?
    }
}

async fn next(socket: &mut Stream) -> Result<Message> {
    loop {
        match socket.next().await.context("stream lost")?? {
            Message::Ping(_) | Message::Pong(_) => {}
            message => return Ok(message),
        }
    }
}

fn charge(left: &mut usize, size: usize) -> Result<()> {
    ensure!(
        size != 0 && size <= 65536 && size <= *left,
        "invalid stream length"
    );
    *left -= size;
    Ok(())
}

fn data(message: Message, left: &mut usize) -> Result<Option<Bytes>> {
    match message {
        Message::Binary(bytes) => {
            charge(left, bytes.len())?;
            Ok(Some(bytes))
        }
        Message::Text(text) if matches!(control(&text)?, Control::End) => Ok(None),
        _ => bail!("unexpected stream frame"),
    }
}

async fn logs(socket: &mut Stream, tx: Sender) -> Result<()> {
    let mut left = MAX;
    loop {
        let message = tokio::select! {
            biased;
            ()=tx.closed()=>bail!("log reader disconnected"),
            result=next(socket)=>result?,
        };
        let Some(bytes) = data(message, &mut left)? else {
            return Ok(());
        };
        tx.try_send(Ok(Frame::data(bytes)))
            .map_err(|_| anyhow::anyhow!("log reader disconnected or stalled"))?;
        tokio::task::yield_now().await;
    }
}

fn json(text: &str) -> Result<serde_json::Value> {
    serde_json::from_str::<serde_json::Value>(text)
        .ok()
        .filter(serde_json::Value::is_object)
        .context("invalid exec frame")
}

async fn exec(socket: &mut Stream, upgrade: OnUpgrade, input: Option<ChildStdin>) -> Result<()> {
    let tool = WebSocketStream::from_raw_socket(
        TokioIo::new(upgrade.await?),
        Role::Server,
        Some(stream::config()),
    )
    .await;
    let (mut broker_tx, mut broker_rx) = socket.split();
    let (mut tool_tx, mut tool_rx) = tool.split();
    let (tx, mut rx) = mpsc::channel::<Message>(32);
    // Never await the tool writer in the broker reader. A peer that stops
    // reading cannot stop revocation or cancellation from being observed.
    let receive = async move {
        let mut left = MAX;
        let mut terminal = None;
        loop {
            let frame = broker_rx.next().await.context("stream lost")??;
            if matches!(frame, Message::Ping(_) | Message::Pong(_)) {
                continue;
            }
            let Some(bytes) = data(frame, &mut left)? else {
                return terminal.context("exec ended without a result");
            };
            ensure!(terminal.is_none(), "data after exec result");
            let text = std::str::from_utf8(&bytes)?;
            let value = json(text)?;
            if value["exited"] == true {
                ensure!(
                    value["result"]["exit_code"]
                        .as_i64()
                        .and_then(|n| i32::try_from(n).ok())
                        .is_some(),
                    "invalid exec result"
                );
                // Nomad exits as soon as it sees this message. Wait for the
                // broker's committed End before letting the command finish.
                terminal = Some(Message::text(text));
            } else {
                ensure!(value["result"].is_null(), "unexpected exec result");
                tx.try_send(Message::text(text))
                    .map_err(|_| anyhow::anyhow!("exec reader stalled"))?;
                tokio::task::yield_now().await;
            }
        }
    };
    let send = async {
        let mut outgoing = MAX;
        loop {
            match tool_rx.next().await.context("exec disconnected")?? {
                Message::Text(text) => {
                    charge(&mut outgoing, text.len())?;
                    json(&text)?;
                    broker_tx.send(Message::Binary(Bytes::from(text))).await?;
                }
                Message::Ping(_) | Message::Pong(_) => {}
                _ => bail!("exec client closed or sent an invalid message"),
            }
        }
    };
    let deliver = async {
        while let Some(frame) = rx.recv().await {
            tool_tx.send(frame).await?;
        }
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! {
        biased;
        result=async {tokio::try_join!(receive,deliver)}=>{
            let (terminal,())=result?;
            tool_tx.send(terminal).await?;
            let _=tool_tx.close().await;
            Ok(())
        }
        result=send=>result,
        result=stdin(input)=>result,
    }
}

// Tokio's blocking stdin worker can keep a cancelled launch alive. Poll
// before each bounded read instead. The child sees only its own pipe.
async fn stdin(input: Option<ChildStdin>) -> Result<()> {
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use tokio::io::AsyncWriteExt as _;
    if let Some(mut pipe) = input {
        let mut left = MAX;
        let source = std::io::stdin();
        let mut bytes = zeroize::Zeroizing::new([0u8; 8192]);
        loop {
            let mut descriptors = [PollFd::new(&source, PollFlags::IN)];
            if poll(&mut descriptors, Some(&Timespec::default()))? == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
                continue;
            }
            let size = rustix::io::read(&source, &mut bytes[..])?;
            if size == 0 {
                break;
            }
            charge(&mut left, size)?;
            pipe.write_all(&bytes[..size]).await?;
        }
    }
    std::future::pending().await
}
