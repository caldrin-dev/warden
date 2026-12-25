use super::{FRAME, Frame, MAX, Receiver, Session};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use futures_util::{SinkExt as _, StreamExt as _};
use reqwest::Response;
use serde::{Deserialize, Serialize};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Message,
        handshake::derive_accept_key,
        protocol::{Role, WebSocketConfig},
    },
};

// A full Nomad 64 KiB read expands to 87,384 bytes before JSON metadata.
const LOG_ENVELOPE: usize = 96 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "PascalCase")]
struct Log {
    #[serde(skip_serializing_if = "Option::is_none")]
    data: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    offset: Option<i64>,
}

impl Log {
    fn payload(&self) -> Option<Vec<u8>> {
        let data = STANDARD
            .decode(self.data.as_deref().unwrap_or_default())
            .ok()?;
        (data.len() <= FRAME).then_some(data)
    }
}

pub(super) async fn logs(
    session: &mut Session<'_, '_>,
    mut response: Response,
    plain: bool,
) -> Option<()> {
    let mut pending = Vec::new();
    let mut left = session.left;
    while let Some(bytes) = response.chunk().await.ok()? {
        left = left.checked_sub(bytes.len())?;
        for chunk in bytes.chunks(FRAME) {
            if plain {
                session.check(chunk)?;
                session.emit(Frame::Data(chunk.to_vec())).await?;
                continue;
            }
            pending.extend_from_slice(chunk);
            loop {
                let mut decoder = serde_json::Deserializer::from_slice(&pending).into_iter::<Log>();
                match decoder.next() {
                    None => {
                        pending.clear();
                        break;
                    }
                    Some(Err(err)) if err.is_eof() && pending.len() < LOG_ENVELOPE => break,
                    Some(Err(_)) => return None,
                    Some(Ok(log)) => {
                        let consumed = decoder.byte_offset();
                        if consumed > LOG_ENVELOPE {
                            return None;
                        }
                        session.check(&log.payload()?)?;
                        let mut bytes = serde_json::to_vec(&log).ok()?;
                        bytes.push(b'\n');
                        for part in bytes.chunks(FRAME) {
                            session.emit(Frame::Data(part.to_vec())).await?;
                        }
                        pending.drain(..consumed);
                    }
                }
            }
        }
    }
    pending.is_empty().then_some(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Io {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    data: String,
    #[serde(default)]
    close: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Size {
    height: u16,
    width: u16,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Input {
    #[serde(skip_serializing_if = "Option::is_none")]
    stdin: Option<Io>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tty_size: Option<Size>,
}

// Serde also accepts positional arrays for derived structs. Require
// JSON maps before applying defaults, retaining duplicate-field checks.
#[derive(Serialize)]
#[serde(transparent)]
struct Object<T>(T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::{MapAccess, Visitor, value::MapAccessDeserializer};
        struct MapOnly<T>(std::marker::PhantomData<T>);
        impl<'de, T: Deserialize<'de>> Visitor<'de> for MapOnly<T> {
            type Value = Object<T>;
            fn expecting(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                fmt.write_str("a Nomad JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }
        deserializer.deserialize_map(MapOnly(std::marker::PhantomData))
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Exit {
    // Nomad's protobuf JSON omits zero. Output still requires an explicit
    // terminal result object and rejects unknown fields and null codes.
    #[serde(default)]
    exit_code: i32,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Output {
    #[serde(skip_serializing_if = "Option::is_none")]
    stdout: Option<Io>,
    #[serde(skip_serializing_if = "Option::is_none")]
    stderr: Option<Io>,
    #[serde(default)]
    exited: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Object<Exit>>,
}

fn input_message(bytes: &[u8], stdin: bool, tty: bool) -> Option<Message> {
    if bytes.len() > FRAME {
        return None;
    }
    let input: Input = serde_json::from_slice(bytes).ok()?;
    if input.tty_size.is_some() && (!tty || input.stdin.is_some()) {
        return None;
    }
    if let Some(io) = &input.stdin {
        if (!stdin && !io.close) || (io.close && !io.data.is_empty()) {
            return None;
        }
        STANDARD.decode(&io.data).ok()?;
    }
    let text = serde_json::to_string(&input).ok()?;
    (text.len() <= FRAME).then(|| Message::text(text))
}

fn output(bytes: &[u8]) -> Option<Output> {
    if bytes.len() > FRAME {
        return None;
    }
    let Object(message): Object<Output> = serde_json::from_slice(bytes).ok()?;
    if message.exited != message.result.is_some()
        || (message.exited && (message.stdout.is_some() || message.stderr.is_some()))
        || (message.stdout.is_some() && message.stderr.is_some())
    {
        return None;
    }
    for io in [&message.stdout, &message.stderr].into_iter().flatten() {
        if io.close && !io.data.is_empty() {
            return None;
        }
    }
    Some(message)
}

async fn output_message(session: &mut Session<'_, '_>, bytes: &[u8]) -> Option<bool> {
    let message = output(bytes)?;
    for stream in [&message.stdout, &message.stderr].into_iter().flatten() {
        session.check(&STANDARD.decode(&stream.data).ok()?)?;
    }
    session
        .emit(Frame::Data(serde_json::to_vec(&message).ok()?))
        .await?;
    Some(message.exited)
}

#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_frame(kind: u8, bytes: &[u8]) -> Option<Vec<u8>> {
    match kind {
        0..=2 => Some(
            input_message(bytes, kind > 0, kind == 2)?
                .into_data()
                .to_vec(),
        ),
        3 => {
            let message = output(bytes)?;
            for io in [&message.stdout, &message.stderr].into_iter().flatten() {
                STANDARD.decode(&io.data).ok()?;
            }
            let canonical = serde_json::to_vec(&message).ok()?;
            (canonical.len() <= FRAME).then_some(canonical)
        }
        4 if bytes.len() <= LOG_ENVELOPE => {
            let log: Log = serde_json::from_slice(bytes).ok()?;
            log.payload()?;
            serde_json::to_vec(&log).ok()
        }
        _ => None,
    }
}

pub(super) async fn exec(
    session: &mut Session<'_, '_>,
    response: Response,
    key: String,
    mut input: Receiver<Vec<u8>>,
    stdin: bool,
    tty: bool,
) -> Option<()> {
    let headers = response.headers();
    for (name, expected) in [("connection", "Upgrade"), ("upgrade", "websocket")] {
        if headers.get_all(name).iter().count() != 1
            || !headers
                .get(name)?
                .as_bytes()
                .eq_ignore_ascii_case(expected.as_bytes())
        {
            return None;
        }
    }
    if headers.get_all("sec-websocket-accept").iter().count() != 1
        || headers.get("sec-websocket-accept")?.as_bytes()
            != derive_accept_key(key.as_bytes()).as_bytes()
        || headers.contains_key("sec-websocket-extensions")
        || headers.contains_key("sec-websocket-protocol")
    {
        return None;
    }
    let config = WebSocketConfig::default()
        .max_frame_size(Some(FRAME))
        .max_message_size(Some(FRAME));
    let socket = response.upgrade().await.ok()?;
    let mut ws = WebSocketStream::from_raw_socket(socket, Role::Client, Some(config)).await;
    session
        .emit(Frame::Head {
            status: 101,
            headers: Vec::new(),
        })
        .await?;
    let mut left = MAX;
    let mut upstream = session.left;
    loop {
        tokio::select! {
            bytes=input.recv()=>{
                let bytes=bytes?;
                let message=input_message(&bytes,stdin,tty)?;
                left=left.checked_sub(bytes.len().max(message.len()))?;
                session.live().await?;
                ws.send(message).await.ok()?;
            }
            received=ws.next()=>{
                let message=received?.ok()?;
                upstream=upstream.checked_sub(message.len().max(1))?;
                match message {
                    Message::Text(_) | Message::Binary(_)=>{
                        if output_message(session,&message.into_data()).await? {return Some(());}
                    }
                    Message::Ping(_) | Message::Pong(_)=>session.live().await?,
                    _=>return None,
                }
            }
        }
    }
}
