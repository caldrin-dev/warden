//! One supervised allocation stream. The broker owns the upstream socket.
use super::{
    Action, Classification, Error, Guard, Method, Prepared, Projection, Provider, Request, Sent,
    Transport, actions, digest, identity, prepare, remaining,
};
use std::collections::BTreeMap;
use tokio::sync::mpsc::{Receiver, Sender};
use tokio_tungstenite::tungstenite::handshake::client::generate_key;
use zeroize::Zeroizing;

mod relay;
#[cfg(feature = "fuzzing")]
pub(crate) use relay::fuzz_frame;

const MAX: usize = 1024 * 1024;
const FRAME: usize = 64 * 1024;

/// A successful stream always has a head and terminal end marker.
pub enum Frame {
    Head {
        status: u16,
        headers: Vec<(String, String)>,
    },
    Data(Vec<u8>),
    End,
}

fn allocation(request: Request<'_>) -> Option<&str> {
    let path = request.path_and_query.path();
    match request.transport {
        Transport::Http => path.strip_prefix("/v1/client/fs/logs/"),
        Transport::WebSocket => path
            .strip_prefix("/v1/client/allocation/")?
            .strip_suffix("/exec"),
    }
}

/// Select the stream route independently of the agent. A call that names its host goes to AWS,
/// whatever its path looks like.
#[must_use]
pub fn is_stream(request: Request<'_>) -> bool {
    request.host.is_none() && allocation(request).is_some()
}

pub(super) fn upstream_path(request: Request<'_>) -> &str {
    let path = request.path_and_query.as_str();
    if matches!(request.transport, Transport::WebSocket) {
        path.strip_suffix("&stdin=true").unwrap_or(path)
    } else {
        path
    }
}

enum Mode {
    Logs { plain: bool },
    Exec { stdin: bool, tty: bool },
}

fn stream_target(request: Request<'_>) -> Option<&str> {
    let id = allocation(request)?;
    if request.method != Method::GET
        || !request.body.is_empty()
        || id.len() != 36
        || !id.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
        || request
            .headers
            .iter()
            .any(|(k, _)| k.as_str().starts_with("sec-websocket-"))
    {
        return None;
    }
    Some(id)
}

fn inspect(request: Request<'_>) -> Option<(Mode, String)> {
    let id = stream_target(request)?;
    let mut params = BTreeMap::new();
    for (name, value) in url::form_urlencoded::parse(request.path_and_query.query()?.as_bytes()) {
        if value.contains('\u{fffd}') || params.insert(name, value).is_some() {
            return None;
        }
    }
    let task = params.remove("task")?;
    if !identity(&task) {
        return None;
    }
    params.remove("namespace");
    params.remove("region");
    let result = match request.transport {
        Transport::WebSocket => {
            let command = serde_json::from_str::<Vec<String>>(&params.remove("command")?).ok()?;
            if command.is_empty()
                || command[0].is_empty()
                || command
                    .iter()
                    .any(|arg| !arg.is_ascii() || arg.chars().any(char::is_control))
            {
                return None;
            }
            let command = serde_json::to_string(&command).ok()?;
            if command.len() > 2048 {
                return None;
            }
            let tty = params.remove("tty")?.parse::<bool>().ok()?;
            let stdin = match params.remove("stdin") {
                None => false,
                Some(s)
                    if s == "true" && request.path_and_query.as_str().ends_with("&stdin=true") =>
                {
                    true
                }
                _ => return None,
            };
            if tty && !stdin {
                return None;
            }
            let input = if stdin {
                "Interactive input permitted. Input can execute additional commands."
            } else {
                "No standard input."
            };
            (
                Mode::Exec { stdin, tty },
                format!("Execute {command} on allocation {id} task {task}. TTY {tty}. {input}"),
            )
        }
        Transport::Http => {
            let kind = params.remove("type")?;
            if !matches!(kind.as_ref(), "stdout" | "stderr") {
                return None;
            }
            let plain = params
                .remove("plain")
                .as_deref()
                .unwrap_or("false")
                .parse()
                .ok()?;
            let follow = params
                .remove("follow")
                .as_deref()
                .unwrap_or("false")
                .parse::<bool>()
                .ok()?;
            let origin = params.remove("origin").unwrap_or("start".into());
            if !matches!(origin.as_ref(), "start" | "end") {
                return None;
            }
            let offset = params
                .remove("offset")
                .as_deref()
                .unwrap_or("0")
                .parse::<i64>()
                .ok()?;
            (
                Mode::Logs { plain },
                format!(
                    "Read {kind} logs of allocation {id} task {task}. Follow {follow}, offset {offset} from {origin}."
                ),
            )
        }
    };
    params.is_empty().then_some(result)
}

pub(super) fn classify(request: Request<'_>, provider: Provider) -> Result<Classification, Error> {
    let (_, effects) = inspect(request).ok_or(Error::Refused)?;
    let disclosure = "HTTP status and task output, possibly including secrets. Up to 1 MiB per direction, 64 KiB per frame and 120 seconds or earlier expiry.";
    Ok(Classification {
        provider,
        job: None,
        authority: digest(&format!("nomad-stream-v1/{effects}"))?,
        output: digest(&format!("nomad-stream-v1/{disclosure}"))?,
        effects,
        disclosure: disclosure.into(),
        permission: actions::stream(match request.transport {
            Transport::WebSocket => Action::Exec,
            Transport::Http => Action::ReadLogs,
        }),
        projection: Projection::Status,
    })
}

/// Whether `text` holds `token` in any mix of upper and lower case. An empty token is in every text.
/// Only where its first character stands is the rest compared.
fn holds(text: &[u8], token: &[u8]) -> bool {
    let Some(first) = token.first() else {
        return true;
    };
    let cases = (first.to_ascii_lowercase(), first.to_ascii_uppercase());
    memchr::memchr2_iter(cases.0, cases.1, text).any(|at| {
        text.get(at..at + token.len())
            .is_some_and(|part| part.eq_ignore_ascii_case(token))
    })
}

struct Session<'a, 'b> {
    guard: &'a Guard<'b>,
    expiry: i64,
    output: Sender<Frame>,
    left: usize,
    token: Zeroizing<String>,
    tail: Zeroizing<Vec<u8>>,
}

impl Session<'_, '_> {
    async fn live(&self) -> Option<()> {
        self.guard.check_active().await.ok()?;
        remaining(self.expiry, self.guard.state().clock.now())?;
        Some(())
    }

    async fn emit(&mut self, frame: Frame) -> Option<()> {
        if let Frame::Data(data) = &frame {
            if data.len() > FRAME || data.is_empty() {
                return None;
            }
            self.left = self.left.checked_sub(data.len())?;
        }
        let slot = self.output.reserve().await.ok()?;
        self.live().await?;
        slot.send(frame);
        Some(())
    }

    // Keep enough decoded history to detect split echoes, including when
    // Nomad JSON wraps each chunk in a separate base64 envelope.
    fn check(&mut self, data: &[u8]) -> Option<()> {
        self.tail.extend_from_slice(data);
        if holds(&self.tail, self.token.as_bytes())
            || crate::proxy::redact(
                &self.tail,
                &crate::proxy::Needles::new(&self.token, &self.token),
            )
            .1 != 0
        {
            return None;
        }
        let start = self.tail.len().saturating_sub(512);
        self.tail.drain(..start);
        Some(())
    }
}

/// Deliver one explicitly approved stream within the dispatch supervisor, and return the
/// HTTP status it began with. Missing End or a dropped channel means the outcome is uncertain.
pub async fn stream(
    guard: Guard<'_>,
    request: Request<'_>,
    input: Receiver<Vec<u8>>,
    output: Sender<Frame>,
) -> Sent<u16> {
    let Some((mode, _)) = inspect(request) else {
        return Sent::Unknown;
    };
    let ready = match prepare(&guard, request).await {
        Ok(ready) => ready,
        Err(why) => return why.into(),
    };
    carry(guard, mode, ready, input, output)
        .await
        .map_or(Sent::Unknown, Sent::Answered)
}

/// Send the prepared call and pass on what it streams, until it ends.
async fn carry(
    guard: Guard<'_>,
    mode: Mode,
    mut ready: Prepared,
    input: Receiver<Vec<u8>>,
    output: Sender<Frame>,
) -> Option<u16> {
    let key = generate_key();
    if matches!(mode, Mode::Exec { .. }) {
        *ready.call.version_mut() = http::Version::HTTP_11;
        for (k, v) in [
            ("connection", "Upgrade"),
            ("upgrade", "websocket"),
            ("sec-websocket-version", "13"),
            ("sec-websocket-key", key.as_str()),
        ] {
            ready.call.headers_mut().insert(k, v.parse().ok()?);
        }
    }
    let state = guard.state();
    let mut session = Session {
        guard: &guard,
        expiry: ready.expiry,
        output: output.clone(),
        left: MAX.min(state.limits.proxy.max_response_bytes),
        token: ready.token,
        tail: Zeroizing::default(),
    };
    guard.check_live().await.ok()?;
    let deadline = remaining(ready.expiry, state.clock.now())?;
    let run = async {
        let response = ready.client.execute(ready.call).await.ok()?;
        let status = response.status().as_u16();
        if response.headers().contains_key("content-encoding") {
            return None;
        }
        let head = Frame::Head {
            status,
            headers: Vec::new(),
        };
        match mode {
            Mode::Exec { stdin, tty } if status == 101 => {
                relay::exec(&mut session, response, key, input, stdin, tty).await?;
            }
            Mode::Logs { plain } if status == 200 => {
                session.emit(head).await?;
                relay::logs(&mut session, response, plain).await?;
            }
            _ if status >= 300 => session.emit(head).await?,
            _ => return None,
        }
        session.emit(Frame::End).await?;
        Some(status)
    };
    tokio::select! {
        biased;
        ()=output.closed()=>None,
        result=tokio::time::timeout(deadline,run)=>result.ok()?,
    }
}

#[cfg(test)]
mod tests;
