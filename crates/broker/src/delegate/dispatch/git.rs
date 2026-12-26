//! Git smart HTTP, with a single fixed service for each direction.
//! The controller supplies "advertise" or "rpc\n" + the native packet bytes.
//! It cannot choose headers, a URL or a different repository.
use super::super::limit;
use super::{Entry, Failure, Use, github};
use crate::{
    AppState,
    github_app::InstallationToken,
    github_http::{self, Payload},
    load::BodyReservation,
};
use axum::{
    body::{Body, Bytes},
    response::Response,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{Method, header};
use secrecy::ExposeSecret as _;
use serde_json::Value;
use std::io;
use tokio::sync::mpsc;
use tokio_stream::{StreamExt as _, wrappers::ReceiverStream};
use warden_broker_proto::DelegateName;
use zeroize::Zeroizing;

const MAX_RESULT: usize = 512 * 1024 * 1024;
const CHUNK: usize = 128 * 1024;
const ZERO: &str = "0000000000000000000000000000000000000000";

enum Packet<'a> {
    Flush,
    Delimiter,
    Data(&'a [u8]),
}
fn packet<'a>(bytes: &mut &'a [u8]) -> Result<Packet<'a>, Failure> {
    let (prefix, rest) = bytes.split_at_checked(4).ok_or(Failure::Invalid)?;
    if !prefix.iter().all(u8::is_ascii_hexdigit) {
        return Err(Failure::Invalid);
    }
    let n = usize::from_str_radix(
        std::str::from_utf8(prefix).map_err(|_| Failure::Invalid)?,
        16,
    )
    .map_err(|_| Failure::Invalid)?;
    *bytes = rest;
    match n {
        0 => Ok(Packet::Flush),
        1 => Ok(Packet::Delimiter),
        5..=65520 => {
            let (data, left) = rest.split_at_checked(n - 4).ok_or(Failure::Invalid)?;
            *bytes = left;
            Ok(Packet::Data(data))
        }
        _ => Err(Failure::Invalid),
    }
}
fn fetch(mut bytes: &[u8]) -> Result<(), Failure> {
    let Packet::Data(start) = packet(&mut bytes)? else {
        return Err(Failure::Denied);
    };
    if !matches!(
        start.strip_suffix(b"\n").unwrap_or(start),
        b"command=ls-refs" | b"command=fetch"
    ) {
        return Err(Failure::Denied);
    }
    let mut arguments = false;
    for _ in 0..131_072 {
        match packet(&mut bytes)? {
            Packet::Flush if arguments && bytes.is_empty() => return Ok(()),
            Packet::Delimiter if !arguments => arguments = true,
            Packet::Data(d)
                if !d.starts_with(b"server-option")
                    && !d.starts_with(b"command=")
                    && !d.starts_with(b"packfile-uris")
                    && !d.contains(&0) => {}
            _ => return Err(Failure::Denied),
        }
    }
    Err(Failure::Invalid)
}

struct Change<'a> {
    old: &'a str,
    branch: &'a str,
}
#[cfg(feature = "fuzzing")]
pub(in crate::delegate) fn packet_directions(data: &[u8]) -> (bool, Option<&str>) {
    (
        fetch(data).is_ok(),
        push(data).ok().map(|change| change.branch),
    )
}

fn push(mut bytes: &[u8]) -> Result<Change<'_>, Failure> {
    // One non-deleting branch update. No push options, deletes, shallow
    // boundaries, tags, secondary commands or signed push certificates.
    let Packet::Data(line) = packet(&mut bytes)? else {
        return Err(Failure::Denied);
    };
    let text = std::str::from_utf8(line)
        .map_err(|_| Failure::Invalid)?
        .trim_end_matches('\n');
    let (command, caps) = text.split_once('\0').ok_or(Failure::Invalid)?;
    if caps.split_ascii_whitespace().any(|c| {
        !(matches!(
            c,
            "report-status"
                | "report-status-v2"
                | "side-band-64k"
                | "quiet"
                | "atomic"
                | "ofs-delta"
                | "object-format=sha1"
        ) || c.starts_with("agent=git/") && c.bytes().all(|b| b.is_ascii_graphic()))
    }) {
        return Err(Failure::Denied);
    }
    let mut words = command.split(' ');
    let (Some(old), Some(new), Some(reference), None) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return Err(Failure::Invalid);
    };
    let branch = reference
        .strip_prefix("refs/heads/")
        .ok_or(Failure::Denied)?;
    if !github::rest::oid(old)
        || !github::rest::oid(new)
        || new == ZERO
        || new == old
        || !github::rest::branch(branch)
        || matches!(
            branch
                .split('/')
                .next()
                .unwrap_or("")
                .to_ascii_lowercase()
                .as_str(),
            "main" | "master" | "trunk" | "production" | "release" | "releases" | "stable"
        )
        || !matches!(packet(&mut bytes)?, Packet::Flush)
        || !bytes.starts_with(b"PACK")
        || bytes.len() < 32
    {
        return Err(Failure::Denied);
    }
    Ok(Change { old, branch })
}

async fn get(
    grant: &Use<'_>,
    token: &InstallationToken,
    path: &str,
    new: bool,
) -> Result<Option<Value>, Failure> {
    let response = github::send(
        grant,
        token,
        Method::GET,
        path,
        github_http::JSON,
        Payload::Empty,
    )
    .await?;
    if new && response.status() == 404 {
        return Ok(None);
    }
    if response.status() != 200 {
        return Err(Failure::Denied);
    }
    let data = github_http::read_body(response, 512 * 1024)
        .await
        .map_err(|_| Failure::Unavailable)?;
    serde_json::from_slice(&data)
        .map(Some)
        .map_err(|_| Failure::Unavailable)
}

async fn unprotected(
    grant: &Use<'_>,
    token: &InstallationToken,
    change: &Change<'_>,
) -> Result<(), Failure> {
    let base = format!("/repos/{}", grant.entry.intent.repository);
    let repo = get(grant, token, &base, false)
        .await?
        .ok_or(Failure::Denied)?;
    if repo["default_branch"]
        .as_str()
        .is_none_or(|b| !github::rest::branch(b) || b.eq_ignore_ascii_case(change.branch))
    {
        return Err(Failure::Denied);
    }
    let name = change.branch.replace('/', "%2F");
    let rules = get(
        grant,
        token,
        &format!("{base}/rules/branches/{name}"),
        false,
    )
    .await?;
    if !rules
        .as_ref()
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty)
    {
        return Err(Failure::Denied);
    }
    let branch = get(
        grant,
        token,
        &format!("{base}/branches/{name}"),
        change.old == ZERO,
    )
    .await?;
    let Some(branch) = branch else {
        return if change.old == ZERO {
            Ok(())
        } else {
            Err(Failure::Denied)
        };
    };
    if change.old == ZERO
        || branch["name"] != change.branch
        || branch["commit"]["sha"] != change.old
        || branch["protected"] != false
    {
        return Err(Failure::Denied);
    }
    Ok(())
}

pub(in crate::delegate) struct Stream {
    response: reqwest::Response,
    token: InstallationToken,
    encoded: Zeroizing<String>,
    media: String,
}

async fn authorize(grant: &Use<'_>, data: &[u8], read: bool) -> Result<InstallationToken, Failure> {
    let mut change = None;
    if data != b"advertise" {
        let bytes = data.strip_prefix(b"rpc\n").ok_or(Failure::Invalid)?;
        if read {
            fetch(bytes)?;
        } else {
            let update = push(bytes)?;
            limit::writable(
                grant.state,
                grant.delegate,
                &grant.entry.intent,
                grant.entry.revision,
                update.branch,
            )
            .await?;
            change = Some(update);
        }
    }
    let token = github::mint(grant).await?;
    if let Some(change) = change {
        unprotected(grant, &token, &change).await?;
    }
    Ok(token)
}

pub(super) enum Direction {
    Fetch,
    Push,
}

pub(super) async fn execute(
    grant: &Use<'_>,
    data: Bytes,
    direction: Direction,
) -> Result<super::Reply, Failure> {
    let (read, service) = match direction {
        Direction::Fetch => (true, "git-upload-pack"),
        Direction::Push => (false, "git-receive-pack"),
    };
    let repo = &grant.entry.intent.repository;
    let advertise = data.as_ref() == b"advertise";
    let token = authorize(grant, &data, read).await?;
    let api = &grant.state.github;
    let client = api.client().map_err(|_| Failure::Unavailable)?;
    let (resource, media) = if advertise {
        (
            format!("/{repo}.git/info/refs?service={service}"),
            format!("application/x-{service}-advertisement"),
        )
    } else {
        (
            format!("/{repo}.git/{service}"),
            format!("application/x-{service}-result"),
        )
    };
    let mut url = api.base().join(&resource).map_err(|_| Failure::Invalid)?;
    // Production uses the Git endpoint. Test endpoints retain their pinned
    // origin, including the port. No caller supplies either host.
    if api.base().host_str() == Some("api.github.com") {
        url.set_host(Some("github.com"))
            .map_err(|_| Failure::Invalid)?;
    }
    if url.scheme() != "https" {
        return Err(Failure::Denied);
    }
    let secret = token.token.expose_secret();
    let encoded = Zeroizing::new(
        STANDARD.encode(Zeroizing::new(format!("x-access-token:{secret}")).as_bytes()),
    );
    let mut request = if advertise {
        client.get(url)
    } else {
        client
            .post(url)
            .header(
                header::CONTENT_TYPE,
                format!("application/x-{service}-request"),
            )
            .body(data.slice(4..))
    }
    .basic_auth("x-access-token", Some(secret))
    .timeout(
        grant
            .entry
            .deadline
            .saturating_duration_since(tokio::time::Instant::now()),
    )
    .header(header::ACCEPT, &media)
    .header(header::ACCEPT_ENCODING, "identity")
    .header(header::USER_AGENT, "git/2.54.0");
    if read {
        request = request.header("git-protocol", "version=2");
    }
    grant.before_send().await?;
    if token.expires_at <= grant.state.clock.now() {
        return Err(Failure::Expired);
    }
    let response = request.send().await.map_err(|_| Failure::Unavailable)?;
    if response.status() != 200
        || response
            .headers()
            .get(header::CONTENT_TYPE)
            .is_none_or(|h| h != media.as_str())
        || response.headers().contains_key(header::CONTENT_ENCODING)
        || response
            .content_length()
            .is_some_and(|n| n > MAX_RESULT as u64)
    {
        return Err(Failure::Denied);
    }
    Ok(super::Reply::Git(Box::new(Stream {
        response,
        token,
        encoded,
        media,
    })))
}

enum Frame {
    Data(Bytes),
    Complete,
    Interrupted,
}
type Sender = mpsc::Sender<Frame>;

impl Stream {
    async fn pump(mut self, grant: &Use<'_>, send: &Sender) -> Result<(), Failure> {
        let mut pending = Vec::with_capacity(CHUNK * 2);
        let token = self.token.token.expose_secret().as_bytes();
        let tail = self.encoded.len().max(token.len());
        let mut size = 0;
        loop {
            let chunk = self
                .response
                .chunk()
                .await
                .map_err(|_| Failure::Unavailable)?;
            let end = chunk.is_none();
            if let Some(data) = chunk {
                size += data.len();
                if size > MAX_RESULT {
                    return Err(Failure::Unavailable);
                }
                pending.extend_from_slice(&data);
                if pending.len() <= tail + CHUNK {
                    continue;
                }
            }
            if memchr::memmem::find(&pending, token).is_some()
                || memchr::memmem::find(&pending, self.encoded.as_bytes()).is_some()
            {
                return Err(Failure::Denied);
            }
            let n = if end {
                pending.len()
            } else {
                pending.len() - tail
            };
            if n > 0 {
                let permit = send.reserve().await.map_err(|_| Failure::Unavailable)?;
                grant.live().await?;
                if self.token.expires_at <= grant.state.clock.now() {
                    return Err(Failure::Expired);
                }
                let next = pending.split_off(n);
                permit.send(Frame::Data(Bytes::from(pending)));
                pending = next;
            }
            if end {
                return Ok(());
            }
        }
    }
    pub(in crate::delegate) fn relay(
        self,
        state: AppState,
        name: DelegateName,
        entry: Entry,
        permit: BodyReservation,
    ) -> Response {
        let (sender, receiver) = mpsc::channel(2);
        let media = self.media.clone();
        let background = state.requests.background();
        let target = std::sync::Arc::new((state, name, entry));
        let delivery = target.clone();
        let expires = self.token.expires_at;
        // The HTTP receiver owns the transfer through sender.closed(). A
        // disconnect drops the upstream future but lets its audit finish.
        background.spawn(async move {
            let (state, name, entry) = target.as_ref();
            let grant = Use {
                state,
                delegate: name,
                entry,
            };
            let result = tokio::select! {
                biased;
                end=grant.ended()=>Err(end),
                ()=sender.closed()=>Err(Failure::Unavailable),
                r=self.pump(&grant,&sender)=>r,
            };
            drop(permit);
            if result.is_err() {
                let stopped = entry.intent.event(name, "stream_stopped");
                state.audit.append_late(stopped).await;
                return;
            }
            if state
                .audit
                .append(entry.intent.event(name, "stream_complete"))
                .await
                .is_ok()
            {
                tokio::select! {
                    _=grant.ended()=>{},
                    _=sender.send(Frame::Complete)=>{},
                }
            }
        });
        // Only an audited completion frame permits EOF. A failed or canceled
        // producer closes the channel, even if the queue is full.
        let stream = ReceiverStream::new(receiver)
            .chain(tokio_stream::once(Frame::Interrupted))
            .then(move |frame| {
                let target = delivery.clone();
                async move {
                    let (state, delegate, entry) = target.as_ref();
                    let grant = Use {
                        state,
                        delegate,
                        entry,
                    };
                    let error = || Some(Err(io::Error::other("stream stopped")));
                    if grant.live().await.is_err() || state.clock.now() >= expires {
                        return error();
                    }
                    match frame {
                        Frame::Data(bytes) => Some(Ok(bytes)),
                        Frame::Interrupted => error(),
                        Frame::Complete => None,
                    }
                }
            })
            .map_while(std::convert::identity);
        let mut response = Response::new(Body::from_stream(stream));
        if let Ok(value) = header::HeaderValue::from_str(&media) {
            response.headers_mut().insert(header::CONTENT_TYPE, value);
        }
        response
    }
}
