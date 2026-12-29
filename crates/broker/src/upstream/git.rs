//! Git smart HTTP, with a single fixed service for each direction.
//! The controller supplies "advertise" or "rpc\n" + the native packet bytes.
//! It cannot choose headers, a URL or a different repository.
use super::{Failure, Use, authority::Step, github};
use crate::{
    github_app::InstallationToken,
    github_http::{self, Payload},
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
use zeroize::Zeroizing;

#[cfg(test)]
mod tests;

/// Asks which branches and tags there are.
const ADVERTISE: &[u8] = b"advertise";
/// The longest request, for an agent and for a launch.
pub(crate) const MAX_REQUEST: usize = 16 * 1024 * 1024;
/// The shortest pack: its header and its checksum.
pub(crate) const MIN_PACK: usize = 32;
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

/// The one update that a push makes.
pub(crate) struct Change<'a> {
    pub(crate) old: &'a str,
    pub(crate) new: &'a str,
    pub(crate) branch: &'a str,
    pub(crate) pack: &'a [u8],
}

/// Whether a push may have an update of `branch` from the commit `old` to `new`, whoever it is for:
/// it deletes nothing, and the branch is none that commonly is protected.
pub(crate) fn is_change(old: &str, new: &str, branch: &str) -> bool {
    github::rest::oid(old)
        && github::rest::oid(new)
        && new != ZERO
        && new != old
        && github::rest::branch(branch)
        && !is_reserved(branch)
}

/// Whether `branch` is one that commonly is protected, or below one: nobody can push to it.
pub(crate) fn is_reserved(branch: &str) -> bool {
    let first = branch.split('/').next().unwrap_or("");
    matches!(
        first.to_ascii_lowercase().as_str(),
        "main" | "master" | "trunk" | "production" | "release" | "releases" | "stable"
    )
}

/// The longest pack that a push to `branch` has room for in [`MAX_REQUEST`], behind the shortest
/// command that is taken for it.
pub(crate) fn max_pack(branch: &str) -> usize {
    // Four characters each are its length and the packet that ends the commands.
    let command = format!("rpc\n00000000{ZERO} {ZERO} refs/heads/{branch}\0");
    MAX_REQUEST.saturating_sub(command.len())
}

/// Whether a commit is the one before a branch exists.
pub(crate) fn is_no_commit(id: &str) -> bool {
    id == ZERO
}

#[cfg(feature = "fuzzing")]
pub(crate) fn packet_directions(data: &[u8]) -> (bool, Option<&str>) {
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
    if !is_change(old, new, branch)
        || !matches!(packet(&mut bytes)?, Packet::Flush)
        || !bytes.starts_with(b"PACK")
        || bytes.len() < MIN_PACK
    {
        return Err(Failure::Denied);
    }
    Ok(Change {
        old,
        new,
        branch,
        pack: bytes,
    })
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
        Step::Before,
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
    let base = format!("/repos/{}", grant.repository());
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

pub(crate) struct Stream {
    response: reqwest::Response,
    token: InstallationToken,
    encoded: Zeroizing<String>,
    pub(crate) media: String,
}

async fn authorize(grant: &Use<'_>, data: &[u8], read: bool) -> Result<InstallationToken, Failure> {
    let mut change = None;
    if read {
        check_fetch(data)?;
    } else if data != ADVERTISE {
        let update = change_of(data)?;
        grant.writable(update.branch).await?;
        change = Some(update);
    }
    let token = github::mint(grant).await?;
    if let Some(change) = change {
        unprotected(grant, &token, &change).await?;
    }
    Ok(token)
}

fn packets(data: &[u8]) -> Result<&[u8], Failure> {
    data.strip_prefix(b"rpc\n").ok_or(Failure::Invalid)
}

/// The update that the push `data` makes.
pub(crate) fn change_of(data: &[u8]) -> Result<Change<'_>, Failure> {
    push(packets(data)?)
}

/// Whether `data` asks for the branches and tags, of a fetch or of a push.
pub(crate) fn is_advertise(data: &[u8]) -> bool {
    data == ADVERTISE
}

/// Refuse `data` unless it is a request that only reads.
pub(crate) fn check_fetch(data: &[u8]) -> Result<(), Failure> {
    if is_advertise(data) {
        Ok(())
    } else {
        fetch(packets(data)?)
    }
}

pub(crate) enum Direction {
    Fetch,
    Push,
}

/// Send the request. Its answer is in the stream, for [`Stream::pump`]. The caller passes
/// the `direction` that was approved, and has compared `data` with the approved digest:
/// neither is compared here.
pub(crate) async fn open(
    grant: &Use<'_>,
    data: Bytes,
    direction: Direction,
) -> Result<Stream, Failure> {
    let (read, service) = match direction {
        Direction::Fetch => (true, "git-upload-pack"),
        Direction::Push => (false, "git-receive-pack"),
    };
    let repo = grant.repository();
    let advertise = data == ADVERTISE;
    let token = authorize(grant, &data, read).await?;
    let api = &grant.state().github;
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
            .deadline()
            .saturating_duration_since(tokio::time::Instant::now()),
    )
    .header(header::ACCEPT, &media)
    .header(header::ACCEPT_ENCODING, "identity")
    .header(header::USER_AGENT, "git/2.54.0");
    if read {
        request = request.header("git-protocol", "version=2");
    }
    grant.before_send(Step::Call).await?;
    if token.expires_at <= grant.state().clock.now() {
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
    Ok(Stream {
        response,
        token,
        encoded,
        media,
    })
}

pub(crate) enum Frame {
    Data(Bytes),
    Complete,
    Interrupted,
}
type Sender = mpsc::Sender<Frame>;

/// The answer that gives out `frames` as they come, each if `is_live` then. Its body has an end only
/// at [`Frame::Complete`]. Without one it ends in an error, so that what was cut off never looks
/// like a whole answer.
pub(crate) fn response<F>(
    media: &str,
    frames: mpsc::Receiver<Frame>,
    is_live: impl Fn() -> F + Send + 'static,
) -> Response
where
    F: Future<Output = bool> + Send + 'static,
{
    let stream = ReceiverStream::new(frames)
        .chain(tokio_stream::once(Frame::Interrupted))
        .then(move |frame| {
            let is_live = is_live();
            async move {
                let is_live = is_live.await;
                match frame {
                    Frame::Data(bytes) if is_live => Some(Ok(bytes)),
                    Frame::Complete if is_live => None,
                    _ => Some(Err(io::Error::other("stream stopped"))),
                }
            }
        })
        .map_while(std::convert::identity);
    let mut response = Response::new(Body::from_stream(stream));
    if let Ok(value) = header::HeaderValue::from_str(media) {
        response.headers_mut().insert(header::CONTENT_TYPE, value);
    }
    response
}

impl Stream {
    /// Unix seconds. Nothing of the answer may be given out from then on.
    pub(crate) fn expires_at(&self) -> i64 {
        self.token.expires_at
    }

    pub(crate) async fn pump(mut self, grant: &Use<'_>, send: &Sender) -> Result<(), Failure> {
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
                if self.token.expires_at <= grant.state().clock.now() {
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
}
