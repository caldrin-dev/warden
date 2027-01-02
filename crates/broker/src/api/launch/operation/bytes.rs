//! The call that a launcher proposes, byte for byte.

use super::{Failure, denied, launch};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::{HeaderName, HeaderValue, Method, StatusCode, uri::PathAndQuery};
use warden_broker_proto::aws;
use warden_broker_proto::cloudflare::upload::Manifest;
use warden_broker_proto::operation::{Request, Transport, is_host};
use zeroize::Zeroizing;

use crate::operation::aws::Sent;
use crate::operation::cloudflare;
use crate::operation::permission::Action;

pub(super) struct Bytes {
    pub(super) transport: Transport,
    pub(super) method: Method,
    host: Option<String>,
    pub(super) path: PathAndQuery,
    headers: Vec<(HeaderName, HeaderValue)>,
    body: Zeroizing<Vec<u8>>,
}

/// Whether `host` is under [`aws::DOMAIN`], not the domain itself.
fn is_of_aws(host: &str) -> bool {
    host.strip_suffix(aws::DOMAIN)
        .is_some_and(|under| under.ends_with('.'))
}

/// Checks that a call names its `host` if its launch goes to AWS, and only then. The host says
/// where such a call goes, and every other launch has one origin that says it.
fn check_host(host: Option<&str>, origin: &str) -> Result<(), Failure> {
    let why = match (host, origin == aws::ORIGIN) {
        (None, false) => return Ok(()),
        (Some(host), true) if is_host(host) && is_of_aws(host) => return Ok(()),
        (Some(_), true) => "the call names no valid host",
        (None, true) => {
            "the request has no `host`, which an AWS launch needs with every call; a launcher \
             older than this broker does not send one, so upgrade the launcher"
        }
        (Some(_), false) => "only a call to AWS can name a host",
    };
    Err(Failure::Client(StatusCode::BAD_REQUEST, why.to_owned()))
}

impl Bytes {
    /// Those of `raw`, a call of a launch to `origin`.
    pub(super) fn decode(raw: &launch::Request, origin: &str) -> Result<Self, Failure> {
        Self::bounded(raw, origin, 1024 * 1024)
    }

    pub(super) fn bounded(
        raw: &launch::Request,
        origin: &str,
        limit: usize,
    ) -> Result<Self, Failure> {
        check_host(raw.host.as_deref(), origin)?;
        let path: PathAndQuery = raw.path_and_query.parse().map_err(|_| denied())?;
        let body = Zeroizing::new(STANDARD.decode(&raw.body_b64).map_err(|_| denied())?);
        if raw.method.len() > 32
            || !raw.headers.iter().any(|(name, _)| name == "accept")
            || !raw.path_and_query.is_ascii()
            || path.as_str() != raw.path_and_query
            || body.len() > limit
            || raw.headers.len() > 100
            || !raw.headers.is_sorted_by(|a, b| a.0 <= b.0)
        {
            return Err(denied());
        }
        let mut headers = Vec::new();
        for (name, value) in &raw.headers {
            if name == warden_broker_proto::cloudflare::upload::MARKER
                && origin != crate::policy::cloudflare::ORIGIN
            {
                return Err(denied());
            }
            if name == "accept-encoding" || name.starts_with("sec-websocket-") {
                return Err(denied());
            }
            let name = HeaderName::from_lowercase(name.as_bytes()).map_err(|_| denied())?;
            let value = HeaderValue::from_bytes(&STANDARD.decode(value).map_err(|_| denied())?)
                .map_err(|_| denied())?;
            headers.push((name, value));
        }
        Ok(Self {
            transport: match raw.transport {
                launch::Transport::Http => Transport::Http,
                launch::Transport::WebSocket => Transport::WebSocket,
            },
            method: raw.method.parse().map_err(|_| denied())?,
            host: raw.host.clone(),
            path,
            headers,
            body,
        })
    }

    pub(super) fn request<'a>(
        &'a self,
        headers: &'a mut Vec<(&'a HeaderName, &'a HeaderValue)>,
    ) -> Request<'a> {
        headers.extend(self.headers.iter().map(|(n, v)| (n, v)));
        Request {
            transport: self.transport,
            method: &self.method,
            host: self.host.as_deref(),
            path_and_query: &self.path,
            headers,
            body: &self.body,
        }
    }

    pub(super) fn details(&self) -> Zeroizing<String> {
        details(self.request(&mut Vec::new()), None)
    }
}

/// What the owner reviews of the bytes of a call.
pub(crate) struct Shown {
    /// Its first line.
    pub(crate) line: String,
    /// Every other byte, escaped.
    pub(crate) details: Zeroizing<String>,
    /// What a page shows of these before its details, for a call to AWS.
    pub(crate) sent: Option<Sent>,
}

impl Shown {
    /// The bytes that it takes. `sent` is small.
    pub(super) fn size(&self) -> usize {
        self.line.len() + self.details.len()
    }

    /// That of `request`, which does `action`.
    pub(crate) fn of(request: Request<'_>, action: &Action) -> Self {
        let line = format!("{} {}", request.method, request.path_and_query);
        // Only to Cloudflare does the marker of an upload mean that the body is not the contents.
        let upload = match action {
            Action::Cloudflare { .. } => cloudflare::manifest(request).ok().flatten(),
            Action::Aws(_) | Action::Nomad(_) | Action::Tailscale(_) => None,
        };
        Self {
            line: match request.transport {
                Transport::Http => line,
                Transport::WebSocket => format!("WebSocket {line}"),
            },
            details: details(request, upload.as_ref()),
            sent: match action {
                Action::Aws(call) => Some(Sent::of(request, call)),
                Action::Nomad(_) | Action::Tailscale(_) | Action::Cloudflare { .. } => None,
            },
        }
    }
}

/// The most bytes that a large body is shown escaped with.
const MAX_ESCAPED: usize = 8 * 1024 * 1024;

/// Whether `body` takes more than `limit` bytes once escaped. It reads no further than the byte
/// that says so.
fn is_longer_escaped(body: &[u8], limit: usize) -> bool {
    let mut left = limit;
    body.iter().any(|byte| {
        let rest = left.checked_sub(std::ascii::escape_default(*byte).len());
        left = rest.unwrap_or_default();
        rest.is_none()
    })
}

/// The headers and the body of `request`, or what `upload` says of contents that are not in it.
fn details(request: Request<'_>, upload: Option<&Manifest>) -> Zeroizing<String> {
    use std::fmt::Write as _;
    let mut details = Zeroizing::new(String::new());
    if let Some(info) = upload {
        let _ = writeln!(
            details,
            "Large upload: {} bytes. Contents not displayed. SHA-256 {}",
            info.size,
            hex::encode(info.hash)
        );
    }
    for (name, value) in request.headers {
        details.push_str(name.as_str());
        details.push_str(": ");
        let _ = write!(details, "{}", value.as_bytes().escape_ascii());
        details.push('\n');
    }
    if upload.is_some() {
        return details;
    }
    if request.body.len() > 1024 * 1024 && is_longer_escaped(request.body, MAX_ESCAPED) {
        // An escaped binary upload can expand fourfold, beyond the review budget.
        // Preserve all bytes and distinguish the encoding from literal body text.
        details.push_str("Body (base64): ");
        STANDARD.encode_string(request.body, &mut details);
    } else {
        details.push_str("Body: ");
        // Whole runs of plain text at a time. Writing to a string does not fail.
        let _ = write!(details, "{}", request.body.escape_ascii());
    }
    details
}

#[cfg(test)]
mod tests;
