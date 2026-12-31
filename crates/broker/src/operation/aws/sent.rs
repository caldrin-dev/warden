//! What a call to AWS sends besides its line, as the owner reads it on its page. All of it is the
//! session's text, and Technical details has every byte. Here it is readable and bounded, and says
//! how much of it is left out.

use serde::de::IgnoredAny;
use warden_broker_proto::aws::catalog::{self, Protocol};
use warden_broker_proto::operation::Request;
use zeroize::Zeroizing;

use super::words::Call;
use super::{header, wire};
use crate::approver::display::{plain, plain_json};

/// The most that a page shows of the headers, and of the body, in bytes of what is sent.
const SHOWN: usize = 1000;

/// The headers of every tool that say nothing of what the call does, or that warden reads to tell
/// which call it is.
const USUAL: [&str; 14] = [
    "accept",
    "accept-encoding",
    "amz-sdk-invocation-id",
    "amz-sdk-request",
    "content-length",
    "content-type",
    "expect",
    "host",
    "smithy-protocol",
    "user-agent",
    "x-amz-target",
    "x-amz-user-agent",
    "x-amzn-query-mode",
    "x-amzn-trace-id",
];

/// What the page of a call shows of its headers and body.
pub(crate) struct Sent {
    /// Those that can change what the call does, one on each line.
    pub(crate) headers: Option<Excerpt>,
    pub(crate) body: Option<Body>,
}

pub(crate) enum Body {
    Text(Excerpt),
    /// Nothing that a person can read, of this many bytes.
    Bytes(usize),
}

/// The start of a text, with everything written out that does not show as itself.
pub(crate) struct Excerpt {
    pub(crate) text: Zeroizing<String>,
    /// The bytes of what is sent that `text` is.
    pub(crate) shown: usize,
    /// All of them.
    pub(crate) total: usize,
}

impl Excerpt {
    /// The `start` of `sent`, which `read` makes readable.
    fn new(sent: &str, start: &str, read: impl FnOnce(&str) -> String) -> Self {
        Self {
            text: Zeroizing::new(read(start)),
            shown: start.len(),
            total: sent.len(),
        }
    }

    pub(crate) const fn is_cut(&self) -> bool {
        self.shown < self.total
    }
}

impl Sent {
    /// What is shown of `request`, which is a call of `call`.
    pub(crate) fn of(request: Request<'_>, call: &Call) -> Self {
        Self {
            headers: headers(request),
            body: (!request.body.is_empty()).then(|| body(request, call)),
        }
    }

    /// The characters that the page shows of it.
    pub(crate) fn characters(&self) -> usize {
        self.excerpts().map(|part| part.text.chars().count()).sum()
    }

    /// Whether the page leaves out a part of it.
    pub(crate) fn is_cut(&self) -> bool {
        self.excerpts().any(Excerpt::is_cut)
    }

    /// Whether a page can say that it has all of it.
    pub(crate) fn is_whole(&self) -> bool {
        !self.is_cut() && !matches!(self.body, Some(Body::Bytes(_)))
    }

    fn excerpts(&self) -> impl Iterator<Item = &Excerpt> {
        let body = match &self.body {
            Some(Body::Text(text)) => Some(text),
            Some(Body::Bytes(_)) | None => None,
        };
        self.headers.iter().chain(body)
    }
}

fn headers(request: Request<'_>) -> Option<Excerpt> {
    let mut sent = Zeroizing::new(String::new());
    for (name, value) in request.headers {
        if USUAL.contains(&name.as_str()) {
            continue;
        }
        if !sent.is_empty() {
            sent.push('\n');
        }
        sent.push_str(name.as_str());
        sent.push_str(": ");
        match std::str::from_utf8(value.as_bytes()) {
            Ok(value) => sent.push_str(value),
            Err(_) => sent.extend(value.as_bytes().escape_ascii().map(char::from)),
        }
    }
    (!sent.is_empty()).then(|| Excerpt::new(&sent, start(&sent), |text| lines(text, plain)))
}

fn body(request: Request<'_>, call: &Call) -> Body {
    let bytes = request.body;
    let Some(text) = std::str::from_utf8(bytes)
        .ok()
        .filter(|_| !is_encoded(request))
    else {
        return Body::Bytes(bytes.len());
    };
    let excerpt = if is_form(request, call) {
        Excerpt::new(text, start_of_form(text), fields)
    } else if serde_json::from_str::<IgnoredAny>(text).is_ok() {
        Excerpt::new(text, start(text), |text| lines(text, plain_json))
    } else {
        Excerpt::new(text, start(text), |text| lines(text, plain))
    };
    Body::Text(excerpt)
}

/// Whether the body is CBOR or compressed, whatever its bytes look like.
fn is_encoded(request: Request<'_>) -> bool {
    let is = |name, plain: fn(&str) -> bool| {
        header(request, name).map_or(true, |value| value.is_some_and(|value| !plain(value)))
    };
    is("content-encoding", |value| value == "identity")
        || is("content-type", |value| {
            !value.to_ascii_lowercase().contains("cbor")
        })
        || is("smithy-protocol", |_| false)
}

/// Whether AWS reads the body as a form.
fn is_form(request: Request<'_>, call: &Call) -> bool {
    let forms = [Protocol::Query, Protocol::Ec2];
    let has_forms = catalog::service(&call.service)
        .is_some_and(|service| forms.iter().any(|form| service.protocols.contains(form)));
    has_forms && request.path_and_query.path() == "/" && wire::is_form(request)
}

/// As much of `text` as is shown.
fn start(text: &str) -> &str {
    text.split_at(text.floor_char_boundary(SHOWN)).0
}

/// The same of a form, without half of an escape at its end.
fn start_of_form(form: &str) -> &str {
    let start = start(form);
    match start.rfind('%') {
        Some(at) if start.len() < form.len() && start.len() - at < 3 => start.split_at(at).0,
        _ => start,
    }
}

/// `text` with its own line feeds and the spaces that start a line, where `write` writes the rest of
/// each line. A line with nothing on it is written out, so that no gap looks like the end.
fn lines(text: &str, write: fn(&str) -> String) -> String {
    let text = text.strip_suffix('\n').unwrap_or(text);
    let lines = text.split('\n').map(|line| {
        let rest = line.trim_start_matches(' ');
        if rest.is_empty() {
            return "\\u{a}".to_owned();
        }
        let (indent, _) = line.split_at(line.len() - rest.len());
        format!("{indent}{}", write(rest))
    });
    lines.collect::<Vec<_>>().join("\n")
}

/// The fields of a `form`, one on each line in the order sent, without the escapes of the form.
fn fields(form: &str) -> String {
    let fields = form.split('&').filter(|field| !field.is_empty());
    fields.map(field).collect::<Vec<_>>().join("\n")
}

fn field(sent: &str) -> String {
    let Some((name, value)) = url::form_urlencoded::parse(sent.as_bytes()).next() else {
        return String::new();
    };
    // It stands for bytes that are no text, which the field as it was sent shows.
    let is_lost = |text: &str| text.contains(char::REPLACEMENT_CHARACTER);
    if is_lost(&name) || is_lost(&value) {
        return plain(sent);
    }
    let (name, value) = (plain(&name), plain(&value));
    let space = if value.is_empty() { "" } else { " " };
    format!("{name} ={space}{value}")
}
