//! What a call to AWS sends besides its line, as the owner reads it on its page. All of it is the
//! session's text, and Technical details has every byte. Here it is readable and bounded, and says
//! how much of it is left out.

use std::fmt::Write as _;

use http::HeaderName;
use percent_encoding::percent_decode_str;
use serde::de::IgnoredAny;
use warden_broker_proto::aws::catalog::{self, Protocol};
use warden_broker_proto::operation::Request;
use zeroize::Zeroizing;

use super::words::Call;
use super::{header, s3, wire};
use crate::approver::display::{plain, plain_json};

/// The most that a page shows of the headers that do not decide, and of the body, in bytes of what
/// is sent.
const SHOWN: usize = 1000;

/// The most that a page shows of the value of one header that decides, in bytes.
const VALUE: usize = 200;

/// What the name of such a header has room for beside its value, in bytes. Every name that AWS has
/// is shorter: only one that the session made up takes from the room of its value.
const NAME: usize = 64;

/// The fewest characters that a line counts for in the room that it takes: about as many as a phone
/// has on one.
const LINE: usize = 32;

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

/// The headers that decide most of what a call does, after those that say which call it is. The
/// session orders the headers that it sends and chooses how long they are, so each of these is shown
/// on its own and before the others. A `*` stands for the rest of a name.
const FIRST: [&str; 8] = [
    "x-amz-copy-source-range",
    "x-amz-acl",
    "x-amz-grant-*",
    "x-amz-bypass-governance-retention",
    "x-amz-website-redirect-location",
    "x-amz-tagging",
    "x-amz-server-side-encryption*",
    "x-amz-object-lock-*",
];

/// What the page of a call shows of its headers and body.
pub(crate) struct Sent {
    /// Each header that decides most of what the call does. All of them are here: a call of a launch
    /// has at most 100 headers.
    pub(crate) deciding: Vec<Excerpt>,
    /// The others that can change what the call does, one on each line.
    pub(crate) headers: Option<Excerpt>,
    /// Whether it has the usual ones, which only the details show.
    has_usual: bool,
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

    /// The start of `sent`, lines of headers, up to `most` bytes.
    fn of_headers(sent: &[u8], most: usize) -> Self {
        let mut start = sent.get(..most).unwrap_or(sent);
        if start.len() < sent.len() {
            start = start.split_at(start.len() - unfinished(start)).0;
        }
        // No value has a line feed of its own.
        let shown = start.strip_suffix(b"\n").unwrap_or(start);
        let shown: Vec<_> = shown.split(|byte| *byte == b'\n').map(written).collect();
        Self {
            text: Zeroizing::new(shown.join("\n")),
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
        let (deciding, headers) = headers(request, call);
        Self {
            deciding,
            headers,
            has_usual: request.headers.iter().any(|(name, _)| is_usual(name)),
            body: (!request.body.is_empty()).then(|| body(request, call)),
        }
    }

    /// The characters that the page shows of it.
    pub(crate) fn characters(&self) -> usize {
        self.excerpts().map(|part| part.text.chars().count()).sum()
    }

    /// The room that it takes on the page, in characters: a short line takes that of a whole one.
    pub(crate) fn room(&self) -> usize {
        let lines = self.excerpts().flat_map(|part| part.text.split('\n'));
        lines.map(|line| line.chars().count().max(LINE)).sum()
    }

    /// Whether the page shows only the start of its headers or of its body.
    pub(crate) fn is_cut(&self) -> bool {
        self.excerpts().any(Excerpt::is_cut)
    }

    /// Whether a page can say that it has all of it.
    pub(crate) fn is_whole(&self) -> bool {
        !self.is_cut() && !self.has_usual && !matches!(self.body, Some(Body::Bytes(_)))
    }

    fn excerpts(&self) -> impl Iterator<Item = &Excerpt> {
        let body = match &self.body {
            Some(Body::Text(text)) => Some(text),
            Some(Body::Bytes(_)) | None => None,
        };
        self.deciding.iter().chain(&self.headers).chain(body)
    }
}

fn is_usual(name: &HeaderName) -> bool {
    USUAL.contains(&name.as_str())
}

/// Where the header `name` of a `call` comes among those that decide, the first the lowest, or
/// `None` if it is none of them.
fn place(name: &HeaderName, call: &Call) -> Option<usize> {
    let entries = catalog::service(&call.service).map_or(&[][..], |service| {
        catalog::operations(service, &call.operation)
    });
    let mut deciding = entries
        .iter()
        .flat_map(|entry| s3::required(entry.keys.headers));
    if deciding.any(|key| key.name == name.as_str()) {
        return Some(0);
    }
    let is = |first: &&str| match first.strip_suffix('*') {
        Some(start) => name.as_str().starts_with(start),
        None => name.as_str() == *first,
    };
    FIRST.iter().position(is).map(|at| at + 1)
}

/// The headers that decide, each cut on its own so that none can hide another, and the others
/// together. Those of one place stay in the order sent.
fn headers(request: Request<'_>, call: &Call) -> (Vec<Excerpt>, Option<Excerpt>) {
    let mut deciding = Vec::new();
    let mut others = Zeroizing::new(Vec::new());
    for (name, value) in request.headers.iter().filter(|(name, _)| !is_usual(name)) {
        let name_of = name.as_str();
        let line = [name_of.as_bytes(), b": ", value.as_bytes()];
        if let Some(place) = place(name, call) {
            let most = name_of.len().min(NAME) + 2 + VALUE;
            let line = Zeroizing::new(line.concat());
            deciding.push((place, Excerpt::of_headers(&line, most)));
            continue;
        }
        if !others.is_empty() {
            others.push(b'\n');
        }
        others.extend(line.into_iter().flatten());
    }
    deciding.sort_by_key(|(place, _)| *place);
    let deciding = deciding.into_iter().map(|(_, header)| header).collect();
    let others = (!others.is_empty()).then(|| Excerpt::of_headers(&others, SHOWN));
    (deciding, others)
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

/// The same of a form, without half of an escape or of a character at its end.
fn start_of_form(form: &str) -> &str {
    let mut start = start(form);
    if start.len() == form.len() {
        return start;
    }
    if let Some(at) = start.rfind('%').filter(|at| start.len() - at < 3) {
        start = start.split_at(at).0;
    }
    // Each byte of half a character is an escape, as `form` itself is text.
    let bytes: Vec<u8> = percent_decode_str(start).collect();
    start.split_at(start.len() - 3 * unfinished(&bytes)).0
}

/// How many bytes at the end of `bytes` are the start of a character without its end.
fn unfinished(bytes: &[u8]) -> usize {
    let last = bytes.utf8_chunks().last().map(|chunk| chunk.invalid());
    let half = last
        .filter(|last| std::str::from_utf8(last).is_err_and(|error| error.error_len().is_none()));
    half.map_or(0, <[u8]>::len)
}

/// `bytes` as [`plain`] writes text, with each byte that is no text as `\xff`. A backslash that is
/// sent is written out, so that no text looks like such a byte.
fn written(bytes: &[u8]) -> String {
    let mut line = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        line.push_str(&plain(chunk.valid()));
        // Writing to a string cannot fail.
        let _ = write!(line, "{}", chunk.invalid().escape_ascii());
    }
    line
}

/// `text` with its own line feeds and the spaces that start a line, where `write` writes the rest of
/// each line. A line that is empty or has only spaces is written out, so that no gap looks like the
/// end.
fn lines(text: &str, write: fn(&str) -> String) -> String {
    let text = text.strip_suffix('\n').unwrap_or(text);
    let lines = text.split('\n').map(|line| {
        if line.is_empty() {
            return "\\u{a}".to_owned();
        }
        let rest = line.trim_start_matches(' ');
        if rest.is_empty() {
            return write(line);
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
    let read = |part: &str| {
        let part = part.replace('+', " ");
        written(&percent_decode_str(&part).collect::<Vec<u8>>())
    };
    let (name, value) = sent.split_once('=').unwrap_or((sent, ""));
    // The first `=` of the line is where the value starts.
    let (name, value) = (read(name).replace('=', "\\u{3d}"), read(value));
    let space = if value.is_empty() { "" } else { " " };
    format!("{name} ={space}{value}")
}
