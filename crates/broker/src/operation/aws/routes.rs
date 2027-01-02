//! Which operation of a REST service a method and a path mean.
//!
//! A template matches when its literal parts are in the path, each `{label}` covers one part that
//! is not empty and a greedy `{label+}` one or more, and the request has its literal query. Of
//! several that match, one wins only if it is at least as exact as each other one everywhere:
//! literal before label before greedy at every part of the path, and all of the other's literal
//! query. Otherwise the call is ambiguous and is refused, whatever the operations need: naming one
//! of them could tell the owner something untrue.

use std::borrow::Cow;

use http::uri::PathAndQuery;
use warden_broker_proto::aws::catalog::{Operation, Service, routes};

/// How exactly a template says one part of a path, the least first.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Greedy,
    Label,
    Literal,
}

/// What a template has in the place of one part of a path.
#[derive(Clone, Copy)]
struct Part {
    kind: Kind,
    /// As the template writes it, such as `{resourceArn}`.
    text: &'static str,
}

impl Part {
    /// Whether `value`, which is in its place, is the ARN that its name asks for.
    fn is_arn(self, value: &[u8]) -> bool {
        let name = self.text.trim_end_matches(['}', '+']);
        self.kind != Kind::Literal
            && name.to_ascii_lowercase().ends_with("arn")
            && value.starts_with(b"arn:")
            && value.split(|byte| *byte == b':').count() >= 6
    }
}

/// A template that matches, with how exactly it does.
#[derive(Clone)]
struct Match {
    entry: &'static Operation,
    parts: Vec<Part>,
    query: Vec<&'static str>,
}

impl Match {
    /// Whether it is at least as exact as `other` everywhere. Both are of one path.
    fn covers(&self, other: &Self) -> bool {
        let mut parts = self.parts.iter().zip(&other.parts);
        parts.all(|(a, b)| a.kind >= b.kind)
            && other.query.iter().all(|field| self.query.contains(field))
    }
}

/// Which parts of a path count.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Parts {
    /// All of them.
    All,
    /// Those that are not empty, of the path and of a template.
    Filled,
}

/// The operation of `service` that `method` and `uri` mean, or `None` if the catalog has none.
///
/// # Errors
/// If they can mean several, or an escape in the path is broken. The words are for the agent.
pub(super) fn find(
    service: &Service,
    method: &str,
    uri: &PathAndQuery,
) -> Result<Option<&'static Operation>, String> {
    // A server that takes the dots away reads another path.
    let has_dots = |part: Vec<u8>| {
        part.split(|byte| *byte == b'/')
            .any(|part| part == b"." || part == b"..")
    };
    let mut parts = uri.path().split('/').filter_map(decoded);
    if parts.any(has_dots) {
        return Err("the path has the parts . or .. after an escaped slash".to_owned());
    }
    let given = routes(service).flat_map(|entry| {
        let of_method = entry.routes.iter().filter(move |route| route.0 == method);
        of_method.map(move |route| (entry, route.1))
    });
    choose(given, uri)
}

/// [`find`] among the `given` operations, each with its template.
///
/// AWS keeps an escaped slash inside its part of the path. A server that splits the path there
/// would read another one, so a call that would then mean another known operation is refused. If it
/// would mean none, nothing else can run. An ARN has a slash of its own, so one is not split where
/// the template asks for an ARN.
pub(super) fn choose(
    given: impl Iterator<Item = (&'static Operation, &'static str)>,
    uri: &PathAndQuery,
) -> Result<Option<&'static Operation>, String> {
    let path = uri.path().strip_prefix('/').unwrap_or_default();
    let parts = path
        .split('/')
        .map(decoded)
        .collect::<Option<Vec<_>>>()
        .ok_or("the path has a broken percent escape")?;
    let query = uri.query().unwrap_or_default();
    let fields: Vec<_> = url::form_urlencoded::parse(query.as_bytes()).collect();
    let given: Vec<_> = given.collect();
    let meant = best(&given, &parts, &fields, Parts::All)?;

    let mut pieces: Vec<Vec<u8>> = Vec::new();
    let mut is_split = false;
    for (index, part) in parts.iter().enumerate() {
        let template = meant.as_ref().and_then(|meant| meant.parts.get(index));
        if !part.contains(&b'/') || template.is_some_and(|template| template.is_arn(part)) {
            pieces.push(part.clone());
        } else {
            is_split = true;
            pieces.extend(part.split(|byte| *byte == b'/').map(<[u8]>::to_vec));
        }
    }
    let meant = meant.map(|meant| meant.entry);
    if !is_split {
        return Ok(meant);
    }
    pieces.retain(|piece| !piece.is_empty());
    match best(&given, &pieces, &fields, Parts::Filled)?.map(|other| other.entry) {
        Some(other) if !meant.is_some_and(|meant| std::ptr::eq(meant, other)) => Err(format!(
            "the path has an escaped slash that could make this call {}",
            other.name
        )),
        _ => Ok(meant),
    }
}

/// The one of `given` that a path of `parts` and a query of `fields` mean most exactly. `counted`
/// says which parts of a template count.
fn best(
    given: &[(&'static Operation, &'static str)],
    parts: &[Vec<u8>],
    fields: &[(Cow<'_, str>, Cow<'_, str>)],
    counted: Parts,
) -> Result<Option<Match>, String> {
    let mut found: Vec<Match> = Vec::new();
    for &(entry, template) in given {
        let (path, literal) = template.split_once('?').unwrap_or((template, ""));
        let Some(parts) = matched(path, parts, counted) else {
            continue;
        };
        let query: Vec<_> = literal
            .split('&')
            .filter(|field| !field.is_empty())
            .collect();
        let mut has_all = true;
        for field in &query {
            let (name, value) = match field.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (*field, None),
            };
            let mut values = fields.iter().filter(|(given, _)| given == name);
            let first = values.next();
            if values.next().is_some() {
                return Err(format!(
                    "the query has {name} more than once, which can mean several operations"
                ));
            }
            has_all &= first.is_some_and(|(_, given)| value.is_none_or(|value| given == value));
        }
        if has_all {
            found.push(Match {
                entry,
                parts,
                query,
            });
        }
    }
    let mut best = found.iter().filter(|one| {
        let is_beaten = |other: &Match| other.covers(one) && !one.covers(other);
        !found.iter().any(is_beaten)
    });
    let Some(first) = best.next() else {
        return Ok(None);
    };
    match best.find(|other| !std::ptr::eq(other.entry, first.entry)) {
        None => Ok(Some(first.clone())),
        Some(other) => Err(format!(
            "warden cannot tell whether this call is {} or {} yet, so it refuses it. Do not try it \
             again: no approval and no rule can change that",
            first.entry.name, other.entry.name
        )),
    }
}

/// How `template` matches each of `parts`, or `None` if it does not.
fn matched(template: &'static str, parts: &[Vec<u8>], counted: Parts) -> Option<Vec<Part>> {
    let template = template.strip_prefix('/')?;
    if !can_match(template, parts, counted) {
        return None;
    }
    let template: Vec<_> = template
        .split('/')
        .filter(|part| counted == Parts::All || !part.is_empty())
        .collect();
    let Some(greedy) = template.iter().position(|part| part.ends_with("+}")) else {
        return exact(&template, parts);
    };
    let (before, rest) = template.split_at_checked(greedy)?;
    let (label, after) = rest.split_first()?;
    let covered = parts.len().checked_sub(before.len() + after.len())?;
    let (start, rest) = parts.split_at_checked(before.len())?;
    let (middle, end) = rest.split_at_checked(covered)?;
    // Only slashes are no value.
    if middle.iter().all(Vec::is_empty) {
        return None;
    }
    let mut found = exact(before, start)?;
    let greedy = Part {
        kind: Kind::Greedy,
        text: label,
    };
    found.extend(middle.iter().map(|_| greedy));
    // No template of the catalog has a second greedy label. One would match a single part.
    found.extend(exact(after, end)?);
    Some(found)
}

/// Whether the parts of `template` before its greedy label, or all of them without one, can be
/// the first of `parts`. Most templates of a service fail here, for every call, so this keeps
/// nothing of them.
fn can_match(template: &str, parts: &[Vec<u8>], counted: Parts) -> bool {
    let counts = |part: &&str| counted == Parts::All || !part.is_empty();
    let mut parts = parts.iter();
    for text in template.split('/').filter(counts) {
        if text.ends_with("+}") {
            return true;
        }
        let Some(part) = parts.next() else {
            return false;
        };
        if !text.starts_with('{') && text.as_bytes() != part.as_slice() {
            return false;
        }
    }
    true
}

/// How each of `template` matches the one of `parts` in its place.
fn exact(template: &[&'static str], parts: &[Vec<u8>]) -> Option<Vec<Part>> {
    if template.len() != parts.len() {
        return None;
    }
    let one = |(&text, part): (&&'static str, &Vec<u8>)| {
        let (kind, is_match) = if text.starts_with('{') {
            (Kind::Label, !part.is_empty())
        } else {
            (Kind::Literal, text.as_bytes() == part.as_slice())
        };
        is_match.then_some(Part { kind, text })
    };
    template.iter().zip(parts).map(one).collect()
}

/// `part` of a path or a query without its percent escapes, or `None` if one is broken.
pub(super) fn decoded(part: &str) -> Option<Vec<u8>> {
    let mut bytes = part.bytes();
    let digit = |byte: Option<u8>| char::from(byte?).to_digit(16);
    let mut out = Vec::with_capacity(part.len());
    while let Some(byte) = bytes.next() {
        out.push(if byte == b'%' {
            let (high, low) = (digit(bytes.next())?, digit(bytes.next())?);
            u8::try_from(high * 16 + low).ok()?
        } else {
            byte
        });
    }
    Some(out)
}
