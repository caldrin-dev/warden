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

/// A template that matches, with how exactly it does.
struct Match {
    entry: &'static Operation,
    parts: Vec<Kind>,
    query: Vec<&'static str>,
}

impl Match {
    /// Whether it is at least as exact as `other` everywhere. Both are of one path.
    fn covers(&self, other: &Self) -> bool {
        self.parts.iter().zip(&other.parts).all(|(a, b)| a >= b)
            && other.query.iter().all(|field| self.query.contains(field))
    }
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
    // A server that takes the dots away reads another path. Only the keys of S3 can have such parts.
    let has_dots = |part: Vec<u8>| {
        part.split(|byte| *byte == b'/')
            .any(|part| part == b"." || part == b"..")
    };
    let mut parts = uri.path().split('/').filter_map(decoded);
    if service.prefix != "s3" && parts.any(has_dots) {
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
/// AWS keeps an escaped slash inside its part of the path, and so do labels that hold ARNs. A
/// server that splits the path there would read another one, so a call that would then mean another
/// known operation is refused. If it would mean none, nothing else can run.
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
    let meant = best(&given, &parts, &fields)?;

    let split: Vec<_> = parts
        .iter()
        .flat_map(|part| part.split(|byte| *byte == b'/'))
        .map(<[u8]>::to_vec)
        .collect();
    if split.len() == parts.len() {
        return Ok(meant);
    }
    match best(&given, &split, &fields)? {
        Some(other) if !meant.is_some_and(|meant| std::ptr::eq(meant, other)) => Err(format!(
            "the path has an escaped slash that could make this call {}",
            other.name
        )),
        _ => Ok(meant),
    }
}

/// The one of `given` that a path of `parts` and a query of `fields` mean most exactly.
fn best(
    given: &[(&'static Operation, &'static str)],
    parts: &[Vec<u8>],
    fields: &[(Cow<'_, str>, Cow<'_, str>)],
) -> Result<Option<&'static Operation>, String> {
    let mut found: Vec<Match> = Vec::new();
    for &(entry, template) in given {
        let (path, literal) = template.split_once('?').unwrap_or((template, ""));
        let Some(parts) = matched(path, parts) else {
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
        None => Ok(Some(first.entry)),
        Some(other) => Err(format!(
            "warden cannot tell whether this call is {} or {}",
            first.entry.name, other.entry.name
        )),
    }
}

/// How `template` matches each of `parts`, or `None` if it does not.
fn matched(template: &str, parts: &[Vec<u8>]) -> Option<Vec<Kind>> {
    let template: Vec<_> = template.strip_prefix('/')?.split('/').collect();
    let Some(greedy) = template.iter().position(|part| part.ends_with("+}")) else {
        return exact(&template, parts);
    };
    let (before, rest) = template.split_at_checked(greedy)?;
    let (_, after) = rest.split_first()?;
    let covered = parts.len().checked_sub(before.len() + after.len())?;
    let (start, rest) = parts.split_at_checked(before.len())?;
    let (middle, end) = rest.split_at_checked(covered)?;
    // Only slashes are no value.
    if middle.iter().all(Vec::is_empty) {
        return None;
    }
    let mut kinds = exact(before, start)?;
    kinds.extend(middle.iter().map(|_| Kind::Greedy));
    // No template of the catalog has a second greedy label. One would match a single part.
    kinds.extend(exact(after, end)?);
    Some(kinds)
}

/// How each of `template` matches the one of `parts` in its place.
fn exact(template: &[&str], parts: &[Vec<u8>]) -> Option<Vec<Kind>> {
    if template.len() != parts.len() {
        return None;
    }
    let kind = |(template, part): (&&str, &Vec<u8>)| {
        if template.starts_with('{') {
            (!part.is_empty()).then_some(Kind::Label)
        } else {
            (template.as_bytes() == part.as_slice()).then_some(Kind::Literal)
        }
    };
    template.iter().zip(parts).map(kind).collect()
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
