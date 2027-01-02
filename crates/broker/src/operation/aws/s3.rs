//! Which operation of S3 a request is.
//!
//! One method and path mean several operations there, told apart by the query and a few headers.
//! The catalog has, for each operation, the fields that its query can have and the headers that
//! decide. A request is an operation only if it has all that the operation needs and nothing that
//! the operation does not have, so no two operations have one request. Whatever is left is refused:
//! S3 could read it as something else than the owner is told.
//!
//! The bucket is the first part of the path. All that comes after the slash behind it is the key of
//! the object, whatever it looks like.

use http::Method;
use warden_broker_proto::aws::catalog::{self, Key, Operation, Service};
use warden_broker_proto::operation::Request;

use super::{routes, shown};

/// The endpoint prefix of S3.
pub(super) const PREFIX: &str = "s3";
/// Longest body of a call, in bytes.
pub(super) const MAX_BODY: usize = 1024 * 1024;
/// The most fields of a query. No operation has as many.
const MAX_FIELDS: usize = 32;
/// The header that names what is copied, as the path names what a call is to.
const COPY_SOURCE: &str = "x-amz-copy-source";
/// What a bucket must be, in a path and in a source.
const ONLY: &str = "the name of a general purpose bucket of S3, as it is: warden calls no access \
                    point, no directory bucket and no Object Lambda";

/// What the path of a request names.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    Account,
    Bucket,
    Object,
}

impl Place {
    /// What the path of a route of the catalog names.
    fn of_template(path: &str) -> Option<Self> {
        match path {
            "/" => Some(Self::Account),
            "/{Bucket}" => Some(Self::Bucket),
            "/{Bucket}/{Key+}" => Some(Self::Object),
            _ => None,
        }
    }

    /// What the path of a request names.
    fn of_request(path: &str) -> Result<Self, String> {
        let path = path.strip_prefix('/').unwrap_or(path);
        if path.is_empty() {
            return Ok(Self::Account);
        }
        let (bucket, key) = match path.split_once('/') {
            Some((bucket, key)) => (bucket, Some(key)),
            None => (path, None),
        };
        if !is_bucket(bucket) {
            return Err(format!("the first part of the path must be {ONLY}"));
        }
        let Some(key) = key else {
            return Ok(Self::Bucket);
        };
        if key.is_empty() {
            return Err(
                "the path has a slash after the bucket and no key: leave the slash out for a call \
                 to the bucket itself"
                    .to_owned(),
            );
        }
        routes::decoded(key).ok_or("the path has a broken percent escape")?;
        Ok(Self::Object)
    }

    const fn name(self) -> &'static str {
        match self {
            Self::Account => "the path /",
            Self::Bucket => "a bucket",
            Self::Object => "an object",
        }
    }
}

/// The parts of a request that say which operation it is, as they are written.
struct Shape<'a> {
    method: &'a Method,
    place: Place,
    /// The name of each field of the query, once, and its value.
    query: Vec<(&'a str, &'a str)>,
    /// The headers that decide, each once and with a value.
    headers: Vec<&'a str>,
}

/// The operation that `request` to `service`, which is S3, means.
///
/// # Errors
/// If it means none that warden calls. The words are for the agent.
pub(super) fn find(
    service: &'static Service,
    request: Request<'_>,
) -> Result<&'static Operation, String> {
    if request.body.len() > MAX_BODY {
        return Err(format!(
            "the body has {} bytes, and warden sends at most 1 MiB ({MAX_BODY} bytes) in one call \
             to S3: a larger object or part needs another way for now",
            request.body.len()
        ));
    }
    let shape = Shape {
        method: request.method,
        place: Place::of_request(request.path_and_query.path())?,
        query: fields(request.path_and_query.query().unwrap_or_default())?,
        headers: deciding(service, request)?,
    };
    let (elsewhere, here): (Vec<_>, Vec<_>) = catalog::routes(service)
        // Its successor has the same requests, and the name that AWS has for them now.
        .filter(|entry| entry.keys.successor.is_none() && shape.is(entry))
        .partition(|entry| entry.keys.other_host);
    match (here.as_slice(), elsewhere.first()) {
        (&[one], _) => Ok(one),
        ([], None) => Err(shape.unknown()),
        ([], Some(other)) => Err(not_called(other)),
        ([one, other, ..], _) => Err(format!(
            "warden cannot tell whether this call is {} or {}",
            one.name, other.name
        )),
    }
}

impl Shape<'_> {
    /// Whether this has all that a request for `entry` needs, and nothing that none has.
    fn is(&self, entry: &Operation) -> bool {
        let keys = entry.keys;
        let of_route = |(method, template): &(&str, &str)| {
            let (path, literal) = template.split_once('?').unwrap_or((template, ""));
            let literal: Vec<_> = literal
                .split('&')
                .filter(|field| !field.is_empty())
                .map(|field| field.split_once('=').unwrap_or((field, "")))
                .collect();
            let is_known = |(name, _): &(&str, &str)| {
                literal.iter().any(|(known, _)| known == name) || has(keys.query, name)
            };
            self.method.as_str() == *method
                && Place::of_template(path) == Some(self.place)
                && literal.iter().all(|field| self.query.contains(field))
                && self.query.iter().all(is_known)
        };
        // S3 could take an empty value for none.
        let has_field = |key: &Key| {
            let mut fields = self.query.iter();
            fields.any(|(name, value)| *name == key.name && !value.is_empty())
        };
        entry.routes.iter().any(of_route)
            && required(keys.query).all(has_field)
            && required(keys.headers).all(|key| self.headers.contains(&key.name))
            && self.headers.iter().all(|name| has(keys.headers, name))
    }

    /// Why this is no operation.
    fn unknown(&self) -> String {
        let list = |names: Vec<&str>| {
            if names.is_empty() {
                return "none".to_owned();
            }
            names.into_iter().map(shown).collect::<Vec<_>>().join(", ")
        };
        format!(
            "warden cannot tell which operation of S3 this call is, so it refuses it: none that it \
             knows is a {} of {} with exactly these fields in its query: {}, and these headers \
             that decide: {}",
            self.method,
            self.place.name(),
            list(self.query.iter().map(|(name, _)| *name).collect()),
            list(self.headers.clone()),
        )
    }
}

/// Why warden does not call `entry`, which S3 answers at another host.
pub(super) fn not_called(entry: &Operation) -> String {
    format!(
        "warden does not call {}: it is for S3 Express directory buckets or S3 Object Lambda, \
         which have hosts of their own",
        entry.name
    )
}

fn has(keys: &[Key], name: &str) -> bool {
    keys.iter().any(|key| key.name == name)
}

pub(super) fn required(keys: &'static [Key]) -> impl Iterator<Item = &'static Key> {
    keys.iter().filter(|key| key.required)
}

/// The fields of `query`. Their names are not decoded: no tool escapes the names that S3 has, so
/// one with an escape is no name of an operation.
fn fields(query: &str) -> Result<Vec<(&str, &str)>, String> {
    let mut fields: Vec<(&str, &str)> = Vec::new();
    for field in query.split('&').filter(|field| !field.is_empty()) {
        let (name, value) = field.split_once('=').unwrap_or((field, ""));
        if fields.iter().any(|(known, _)| *known == name) {
            return Err(format!(
                "the query has {} more than once, which can mean several operations",
                shown(name)
            ));
        }
        if fields.len() == MAX_FIELDS {
            return Err(format!("the query has more than {MAX_FIELDS} fields"));
        }
        fields.push((name, value));
    }
    Ok(fields)
}

/// The headers of `request` that some operation of `service` needs, or whose names start with the
/// name of one: `x-amz-copy-source` and `x-amz-copy-source-range`.
fn deciding<'a>(service: &'static Service, request: Request<'a>) -> Result<Vec<&'a str>, String> {
    let mut found: Vec<&str> = Vec::new();
    for (name, value) in request.headers {
        let name = name.as_str();
        let decides =
            |entry: &Operation| required(entry.keys.headers).any(|key| name.starts_with(key.name));
        if !catalog::routes(service).any(decides) {
            continue;
        }
        // S3 could take an empty one for none.
        let value = value.to_str().ok().filter(|value| !value.trim().is_empty());
        let Some(value) = value.filter(|_| !found.contains(&name)) else {
            return Err(format!(
                "the header {name} says what this call to S3 is, so it must be there once, with a \
                 value"
            ));
        };
        if name == COPY_SOURCE {
            check_source(value)?;
        }
        found.push(name);
    }
    Ok(found)
}

/// Refuse the `source` of a copy if it is not one object of a general purpose bucket. The role could
/// read any other source that S3 takes there, such as one of an access point.
fn check_source(source: &str) -> Result<(), String> {
    let (object, query) = source
        .split_once('?')
        .map_or((source, None), |(object, query)| (object, Some(query)));
    let object = object.strip_prefix('/').unwrap_or(object);
    let (bucket, key) = object.split_once('/').unwrap_or((object, ""));
    if !is_bucket(bucket) {
        return Err(format!(
            "the bucket in the header {COPY_SOURCE} must be {ONLY}"
        ));
    }
    // In a path they would name another object, so a key has none anywhere.
    let is_dots = |part: &str| {
        routes::decoded(part).is_some_and(|part| matches!(part.as_slice(), b"." | b".."))
    };
    if key.split('/').any(is_dots) {
        return Err(format!(
            "warden does not send the header {COPY_SOURCE} as it is written: leave out the path \
             segments . and .."
        ));
    }
    let is_escaped = |text: &str| !text.is_empty() && routes::decoded(text).is_some();
    let is_version = |query: &str| {
        let version = query.strip_prefix("versionId=");
        version.is_some_and(|version| is_escaped(version) && !version.contains(['?', '&']))
    };
    if is_escaped(key)
        && query.is_none_or(is_version)
        && source.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Ok(());
    }
    Err(format!(
        "the header {COPY_SOURCE} must be <bucket>/<key>, with the key escaped as in a URL, and \
         after it nothing or ?versionId=<version>"
    ))
}

/// Whether `name` is one that a general purpose bucket can have. AWS keeps some starts and ends of
/// names for itself: what has such an end is an access point or another kind of bucket.
fn is_bucket(name: &str) -> bool {
    let is_edge = |byte: Option<u8>| {
        byte.is_some_and(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
    };
    (3..=63).contains(&name.len())
        && name
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.'))
        && is_edge(name.bytes().next())
        && is_edge(name.bytes().last())
        && !name.contains("..")
        && name.parse::<std::net::Ipv4Addr>().is_err()
        && !["xn--", "sthree-"]
            .iter()
            .any(|start| name.starts_with(start))
        && ![
            "-s3alias",
            "--ol-s3",
            "--op-s3",
            ".mrap",
            "--x-s3",
            "--table-s3",
        ]
        .iter()
        .any(|end| name.ends_with(end))
}

/// Whether `name`, a host without the domain of AWS, is one of S3's other APIs or of another way to
/// reach a bucket: S3 Control, S3 Express, Object Lambda, an access point or an accelerated bucket.
/// The API of S3 on Outposts has a host like that of any service.
pub(super) fn is_other_host(name: &str) -> bool {
    let is_outposts = name
        .strip_prefix("s3-outposts.")
        .is_some_and(|region| !region.contains('.'));
    !is_outposts
        && name
            .split('.')
            .any(|label| label.starts_with("s3-") || label.starts_with("s3express"))
}
