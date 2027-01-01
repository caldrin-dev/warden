//! Which operation a request names, by the protocols that its service speaks. AWS reads some
//! requests in more than one way, so one that names an operation in two ways is refused.

use std::collections::BTreeSet;

use http::Method;
use http::uri::PathAndQuery;
use warden_broker_proto::aws::catalog::{Operation, Protocol, Service, operations};
use warden_broker_proto::operation::Request;

use super::{header, is_of_signature, routes, s3, signs_itself};

/// Longest form that is read for its `Action`, in bytes.
pub(super) const MAX_FORM: usize = 1024 * 1024;
/// The most fields that such a form can have, with those of the query.
pub(super) const MAX_FIELDS: usize = 8192;
/// Longest name of an operation, in bytes.
const MAX_NAME: usize = 128;
/// Longest name of a call to a path that the catalog lacks, in bytes.
pub(super) const MAX_PATH_NAME: usize = 1024;
/// Longest version of an API, in bytes. AWS has dates.
const MAX_VERSION: usize = 32;

const FORM: &[&str] = &["application/x-www-form-urlencoded"];
const JSON: &[&str] = &["application/x-amz-json-1.0", "application/x-amz-json-1.1"];
const CBOR: &[&str] = &["application/cbor"];

/// The operation of a request.
pub(super) struct Found {
    /// Its name on the wire. For a path that the catalog lacks, the method, the exact path and the
    /// keys of the query.
    pub(super) operation: String,
    /// What the catalog says of it, if it has it.
    pub(super) entry: Option<&'static Operation>,
    /// The version of the API that a query call says it is for. Another version can do something
    /// else by the same name.
    pub(super) version: Option<String>,
}

/// The operation that `request` to `service` names.
///
/// # Errors
/// If it names none or more than one, or in a way that `service` does not read. The words are
/// for the agent.
pub(super) fn find(service: &'static Service, request: Request<'_>) -> Result<Found, String> {
    let speaks = |protocol| service.protocols.contains(&protocol);
    let prefix = service.prefix;
    let rest = speaks(Protocol::RestJson) || speaks(Protocol::RestXml);
    let forms = speaks(Protocol::Query) || speaks(Protocol::Ec2);
    match (
        header(request, "x-amz-target")?,
        header(request, "smithy-protocol")?,
    ) {
        (Some(_), Some(_)) => Err(two_ways()),
        (Some(target), None) if speaks(Protocol::Json) => json(service, request, target),
        (Some(_), None) => Err(format!("{prefix} does not read the X-Amz-Target header")),
        (None, Some(protocol)) if speaks(Protocol::Cbor) => cbor(service, request, protocol),
        (None, Some(_)) => Err(format!("{prefix} does not read the smithy-protocol header")),
        (None, None) if forms && !(rest && request.path_and_query.path() != "/") => {
            form(service, request)
        }
        (None, None) if rest => by_route(service, request, forms),
        (None, None) if speaks(Protocol::Json) => Err(format!(
            "a call to {prefix} must name its operation in the X-Amz-Target header"
        )),
        (None, None) => Err(format!(
            "a call to {prefix} must name its operation in its path, with the smithy-protocol \
             header"
        )),
    }
}

fn two_ways() -> String {
    "the request names its operation in more than one way".to_owned()
}

/// A query or EC2 call, by its one `Action` field.
fn form(service: &'static Service, request: Request<'_>) -> Result<Found, String> {
    let is_read = match *request.method {
        Method::GET => request.body.is_empty(),
        Method::POST => {
            header(request, "content-encoding")?.is_none()
                && (request.body.is_empty() || is_media(request, FORM)?)
        }
        _ => false,
    };
    if request.path_and_query.path() != "/" || !is_read {
        return Err(format!(
            "a call to {} must be a GET, or a POST of a form in UTF-8, to the path /",
            service.prefix
        ));
    }
    if request.body.len() > MAX_FORM {
        return Err(format!("the form is longer than {MAX_FORM} bytes"));
    }
    let query = request.path_and_query.query().unwrap_or_default();
    let fields = url::form_urlencoded::parse(query.as_bytes())
        .chain(url::form_urlencoded::parse(request.body));
    let (mut action, mut version) = (None, None);
    for (index, (name, value)) in fields.enumerate() {
        if index >= MAX_FIELDS {
            return Err(format!("the form has more than {MAX_FIELDS} fields"));
        }
        if is_of_signature(&name) {
            return Err(signs_itself());
        }
        for (wanted, field) in [("Action", &mut action), ("Version", &mut version)] {
            if !is_like(&name, wanted)? {
                continue;
            }
            if name != wanted || field.is_some() {
                return Err(format!(
                    "the request has more than one {wanted} field, or one spelled in another way"
                ));
            }
            *field = Some(value.clone());
        }
    }
    let name = action.ok_or("the request has no Action field")?;
    let is_version = |text: &str| {
        (1..=MAX_VERSION).contains(&text.len())
            && text
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
    };
    if version.as_deref().is_some_and(|text| !is_version(text)) {
        return Err("the Version field does not have a version of an API".to_owned());
    }
    let mut found = named(service, &name, Operation::is_in_form, |entry| {
        entry.target_prefixes.is_empty()
    })?;
    found.version = version.map(Into::into);
    Ok(found)
}

/// Whether a lenient server could take the field `name` for `wanted`.
///
/// # Errors
/// If it has a control character, which servers can cut off or skip.
fn is_like(name: &str, wanted: &str) -> Result<bool, String> {
    if name.chars().any(char::is_control) {
        return Err("the name of a field has a control character".to_owned());
    }
    Ok(name.trim().eq_ignore_ascii_case(wanted))
}

/// A JSON call, by its `X-Amz-Target`.
fn json(service: &'static Service, request: Request<'_>, target: &str) -> Result<Found, String> {
    if request.path_and_query.as_str() != "/"
        || *request.method != Method::POST
        || !is_media(request, JSON)?
    {
        return Err(format!(
            "a call to {} with X-Amz-Target must be a POST of application/x-amz-json-1.0 or 1.1 \
             to the path / without a query",
            service.prefix
        ));
    }
    let (prefix, name) = target
        .rsplit_once('.')
        .ok_or("the X-Amz-Target header names no operation")?;
    if !service.target_prefixes.contains(&prefix) {
        return Err(format!(
            "the X-Amz-Target header names an operation of another service than {}",
            service.prefix
        ));
    }
    named(
        service,
        name,
        |entry| entry.routes.is_empty(),
        |entry| entry.target_prefixes.contains(&prefix),
    )
}

/// An rpc-v2-cbor call, by its path.
fn cbor(service: &'static Service, request: Request<'_>, protocol: &str) -> Result<Found, String> {
    let has_type = header(request, "content-type")?.is_some();
    let is_read = protocol == "rpc-v2-cbor"
        && *request.method == Method::POST
        && request.path_and_query.query().is_none()
        && if has_type {
            is_media(request, CBOR)?
        } else {
            request.body.is_empty()
        };
    let path = request.path_and_query.path();
    let name = service
        .cbor_name
        .filter(|_| is_read)
        .and_then(|cbor| {
            let rest = path.strip_prefix("/service/")?.strip_prefix(cbor)?;
            rest.strip_prefix("/operation/")
        })
        .ok_or_else(|| {
            format!(
                "a call to {} with smithy-protocol must be rpc-v2-cbor: a POST of \
                 application/cbor to /service/{}/operation/ and the operation, without a query",
                service.prefix,
                service.cbor_name.unwrap_or_default()
            )
        })?;
    // Nothing else in such a call tells several entries apart.
    named(service, name, |entry| entry.routes.is_empty(), |_| true)
}

/// A REST call, by its method and path. `forms` says that the service also reads forms.
fn by_route(service: &'static Service, request: Request<'_>, forms: bool) -> Result<Found, String> {
    let (method, uri) = (request.method, request.path_and_query);
    if !matches!(
        *method,
        Method::GET | Method::HEAD | Method::POST | Method::PUT | Method::PATCH | Method::DELETE
    ) {
        return Err(format!("warden does not send {method} to AWS"));
    }
    let query = uri.query().unwrap_or_default().as_bytes();
    for (name, _) in url::form_urlencoded::parse(query) {
        if name == "Action" || (forms && is_like(&name, "Action")?) {
            return Err(two_ways());
        }
    }
    if forms && !request.body.is_empty() {
        let value = header(request, "content-type")?.unwrap_or_default();
        let media = media_type(value);
        if FORM.iter().any(|form| media.eq_ignore_ascii_case(form)) {
            return Err(two_ways());
        }
        // A list of types, which has a comma, could be read as any of them.
        if !media.eq_ignore_ascii_case("application/json") || value.contains(',') {
            return Err(format!(
                "a call to a path of {} with a body must have the content-type application/json",
                service.prefix
            ));
        }
    }
    let entry = if service.prefix == s3::PREFIX {
        Some(s3::find(service, request)?)
    } else {
        routes::find(service, method.as_str(), uri)?
    };
    let operation = match entry {
        Some(entry) => entry.name.to_owned(),
        None => path_name(method, uri)?,
    };
    Ok(Found {
        operation,
        entry,
        version: None,
    })
}

/// The name of a call to a path that the catalog lacks: `PUT /bucket/?acl`. The keys of the query
/// can say what it does, so they are in it, in order and without their values.
fn path_name(method: &Method, uri: &PathAndQuery) -> Result<String, String> {
    let fields = uri.query().unwrap_or_default().split('&');
    let keys = fields
        .filter(|field| !field.is_empty())
        .map(|field| {
            let key = field.split_once('=').map_or(field, |(key, _)| key);
            let key = routes::decoded(&key.replace('+', " "))?;
            // Written in one way, so that one key is never two names.
            Some(url::form_urlencoded::byte_serialize(&key).collect::<String>())
        })
        .collect::<Option<BTreeSet<_>>>()
        .ok_or("the query has a broken percent escape")?;
    let mut name = format!("{method} {}", uri.path());
    for (index, key) in keys.iter().enumerate() {
        name.push(if index == 0 { '?' } else { '&' });
        name.push_str(key);
    }
    if name.len() > MAX_PATH_NAME {
        return Err(format!(
            "warden does not know this operation, and its path with the keys of its query is \
             longer than {MAX_PATH_NAME} bytes"
        ));
    }
    Ok(name)
}

/// The operation `name`, or an unknown one if no entry of that name `speaks` the protocol of the
/// request. If several do, exactly one of them must be one that `is_meant`.
fn named(
    service: &'static Service,
    name: &str,
    speaks: impl Fn(&Operation) -> bool,
    is_meant: impl Fn(&Operation) -> bool,
) -> Result<Found, String> {
    // It is shown to the owner, so nothing in it may mislead a reader.
    if !(1..=MAX_NAME).contains(&name.len()) || !name.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err("the request does not name an operation as AWS does".to_owned());
    }
    let spoken: Vec<_> = operations(service, name)
        .iter()
        .filter(|entry| speaks(entry))
        .collect();
    let entry = match *spoken.as_slice() {
        [] => None,
        [one] => Some(one),
        _ => {
            let mut meant = spoken.into_iter().filter(|entry| is_meant(entry));
            let (Some(one), None) = (meant.next(), meant.next()) else {
                return Err(format!(
                    "warden cannot tell which {name} of {} this is",
                    service.prefix
                ));
            };
            Some(one)
        }
    };
    Ok(Found {
        operation: name.to_owned(),
        entry,
        version: None,
    })
}

/// Whether the body is a form that warden reads.
pub(super) fn is_form(request: Request<'_>) -> bool {
    is_media(request, FORM) == Ok(true)
}

/// The media type in a content-type header, without its parameters.
fn media_type(value: &str) -> &str {
    value.split(';').next().unwrap_or_default().trim()
}

/// Whether the body is one of `types`, in UTF-8 if it says its character set.
fn is_media(request: Request<'_>, types: &[&str]) -> Result<bool, String> {
    let Some(value) = header(request, "content-type")? else {
        return Ok(false);
    };
    let media = media_type(value);
    let mut parameters = value.split(';').skip(1).map(str::trim);
    Ok(types.iter().any(|known| media.eq_ignore_ascii_case(known))
        && parameters.all(|part| part.eq_ignore_ascii_case("charset=utf-8")))
}
