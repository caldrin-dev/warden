//! What the launcher says about a call: its method and path, or its operation at AWS. Never the rest
//! of its query, headers or body, which can hold secrets.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use warden_broker_proto::{
    aws::{DOMAIN, catalog},
    doctor::sanitize,
    launch::{Request, Transport},
};

#[cfg(test)]
mod tests;

/// The most characters of the name of a call.
const NAME: usize = 200;

/// A call of the tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Call {
    /// Its method and path, or its operation and host at AWS.
    pub(super) name: String,
    /// Whether it can change something. What is not known to only read counts as such.
    pub(super) can_change: bool,
    /// The arguments by which such calls to AWS are asked for ahead: their name, and the endpoint if
    /// several services have it. Only if this one says it and a rule can cover them.
    pub(super) ahead: Option<String>,
}

impl Call {
    pub(super) fn of(request: &Request) -> Self {
        if let Some(host) = &request.host {
            let (name, ahead) = at_aws(request, host);
            return Self {
                name: shorten(&name, NAME),
                // Only the page of the call says what it can do. A name or a method does not.
                can_change: true,
                ahead,
            };
        }
        let path = request.path_and_query.split('?').next().unwrap_or_default();
        Self {
            name: shorten(&format!("{} {path}", request.method), NAME),
            can_change: request.transport == Transport::WebSocket
                || !only_reads(&request.method, path),
            ahead: None,
        }
    }
}

/// The name of the call of `request` to `host`, which only a launch to AWS names: its operation where
/// the request names one, and its method and path otherwise. With the one it is asked for by.
fn at_aws(request: &Request, host: &str) -> (String, Option<String>) {
    let header = |name: &str| {
        let (_, value) = request.headers.iter().find(|(one, _)| one == name)?;
        String::from_utf8(STANDARD.decode(value).ok()?).ok()
    };
    let (path, query) = request
        .path_and_query
        .split_once('?')
        .unwrap_or((&request.path_and_query, ""));
    let action = |form: &[u8]| {
        url::form_urlencoded::parse(form)
            .find(|(name, _)| name == "Action")
            .map(|(_, value)| value.into_owned())
    };
    let is_form = || {
        header("content-type").is_some_and(|kind| kind.starts_with("application/x-www-form-urlenc"))
    };
    let operation = header("x-amz-target")
        .and_then(|target| target.rsplit('.').next().map(str::to_owned))
        .or_else(|| action(query.as_bytes()).filter(|_| path == "/"))
        .or_else(|| {
            action(
                &STANDARD
                    .decode(&request.body_b64)
                    .ok()
                    .filter(|_| is_form())?,
            )
        })
        .filter(|name| !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric()));
    let Some(operation) = operation else {
        return (format!("{} {path} at AWS ({host})", request.method), None);
    };
    let service = catalog::service_of_host(host).or_else(|| {
        let (prefix, _region) = host
            .strip_suffix(DOMAIN)?
            .strip_suffix('.')?
            .rsplit_once('.')?;
        catalog::service(prefix)
    });
    let ahead = service
        .filter(|service| match catalog::operations(service, &operation) {
            [] => true,
            [only] => !only.unsigned,
            // Each of several APIs needs other permissions for it.
            _ => false,
        })
        .map(|service| {
            let prefix = service.prefix;
            // IAM has one name for some services, which can also be the prefix of one of them. The
            // broker then takes the one that alone has the operation.
            let has_it = |service| !catalog::operations(service, &operation).is_empty();
            let is_shared = catalog::services().iter().any(|other| {
                other.iam == prefix && other.prefix != prefix && (has_it(other) || !has_it(service))
            });
            let endpoint = if is_shared {
                format!(" --endpoint {prefix}")
            } else {
                String::new()
            };
            format!("{prefix}:{operation}{endpoint}")
        });
    (format!("{operation} at AWS ({host})"), ahead)
}

fn only_reads(method: &str, path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').skip(2).collect();
    match method {
        // Nomad deletes what these name, whatever the method.
        "GET" | "HEAD" => !matches!(
            parts.as_slice(),
            ["client", "gc"] | ["client", "allocation", _, "gc"]
        ),
        // The body of these is a question: the first three are Nomad's, the last, under /api/v2,
        // Tailscale's.
        "POST" | "PUT" => match parts.as_slice() {
            ["job", _, "plan"] | ["jobs", "parse"] | ["validate", "job"] => true,
            ["v2", "tailnet", _, "acl", "preview" | "validate"] => method == "POST",
            _ => false,
        },
        _ => false,
    }
}

/// `text` safe to print, and cut after `most` characters.
pub(super) fn shorten(text: &str, most: usize) -> String {
    let safe = sanitize(text);
    match safe.char_indices().nth(most) {
        Some((end, _)) => format!("{}…", safe.get(..end).unwrap_or_default()),
        None => safe,
    }
}
