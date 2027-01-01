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
}

impl Call {
    pub(super) fn of(request: &Request) -> Self {
        if let Some(host) = &request.host {
            return aws(request, host);
        }
        let path = request.path_and_query.split('?').next().unwrap_or_default();
        Self {
            name: shorten(&format!("{} {path}", request.method), NAME),
            can_change: request.transport == Transport::WebSocket
                || !only_reads(&request.method, path),
        }
    }
}

/// The call of `request` to `host`, which only a launch to AWS names. It is known by its operation
/// where the request names one, and by its method and path otherwise.
fn aws(request: &Request, host: &str) -> Call {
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
        let name = format!("{} {path} at AWS ({host})", request.method);
        return Call {
            name: shorten(&name, NAME),
            can_change: !matches!(request.method.as_str(), "GET" | "HEAD"),
        };
    };
    let service = catalog::service_of_host(host).or_else(|| {
        let (prefix, _region) = host
            .strip_suffix(DOMAIN)?
            .strip_suffix('.')?
            .rsplit_once('.')?;
        catalog::service(prefix)
    });
    let known = service.map_or(&[][..], |service| catalog::operations(service, &operation));
    let mut actions = known.iter().flat_map(|one| one.actions);
    let is_read = known.iter().all(|one| !one.actions.is_empty())
        && !known.is_empty()
        && !actions.any(|action| action.write || action.permissions || action.tagging);
    Call {
        name: shorten(&format!("{operation} at AWS ({host})"), NAME),
        can_change: !is_read,
    }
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
