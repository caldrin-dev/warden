//! What the launcher says about a call: its method and path. Never its query, headers or body,
//! which can hold secrets.

use warden_broker_proto::{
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
    /// Its method and path.
    pub(super) name: String,
    /// Whether it can change something. What is not known to only read counts as such.
    pub(super) can_change: bool,
}

impl Call {
    pub(super) fn of(request: &Request) -> Self {
        let path = request.path_and_query.split('?').next().unwrap_or_default();
        Self {
            name: shorten(&format!("{} {path}", request.method), NAME),
            can_change: request.transport == Transport::WebSocket
                || !only_reads(&request.method, path),
        }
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
