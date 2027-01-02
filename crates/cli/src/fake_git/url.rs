//! Which URLs a `[credential "<url>"]` section is for, as git matches them.

struct Url<'a> {
    scheme: String,
    user: Option<&'a str>,
    host: String,
    port: Option<&'a str>,
    path: &'a str,
}

impl<'a> Url<'a> {
    fn of(url: &'a str) -> Option<Self> {
        let (scheme, rest) = url.split_once("://")?;
        let (authority, path) = rest.find('/').map_or((rest, ""), |at| rest.split_at(at));
        let (user, host) = match authority.rsplit_once('@') {
            Some((user, host)) => (Some(user), host),
            None => (None, authority),
        };
        let (host, port) = match host.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (host, None),
        };
        let scheme = scheme.to_ascii_lowercase();
        let default = match scheme.as_str() {
            "https" => "443",
            "http" => "80",
            _ => "",
        };
        Some(Self {
            scheme,
            user,
            host: host.to_ascii_lowercase(),
            port: port.filter(|port| *port != default),
            path: path.trim_end_matches('/'),
        })
    }
}

/// Whether the section of `pattern` is for `url`.
pub(super) fn matches(pattern: &str, url: &str) -> bool {
    let (Some(pattern), Some(url)) = (Url::of(pattern), Url::of(url)) else {
        return false;
    };
    let labels = |host: &str| host.split('.').map(ToOwned::to_owned).collect::<Vec<_>>();
    let (wanted, host) = (labels(&pattern.host), labels(&url.host));
    let is_host = wanted.len() == host.len()
        && wanted
            .iter()
            .zip(&host)
            .all(|(wanted, label)| wanted == "*" || wanted == label);
    let below = url.path.strip_prefix(pattern.path);
    pattern.scheme == url.scheme
        && pattern.user.is_none_or(|user| url.user == Some(user))
        && is_host
        && pattern.port == url.port
        && below.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}
