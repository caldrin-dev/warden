//! The scopes that the fake knows, and those that a call needs.

/// The scopes that give a write. Each has a form that only reads, with `:read` at its end.
const SCOPES: &[&str] = &[
    "account_settings",
    "all",
    "api_access_tokens",
    "auth_keys",
    "device_invites",
    "devices:core",
    "devices:posture_attributes",
    "devices:routes",
    "dns",
    "feature_settings",
    "federated_keys",
    "log_streaming",
    "logs:configuration",
    "logs:network",
    "networking_settings",
    "oauth_apps",
    "oauth_keys",
    "policy_file",
    "services",
    "tailnets",
    "users",
    "webhooks",
];

pub(super) fn is_known(scope: &str) -> bool {
    SCOPES.contains(&scope.strip_suffix(":read").unwrap_or(scope))
}

/// Whether what has the scopes `held` may do what needs `scope`.
pub(super) fn holds(held: &[String], scope: &str) -> bool {
    let read = scope.strip_suffix(":read");
    held.iter().any(|held| {
        held == scope
            || held == "all"
            || read.is_some_and(|write| held == write || held == "all:read")
    })
}

/// The scope that a call to `path` needs, where `path` is no path of keys. Only the calls that
/// tests make have one of their own. Any other needs `all`, so that a token with less cannot
/// pass a test of a call that this table does not know.
pub(super) fn needed(method: &str, path: &str) -> &'static str {
    let path = path.strip_prefix("/api/v2/").unwrap_or_default();
    let segments: Vec<&str> = path.split('/').collect();
    match (method, segments.as_slice()) {
        ("GET", ["tailnet", _, "devices"] | ["device", _]) => "devices:core:read",
        ("DELETE", ["device", _])
        | (
            "POST",
            [
                "device",
                _,
                "authorized" | "expire" | "ip" | "key" | "name" | "tags",
            ],
        ) => "devices:core",
        ("GET", ["device", _, "routes"]) => "devices:routes:read",
        ("POST", ["device", _, "routes"]) => "devices:routes",
        ("GET", ["tailnet", _, "dns", _]) => "dns:read",
        (_, ["tailnet", _, "dns", _]) => "dns",
        ("GET", ["tailnet", _, "acl"])
        | ("POST", ["tailnet", _, "acl", "preview" | "validate"]) => "policy_file:read",
        ("POST", ["tailnet", _, "acl"]) => "policy_file",
        _ => "all",
    }
}
