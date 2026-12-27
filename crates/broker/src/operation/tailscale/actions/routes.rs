//! The endpoints of Tailscale's API that warden knows, by method and path. The body of a call
//! that creates a key says what it does, so that one is in [`super::keys`].

use http::Method;

use super::scopes::{
    ACCOUNT, ACCOUNT_READ, CREDENTIALS, DEVICE_INVITES, DEVICE_INVITES_READ, DEVICES, DEVICES_READ,
    DNS, DNS_READ, FEATURES, FEATURES_READ, KEYS, KEYS_READ, LOGS_READ, NETWORK_LOGS_READ, POLICY,
    POLICY_READ, POSTURE, POSTURE_READ, ROUTES, ROUTES_READ, SERVICE_DEVICES, SERVICES,
    SERVICES_READ, SETTINGS, SETTINGS_READ, STREAMING, STREAMING_ANYWHERE, STREAMING_READ, USERS,
    USERS_READ, WEBHOOKS, WEBHOOKS_READ,
};
use super::{Action, Request};
use crate::operation::tailscale::ROOT;

/// What a call can have besides its method and path, as Tailscale documents it. With anything
/// else the call may do something else.
#[derive(Clone, Copy)]
enum Takes {
    Nothing,
    /// A query with these parameters.
    Query(&'static [&'static str]),
    AnyQuery,
    /// A body, whatever it says: the words of the action cover all of it.
    Body,
    /// A body, and a query with these parameters.
    BodyAnd(&'static [&'static str]),
}

/// One endpoint: its method, its path below [`ROOT`], what a call to it does, the scopes that it
/// needs and what it can have. A part of the path in braces stands for one value. The one that
/// [`resource`] knows is what the action names.
type Route = (
    &'static str,
    &'static str,
    Action,
    &'static [&'static str],
    Takes,
);

use Takes::{AnyQuery, Body, BodyAnd, Nothing, Query};

const FIELDS: Takes = Query(&["fields"]);
const LOGS: Takes = Query(&["start", "end", "actor", "target", "event"]);

#[rustfmt::skip]
static ROUTES_KNOWN: &[Route] = &[
    // A filter on what a list shows can have the name of any field.
    ("GET", "tailnet/{tailnet}/devices", Action::ListDevices, DEVICES_READ, AnyQuery),
    ("GET", "device/{device}", Action::ReadDevice, DEVICES_READ, FIELDS),
    ("GET", "device/{device}/routes", Action::ReadDevice, ROUTES_READ, Nothing),
    ("GET", "device/{device}/attributes", Action::ReadDevice, POSTURE_READ, Nothing),
    ("POST", "device/{device}/name", Action::RenameDevice, DEVICES, Body),
    ("POST", "device/{device}/authorized", Action::AuthorizeDevice, DEVICES, Body),
    ("POST", "device/{device}/expire", Action::ExpireDeviceKey, DEVICES, Nothing),
    ("POST", "device/{device}/routes", Action::SetDeviceRoutes, ROUTES, Body),
    ("POST", "device/{device}/tags", Action::SetDeviceTags, DEVICES, Body),
    ("POST", "device/{device}/ip", Action::SetDeviceIp, DEVICES, Body),
    ("POST", "device/{device}/attributes/{attribute}", Action::SetDevicePosture, POSTURE, Body),
    ("DELETE", "device/{device}/attributes/{attribute}", Action::SetDevicePosture, POSTURE, Nothing),
    ("DELETE", "device/{device}", Action::DeleteDevice, DEVICES, Nothing),

    ("GET", "tailnet/{tailnet}/dns/nameservers", Action::ReadDns, DNS_READ, Nothing),
    ("GET", "tailnet/{tailnet}/dns/preferences", Action::ReadDns, DNS_READ, Nothing),
    ("GET", "tailnet/{tailnet}/dns/searchpaths", Action::ReadDns, DNS_READ, Nothing),
    ("GET", "tailnet/{tailnet}/dns/split-dns", Action::ReadDns, DNS_READ, Nothing),
    ("GET", "tailnet/{tailnet}/dns/configuration", Action::ReadDns, DNS_READ, Nothing),
    ("POST", "tailnet/{tailnet}/dns/nameservers", Action::ChangeDns, DNS, Body),
    ("POST", "tailnet/{tailnet}/dns/preferences", Action::ChangeDns, DNS, Body),
    ("POST", "tailnet/{tailnet}/dns/searchpaths", Action::ChangeDns, DNS, Body),
    ("PATCH", "tailnet/{tailnet}/dns/split-dns", Action::ChangeDns, DNS, Body),
    ("PUT", "tailnet/{tailnet}/dns/split-dns", Action::ChangeDns, DNS, Body),
    ("POST", "tailnet/{tailnet}/dns/configuration", Action::ChangeDns, DNS, Body),

    ("GET", "tailnet/{tailnet}/acl", Action::ReadPolicy, POLICY_READ, Query(&["details"])),
    ("POST", "tailnet/{tailnet}/acl/preview", Action::PreviewPolicy, POLICY_READ, BodyAnd(&["type", "previewFor"])),
    ("POST", "tailnet/{tailnet}/acl/validate", Action::ValidatePolicy, POLICY_READ, Body),
    ("POST", "tailnet/{tailnet}/acl", Action::ReplacePolicy, POLICY, Body),

    ("GET", "tailnet/{tailnet}/keys", Action::ListKeys, KEYS_READ, Query(&["all"])),
    ("GET", "tailnet/{tailnet}/keys/{key}", Action::ReadKey, KEYS_READ, Nothing),
    ("DELETE", "tailnet/{tailnet}/keys/{key}", Action::DeleteKey, KEYS, Nothing),
    ("PUT", "tailnet/{tailnet}/keys/{key}", Action::ChangeCredential, CREDENTIALS, Body),
    ("GET", "device/{any}/device-invites", Action::ListDeviceInvites, DEVICE_INVITES_READ, Nothing),
    ("POST", "device/{device}/device-invites", Action::InviteDevice, DEVICE_INVITES, Body),
    // Tailscale has no scope for these, and takes them from a person's own token only.
    ("GET", "tailnet/{tailnet}/user-invites", Action::ListUserInvites, USERS_READ, Nothing),
    ("POST", "tailnet/{tailnet}/user-invites", Action::InviteUser, USERS, Body),

    ("GET", "tailnet/{tailnet}/users", Action::ListUsers, USERS_READ, Query(&["type", "role"])),
    ("GET", "users/{user}", Action::ReadUser, USERS_READ, Nothing),
    ("POST", "users/{user}/role", Action::ChangeUserRole, USERS, Body),
    ("POST", "users/{user}/suspend", Action::SuspendUser, USERS, Nothing),
    ("POST", "users/{user}/restore", Action::RestoreUser, USERS, Nothing),
    ("POST", "users/{user}/approve", Action::ApproveUser, USERS, Nothing),
    ("POST", "users/{user}/delete", Action::DeleteUser, USERS, Nothing),

    ("GET", "tailnet/{tailnet}/webhooks", Action::ReadWebhooks, WEBHOOKS_READ, Nothing),
    ("GET", "webhooks/{any}", Action::ReadWebhooks, WEBHOOKS_READ, Nothing),
    ("POST", "tailnet/{tailnet}/webhooks", Action::CreateWebhook, WEBHOOKS, Body),
    ("PATCH", "webhooks/{webhook}", Action::ChangeWebhook, WEBHOOKS, Body),
    ("POST", "webhooks/{webhook}/test", Action::ChangeWebhook, WEBHOOKS, Nothing),
    ("DELETE", "webhooks/{webhook}", Action::DeleteWebhook, WEBHOOKS, Nothing),
    ("GET", "tailnet/{tailnet}/logging/{log}/stream", Action::ReadLogStreaming, STREAMING_READ, Nothing),
    ("GET", "tailnet/{tailnet}/logging/{log}/stream/status", Action::ReadLogStreaming, STREAMING_READ, Nothing),
    ("PUT", "tailnet/{tailnet}/logging/{log}/stream", Action::ChangeLogStreaming, STREAMING_ANYWHERE, Body),
    ("DELETE", "tailnet/{tailnet}/logging/{log}/stream", Action::ChangeLogStreaming, STREAMING, Nothing),
    ("POST", "tailnet/{tailnet}/aws-external-id", Action::ChangeLogStreaming, STREAMING, Body),
    ("POST", "tailnet/{tailnet}/aws-external-id/{any}/validate-aws-trust-policy", Action::ChangeLogStreaming, STREAMING, Body),
    ("GET", "tailnet/{tailnet}/logging/configuration", Action::ReadLogs, LOGS_READ, LOGS),
    ("GET", "tailnet/{tailnet}/logging/network", Action::ReadNetworkLogs, NETWORK_LOGS_READ, LOGS),
    ("GET", "tailnet/{tailnet}/posture/integrations", Action::ReadPostureIntegrations, FEATURES_READ, Nothing),
    ("GET", "posture/integrations/{any}", Action::ReadPostureIntegrations, FEATURES_READ, Nothing),
    ("POST", "tailnet/{tailnet}/posture/integrations", Action::ChangePostureIntegrations, FEATURES, Body),
    ("PATCH", "posture/integrations/{any}", Action::ChangePostureIntegrations, FEATURES, Body),
    ("DELETE", "posture/integrations/{any}", Action::ChangePostureIntegrations, FEATURES, Nothing),

    ("GET", "tailnet/{tailnet}/settings", Action::ReadSettings, SETTINGS_READ, Nothing),
    ("PATCH", "tailnet/{tailnet}/settings", Action::ChangeSettings, SETTINGS, Body),
    ("GET", "tailnet/{tailnet}/contacts", Action::ReadContacts, ACCOUNT_READ, Nothing),
    ("PATCH", "tailnet/{tailnet}/contacts/{contact}", Action::ChangeContacts, ACCOUNT, Body),
    ("POST", "tailnet/{tailnet}/contacts/{contact}/resend-verification-email", Action::ChangeContacts, ACCOUNT, Nothing),
    ("GET", "tailnet/{tailnet}/services", Action::ReadServices, SERVICES_READ, Nothing),
    ("GET", "tailnet/{tailnet}/services/{any service}", Action::ReadServices, SERVICES_READ, Nothing),
    ("GET", "tailnet/{tailnet}/services/{any service}/devices", Action::ReadServices, SERVICE_DEVICES, Nothing),
    ("GET", "tailnet/{tailnet}/services/{any service}/device/{any}/approved", Action::ReadServices, SERVICE_DEVICES, Nothing),
    ("PUT", "tailnet/{tailnet}/services/{service}", Action::ChangeService, SERVICES, Body),
    ("POST", "tailnet/{tailnet}/services/{service}/device/{any}/approved", Action::ChangeService, SERVICE_DEVICES, Body),
    ("DELETE", "tailnet/{tailnet}/services/{service}", Action::DeleteService, SERVICES, Nothing),
];

/// What a call does, what it names and the scopes that it needs.
pub(super) struct Known<'a> {
    pub(super) action: Action,
    pub(super) resource: Option<&'a str>,
    pub(super) scopes: &'static [&'static str],
}

/// The parts of `path` below [`ROOT`]. `None` if a server could read it in another way.
pub(super) fn parts(path: &str) -> Option<Vec<&str>> {
    let parts: Vec<&str> = path.strip_prefix(ROOT)?.split('/').collect();
    let plain = !path.contains('%') && !parts.iter().any(|part| matches!(*part, "" | "." | ".."));
    plain.then_some(parts)
}

/// The endpoint that `request` calls, whose path has `parts`.
pub(super) fn known<'a>(request: Request<'_>, parts: &[&'a str]) -> Option<Known<'a>> {
    ROUTES_KNOWN
        .iter()
        .find_map(|(method, pattern, action, scopes, takes)| {
            if request.method.as_str() != *method || !takes.allow(request) {
                return None;
            }
            let Matched(resource) = matched(pattern, parts)?;
            Some(Known {
                action: action.clone(),
                resource,
                scopes,
            })
        })
}

/// A path that is one of an endpoint, with what the action of that endpoint names, if anything.
struct Matched<'a>(Option<&'a str>);

/// The match of a path with `parts`, unless it is no path of the endpoint `pattern`.
fn matched<'a>(pattern: &str, parts: &[&'a str]) -> Option<Matched<'a>> {
    let mut named = None;
    let mut left = parts.iter();
    for expected in pattern.split('/') {
        let part = *left.next()?;
        if let Some(kind) = value(expected) {
            if !fits(kind, part) {
                return None;
            }
            if resource(kind).is_some() {
                named = Some(part);
            }
        } else if part != expected {
            return None;
        }
    }
    left.next().is_none().then_some(Matched(named))
}

/// What a part of a pattern stands for, if it is not a fixed word.
fn value(part: &str) -> Option<&str> {
    part.strip_prefix('{')?.strip_suffix('}')
}

/// How an agent that asks ahead is told to name a value of this kind, if an action names it.
fn resource(kind: &str) -> Option<&'static str> {
    Some(match kind {
        "device" => " DEVICE",
        "user" => " USER",
        "key" => " KEY",
        "webhook" => " WEBHOOK",
        "service" => " SERVICE",
        _ => return None,
    })
}

fn fits(kind: &str, part: &str) -> bool {
    match kind {
        // Checked before any endpoint is looked for.
        "tailnet" => true,
        "log" => matches!(part, "configuration" | "network"),
        "contact" => matches!(part, "account" | "support" | "security"),
        "attribute" => part.strip_prefix("custom:").is_some_and(id),
        "service" | "any service" => part.strip_prefix("svc:").is_some_and(id),
        _ => id(part),
    }
}

/// Whether `part` could be an ID that Tailscale gives. It starts with a letter or a digit, so it
/// is no option or word of the path, such as `-`.
fn id(part: &str) -> bool {
    part.len() <= 128
        && part.starts_with(|c: char| c.is_ascii_alphanumeric())
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

impl Takes {
    fn allow(self, request: Request<'_>) -> bool {
        let (parameters, body): (&[&str], bool) = match self {
            Nothing => (&[], false),
            Query(names) => (names, false),
            AnyQuery => return request.body.is_empty(),
            Body => (&[], true),
            BodyAnd(names) => (names, true),
        };
        let query = request.path_and_query.query().unwrap_or_default();
        (body || request.body.is_empty())
            && url::form_urlencoded::parse(query.as_bytes())
                .all(|(name, _)| parameters.contains(&name.as_ref()))
    }
}

impl Action {
    /// How an agent that asks ahead is told to name what this action is done to.
    pub(super) fn names_on_path(&self) -> Option<&'static str> {
        let mut parts = ROUTES_KNOWN
            .iter()
            .filter(|(_, _, action, ..)| action == self)
            .flat_map(|(_, pattern, ..)| pattern.split('/'));
        parts.find_map(|part| resource(value(part)?))
    }

    /// The method and the path of a call that does this to `on`.
    pub(super) fn call_on(&self, on: &str) -> Option<(Method, String)> {
        let (method, pattern, ..) = ROUTES_KNOWN
            .iter()
            .find(|(_, _, action, ..)| action == self)?;
        let parts = pattern.split('/').map(|part| match value(part) {
            None => part,
            Some("tailnet") => "-",
            Some("attribute") => "custom:a",
            Some("log") => "network",
            Some("contact") => "support",
            Some("any service") => "svc:a",
            Some(kind) if resource(kind).is_some() => on,
            Some(_) => "a",
        });
        let path = parts.collect::<Vec<_>>().join("/");
        Some((method.parse().ok()?, format!("{ROOT}{path}")))
    }
}
