use std::collections::BTreeSet;

use http::{HeaderName, HeaderValue, uri::PathAndQuery};
use warden_broker_proto::operation::{Provider, Transport};

use super::super::{Classification, Error, classify};
use super::*;

pub(crate) const TAILNET: &str = "example.ts.net";

/// Tailscale's description of its API, from
/// `https://api.tailscale.com/api/v2?outputOpenapiSchema=true` on 2026-12-27.
const API: &str = include_str!("../../../../tests/data/tailscale-openapi.yaml");

const AUTH_KEY: &str = r#"{"keyType":"auth","description":"ci runners","expirySeconds":3600,
    "capabilities":{"devices":{"create":{"reusable":false,"ephemeral":true,
    "preauthorized":false,"tags":["tag:web","tag:ci"]}}}}"#;
const AUTH_LINE: &str =
    "tags=tag:ci,tag:web;reusable=no;ephemeral=yes;preauthorized=no;seconds=3600";
const CLIENT: &str =
    r#"{"keyType":"client","scopes":["dns","devices:core:read"],"tags":["tag:ci"]}"#;
const FEDERATED: &str = r#"{"keyType":"federated","scopes":["dns"],
    "issuer":"https://issuer.example.org","subject":"repo:example/service:*",
    "customClaimRules":{"branch":"main"}}"#;
const API_TOKEN: &str = r#"{"keyType":"api","scopes":["dns:read"],"expirySeconds":600}"#;
const KEYS: &str = "POST /api/v2/tailnet/-/keys";

fn request_with(line: &str, header: &str, body: &str) -> Result<Classification, Error> {
    let (method, path) = line.split_once(' ').expect("a method and a path");
    let path: PathAndQuery = path.parse().expect("a path");
    let (name, value) = (
        header.parse::<HeaderName>().expect("a header"),
        HeaderValue::from_static("DELETE"),
    );
    let request = Request {
        transport: Transport::Http,
        method: &method.parse().expect("a method"),
        path_and_query: &path,
        headers: &[(&name, &value)],
        body: body.as_bytes(),
    };
    classify(request, TAILNET)
}

pub(crate) fn call(line: &str, body: &str) -> Result<Classification, Error> {
    request_with(line, "accept", body)
}

/// What the call does to what, unless warden does not know it.
fn known(line: &str, body: &str) -> Option<(Action, Option<String>)> {
    let Ok(policy) = call(line, body) else {
        panic!("{line} {body} is refused")
    };
    let permission::Action::Tailscale(action) = policy.permission.action else {
        panic!("{line} is no call to Tailscale")
    };
    let resource = policy.permission.resource;
    let Action::Unclassified { method, path } = action else {
        assert_ne!(policy.needs, Needs::Ceiling, "{line}");
        return Some((action, resource));
    };
    let (said, rest) = line.split_once(' ').expect("a method and a path");
    assert_eq!(method, said);
    assert_eq!(path, rest.split('?').next().expect("a path"), "{line}");
    assert_eq!(resource, None);
    assert_eq!(policy.needs, Needs::Ceiling, "{line}");
    assert!(policy.effects.is_empty(), "{line}");
    None
}

/// The line of the new key that `body` asks for.
fn line_of(body: &str) -> Option<String> {
    known(KEYS, body).map(|(_, line)| line.expect("a key has a line"))
}

/// Calls, the body and the action of each and what it names: every action but the unclassified
/// one.
pub(crate) const KNOWN: &[(&str, &str, Action, Option<&str>)] = &[
    (
        "GET /api/v2/tailnet/-/devices?fields=all",
        "",
        Action::ListDevices,
        None,
    ),
    (
        "GET /api/v2/device/n1CNTRL",
        "",
        Action::ReadDevice,
        Some("n1CNTRL"),
    ),
    (
        "GET /api/v2/device/n1CNTRL/routes",
        "",
        Action::ReadDevice,
        Some("n1CNTRL"),
    ),
    (
        "POST /api/v2/device/n1CNTRL/name",
        "{}",
        Action::RenameDevice,
        Some("n1CNTRL"),
    ),
    (
        "POST /api/v2/device/n1CNTRL/authorized",
        "{}",
        Action::AuthorizeDevice,
        Some("n1CNTRL"),
    ),
    (
        "POST /api/v2/device/n1CNTRL/expire",
        "",
        Action::ExpireDeviceKey,
        Some("n1CNTRL"),
    ),
    (
        "POST /api/v2/device/n1CNTRL/routes",
        "{}",
        Action::SetDeviceRoutes,
        Some("n1CNTRL"),
    ),
    (
        "POST /api/v2/device/n1CNTRL/tags",
        "{}",
        Action::SetDeviceTags,
        Some("n1CNTRL"),
    ),
    (
        "POST /api/v2/device/n1CNTRL/ip",
        "{}",
        Action::SetDeviceIp,
        Some("n1CNTRL"),
    ),
    (
        "POST /api/v2/device/n1CNTRL/attributes/custom:rack",
        "{}",
        Action::SetDevicePosture,
        Some("n1CNTRL"),
    ),
    (
        "DELETE /api/v2/device/n1CNTRL",
        "",
        Action::DeleteDevice,
        Some("n1CNTRL"),
    ),
    (
        "GET /api/v2/tailnet/-/dns/nameservers",
        "",
        Action::ReadDns,
        None,
    ),
    (
        "PUT /api/v2/tailnet/-/dns/split-dns",
        "{}",
        Action::ChangeDns,
        None,
    ),
    ("GET /api/v2/tailnet/-/acl", "", Action::ReadPolicy, None),
    (
        "POST /api/v2/tailnet/-/acl/preview?type=user&previewFor=a",
        "{}",
        Action::PreviewPolicy,
        None,
    ),
    (
        "POST /api/v2/tailnet/-/acl/validate",
        "{}",
        Action::ValidatePolicy,
        None,
    ),
    (
        "POST /api/v2/tailnet/-/acl",
        "{}",
        Action::ReplacePolicy,
        None,
    ),
    (
        "GET /api/v2/tailnet/-/keys?all=true",
        "",
        Action::ListKeys,
        None,
    ),
    (
        "GET /api/v2/tailnet/-/keys/k1CNTRL",
        "",
        Action::ReadKey,
        Some("k1CNTRL"),
    ),
    (KEYS, AUTH_KEY, Action::CreateAuthKey, Some(AUTH_LINE)),
    (
        "DELETE /api/v2/tailnet/-/keys/k1CNTRL",
        "",
        Action::DeleteKey,
        Some("k1CNTRL"),
    ),
    (
        "GET /api/v2/device/n1CNTRL/device-invites",
        "",
        Action::ListDeviceInvites,
        None,
    ),
    (
        "POST /api/v2/device/n1CNTRL/device-invites",
        "[]",
        Action::InviteDevice,
        Some("n1CNTRL"),
    ),
    (
        "GET /api/v2/tailnet/-/user-invites",
        "",
        Action::ListUserInvites,
        None,
    ),
    (
        "POST /api/v2/tailnet/-/user-invites",
        "[]",
        Action::InviteUser,
        None,
    ),
    (
        KEYS,
        CLIENT,
        Action::CreateOauthClient,
        Some("scopes=devices:core:read,dns;tags=tag:ci"),
    ),
    (
        KEYS,
        FEDERATED,
        Action::CreateFederatedIdentity,
        Some("scopes=dns"),
    ),
    (
        KEYS,
        API_TOKEN,
        Action::CreateApiToken,
        Some("scopes=dns:read;seconds=600"),
    ),
    (
        "PUT /api/v2/tailnet/-/keys/k1CNTRL",
        "{}",
        Action::ChangeCredential,
        Some("k1CNTRL"),
    ),
    (
        "GET /api/v2/tailnet/-/users?role=admin",
        "",
        Action::ListUsers,
        None,
    ),
    (
        "GET /api/v2/users/u1CNTRL",
        "",
        Action::ReadUser,
        Some("u1CNTRL"),
    ),
    (
        "POST /api/v2/users/u1CNTRL/role",
        "{}",
        Action::ChangeUserRole,
        Some("u1CNTRL"),
    ),
    (
        "POST /api/v2/users/u1CNTRL/suspend",
        "",
        Action::SuspendUser,
        Some("u1CNTRL"),
    ),
    (
        "POST /api/v2/users/u1CNTRL/restore",
        "",
        Action::RestoreUser,
        Some("u1CNTRL"),
    ),
    (
        "POST /api/v2/users/u1CNTRL/approve",
        "",
        Action::ApproveUser,
        Some("u1CNTRL"),
    ),
    (
        "POST /api/v2/users/u1CNTRL/delete",
        "",
        Action::DeleteUser,
        Some("u1CNTRL"),
    ),
    (
        "GET /api/v2/webhooks/w1CNTRL",
        "",
        Action::ReadWebhooks,
        None,
    ),
    (
        "POST /api/v2/tailnet/-/webhooks",
        "{}",
        Action::CreateWebhook,
        None,
    ),
    (
        "PATCH /api/v2/webhooks/w1CNTRL",
        "{}",
        Action::ChangeWebhook,
        Some("w1CNTRL"),
    ),
    (
        "DELETE /api/v2/webhooks/w1CNTRL",
        "",
        Action::DeleteWebhook,
        Some("w1CNTRL"),
    ),
    (
        "GET /api/v2/tailnet/-/logging/network/stream",
        "",
        Action::ReadLogStreaming,
        None,
    ),
    (
        "PUT /api/v2/tailnet/-/logging/network/stream",
        "{}",
        Action::ChangeLogStreaming,
        None,
    ),
    (
        "GET /api/v2/tailnet/-/logging/configuration?start=a&end=b",
        "",
        Action::ReadLogs,
        None,
    ),
    (
        "GET /api/v2/tailnet/-/logging/network?start=a&end=b",
        "",
        Action::ReadNetworkLogs,
        None,
    ),
    (
        "GET /api/v2/posture/integrations/p1",
        "",
        Action::ReadPostureIntegrations,
        None,
    ),
    (
        "PATCH /api/v2/posture/integrations/p1",
        "{}",
        Action::ChangePostureIntegrations,
        None,
    ),
    (
        "GET /api/v2/tailnet/-/settings",
        "",
        Action::ReadSettings,
        None,
    ),
    (
        "PATCH /api/v2/tailnet/-/settings",
        "{}",
        Action::ChangeSettings,
        None,
    ),
    (
        "GET /api/v2/tailnet/-/contacts",
        "",
        Action::ReadContacts,
        None,
    ),
    (
        "PATCH /api/v2/tailnet/-/contacts/security",
        "{}",
        Action::ChangeContacts,
        None,
    ),
    (
        "GET /api/v2/tailnet/-/services/svc:web",
        "",
        Action::ReadServices,
        None,
    ),
    (
        "PUT /api/v2/tailnet/-/services/svc:web",
        "{}",
        Action::ChangeService,
        Some("svc:web"),
    ),
    (
        "DELETE /api/v2/tailnet/-/services/svc:web",
        "",
        Action::DeleteService,
        Some("svc:web"),
    ),
];

#[test]
fn every_known_action_has_a_call() {
    for (line, body, action, resource) in KNOWN {
        let found = known(line, body);
        assert_eq!(
            found,
            Some((action.clone(), resource.map(str::to_owned))),
            "{line}"
        );
    }
    let calls: BTreeSet<String> = KNOWN
        .iter()
        .map(|(_, _, action, _)| serde_json::to_string(action).unwrap())
        .collect();
    let named = Action::names();
    assert_eq!(calls.len(), named.split(", ").count(), "{named}");
}

/// The operations of the file: the method, the path and the scopes that its description names, or
/// that of its path for each method.
fn operations() -> Vec<(String, String, BTreeSet<&'static str>)> {
    let mut found: Vec<(String, String, BTreeSet<&'static str>)> = Vec::new();
    let mut path = String::new();
    let mut of_path = BTreeSet::new();
    let lines = API.lines().skip_while(|line| *line != "paths:").skip(1);
    for line in lines.take_while(|line| line.is_empty() || line.starts_with(' ')) {
        let text = line.trim_start();
        let depth = line.len() - text.len();
        let key = text.strip_suffix(':');
        if let (2, Some(key)) = (depth, key) {
            key.clone_into(&mut path);
            of_path.clear();
        } else if let (4, Some(method @ ("get" | "post" | "put" | "patch" | "delete"))) =
            (depth, key)
        {
            found.push((method.to_uppercase(), path.clone(), of_path.clone()));
        } else if let Some((_, said)) = text.split_once("OAuth Scope:") {
            let scopes = match found.last_mut() {
                Some((_, of, scopes)) if *of == path => scopes,
                _ => &mut of_path,
            };
            // A field of the body is quoted the same way, and has a capital letter.
            let quoted = said.split('`').skip(1).step_by(2);
            let is_scope = |name: &&str| {
                name.bytes()
                    .all(|b| b.is_ascii_lowercase() || matches!(b, b'_' | b':'))
            };
            scopes.extend(quoted.filter(is_scope));
        }
    }
    found
}

/// Operations that stay unknown to warden on purpose, and why.
const LEFT_OUT: &[(&str, &str)] = &[
    // It ends the whole tailnet and needs every scope. No action says so.
    ("DELETE", "/tailnet/{tailnet}"),
    // It changes many devices at once, and the action for posture names one.
    ("PATCH", "/tailnet/{tailnet}/device-attributes"),
    // It turns off that the device's sign-in ever ends. No action says so.
    ("POST", "/device/{deviceId}/key"),
    // Its answer is a new secret, which changing a webhook does not say.
    ("POST", "/webhooks/{endpointId}/rotate"),
    // No action is about the apps that people sign in to with Tailscale.
    ("GET", "/tailnet/{tailnet}/oauth-apps"),
    ("POST", "/tailnet/{tailnet}/oauth-apps"),
    ("GET", "/tailnet/{tailnet}/oauth-apps/{appId}"),
    ("PUT", "/tailnet/{tailnet}/oauth-apps/{appId}"),
    ("DELETE", "/tailnet/{tailnet}/oauth-apps/{appId}"),
];

/// The scopes of operations whose description names none.
fn undescribed(method: &str, path: &str) -> &'static str {
    let reads = method == "GET";
    if path.contains("/dns/") {
        // https://tailscale.com/docs/reference/trust-credentials
        if reads { "dns:read" } else { "dns" }
    } else if path.ends_with("/device-invites") {
        // Tailscale takes it from a person's own token only. This is the scope to delete one.
        "device_invites"
    } else if path.ends_with("/user-invites") {
        // The same, and no scope is about these. This is the one about people.
        if reads { "users:read" } else { "users" }
    } else {
        panic!("{method} {path} says nothing of its scopes")
    }
}

#[test]
fn every_listed_operation_has_an_action_and_its_scopes() {
    let operations = operations();
    // Those that a YAML reader finds in the file.
    assert_eq!(operations.len(), 93);
    let mut left_out = 0;
    for (method, path, mut scopes) in operations {
        let ours = [
            "/tailnet/",
            "/device/",
            "/users/",
            "/webhooks/",
            "/posture/",
        ];
        if !ours.iter().any(|start| path.starts_with(start)) {
            continue;
        }
        let mut target = path.clone();
        for (name, value) in [
            ("{tailnet}", "-"),
            ("{attributeKey}", "custom:rack"),
            ("{logType}", "network"),
            ("{contactType}", "account"),
            ("{serviceName}", "svc:web"),
            ("{deviceId}", "n1CNTRL"),
            ("{keyId}", "k1CNTRL"),
            ("{userId}", "u1CNTRL"),
            ("{endpointId}", "w1CNTRL"),
            ("{appId}", "a1CNTRL"),
            ("{id}", "p1CNTRL"),
        ] {
            target = target.replace(name, value);
        }
        let line = format!("{method} /api/v2{target}");
        if LEFT_OUT.contains(&(method.as_str(), path.as_str())) {
            assert_eq!(known(&line, ""), None, "{line}");
            left_out += 1;
            continue;
        }
        // The body of a new key says which of the scopes it needs. One for attributes of its
        // devices is unknown to warden, with the scope for them.
        let bodies: &[&str] = if (method.as_str(), target.as_str()) == ("POST", "/tailnet/-/keys") {
            assert!(scopes.remove("devices:posture_attributes"));
            &[AUTH_KEY, CLIENT, FEDERATED]
        } else {
            &[""]
        };
        if scopes.is_empty() {
            scopes.insert(undescribed(&method, &path));
        }
        let mut needed = BTreeSet::new();
        for body in bodies {
            assert_ne!(known(&line, body), None, "{line}");
            match call(&line, body).unwrap().needs {
                Needs::Known { scopes, .. } => needed.extend(scopes),
                Needs::Ceiling => panic!("{line} is unknown"),
            }
        }
        assert_eq!(needed, scopes, "{line}");
    }
    assert_eq!(left_out, LEFT_OUT.len());
}

#[test]
fn a_token_gets_the_tags_that_its_call_needs() {
    for (line, body, _, _) in KNOWN {
        let Needs::Known { tags, .. } = call(line, body).unwrap().needs else {
            panic!("{line} is unknown")
        };
        let expected = if *body == AUTH_KEY {
            Tags::Named(vec!["tag:ci".to_owned(), "tag:web".to_owned()])
        } else if line.contains("/device") && !line.ends_with("/device-invites") {
            Tags::Ceiling
        } else {
            Tags::None
        };
        assert_eq!(tags, expected, "{line}");
    }
}

#[test]
fn an_answer_with_a_new_secret_is_told() {
    for (line, body, action, _) in KNOWN {
        let secret = *line == KEYS || *action == Action::CreateWebhook;
        assert_eq!(call(line, body).unwrap().returns_secret, secret, "{line}");
    }
}

#[test]
fn a_dash_is_the_targets_tailnet() {
    let named = "GET /api/v2/tailnet/example.ts.net/devices";
    for line in ["GET /api/v2/tailnet/-/devices", named] {
        let found = call(line, "").unwrap();
        let tailnet = TAILNET.to_owned();
        assert_eq!(found.provider, Provider::Tailscale { tailnet });
        assert_eq!(known(line, ""), Some((Action::ListDevices, None)));
    }
}

#[test]
fn another_tailnet_is_refused() {
    for path in [
        "tailnet/other.ts.net/devices",
        "tailnet/other.ts.net",
        "tailnet/EXAMPLE.ts.net/devices",
        "tailnet/other.ts.net/no-such-thing",
        // A server could read each of these as one for another tailnet.
        "/tailnet/other.ts.net/devices",
        "./tailnet/other.ts.net/devices",
        "tailnet//other.ts.net/devices",
        "tailnet/-/../other.ts.net/devices",
        "tailnet/%6fther.ts.net/devices",
        "%74ailnet/other.ts.net/devices",
        "tailnet%2Fother.ts.net%2Fdevices",
        "Tailnet/other.ts.net/devices",
        "tailnet/-%2F..%2Fother.ts.net/devices",
    ] {
        assert!(call(&format!("GET /api/v2/{path}"), "").is_err(), "{path}");
    }
}

#[test]
fn an_encoded_slash_is_unclassified() {
    for path in [
        "device/n1%2Froutes",
        "tailnet/-%2Fdevices",
        "tailnet/-/keys%2Fk1",
        "device/n%31",
        "tailnet/-/services/svc%3Aweb",
        "device/n1%",
        "device/n1%zz",
    ] {
        assert_eq!(known(&format!("GET /api/v2/{path}"), ""), None, "{path}");
    }
}

#[test]
fn an_empty_path_part_is_unclassified() {
    for path in [
        "device/",
        "device//routes",
        "/device/n1",
        "device/n1/",
        "device/n1/.",
        "device/n1/../n2",
        "tailnet/-/devices/",
        "tailnet/",
    ] {
        assert_eq!(known(&format!("GET /api/v2/{path}"), ""), None, "{path}");
    }
}

#[test]
fn what_tailscale_does_not_document_is_unclassified() {
    for (line, body) in [
        ("GET /api/v2/no-such-thing", ""),
        ("GET /api/v2/tailnet/-", ""),
        ("HEAD /api/v2/tailnet/-/devices", ""),
        ("PUT /api/v2/tailnet/-/devices", ""),
        ("GET /api/v2/Device/n1", ""),
        ("GET /api/v2/device/-", ""),
        ("GET /api/v2/device/a.b", ""),
        ("GET /api/v2/device/n1?a=b", ""),
        ("GET /api/v2/device/n1?fields=all;a=b&c=d", ""),
        ("DELETE /api/v2/device/n1?a=b", ""),
        ("DELETE /api/v2/device/n1", "{}"),
        ("POST /api/v2/device/n1/expire", "{}"),
        ("POST /api/v2/tailnet/-/acl?a=b", "{}"),
        ("POST /api/v2/tailnet/-/keys?a=b", AUTH_KEY),
        ("PUT /api/v2/tailnet/-/keys", AUTH_KEY),
        ("GET /api/v2/tailnet/-/services/web", ""),
        ("GET /api/v2/tailnet/-/logging/other/stream", ""),
        ("PATCH /api/v2/tailnet/-/contacts/other", "{}"),
        ("DELETE /api/v2/device/n1/attributes/node:os", ""),
        // An answer to these can be a token.
        ("POST /api/v2/oauth/token", "client_id=a"),
        ("POST /api/v2/oauth/token-exchange", "client_id=a&jwt=b"),
        // These act on more than one tailnet, or on invites that no action names.
        ("POST /api/v2/organizations/-/tailnets", "{}"),
        ("POST /api/v2/device-invites/-/accept", "{}"),
        ("DELETE /api/v2/user-invites/1", ""),
    ] {
        assert_eq!(known(line, body), None, "{line} {body}");
    }
}

#[test]
fn a_method_override_header_is_refused() {
    let line = "GET /api/v2/tailnet/-/devices";
    for (header, taken) in [
        ("accept", true),
        ("if-match", true),
        ("x-http-method-override", false),
        ("x-http-method", false),
        ("x-method-override", false),
        ("content-encoding", false),
        ("accept-encoding", false),
    ] {
        assert_eq!(request_with(line, header, "").is_ok(), taken, "{header}");
    }
}

#[test]
fn a_body_on_a_get_is_refused() {
    for method in ["GET", "HEAD"] {
        assert!(call(&format!("{method} /api/v2/device/n1"), "{}").is_err());
    }
}

#[test]
fn a_path_outside_api_v2_is_refused() {
    for path in [
        "/",
        "/api/v2",
        "/api/v2/",
        "/api/v1/device/n1",
        "/api/v20/device/n1",
        "/API/v2/device/n1",
        "//api/v2/device/n1",
        "/api/v2/../v1/device/n1",
        "/api/v2/..",
        "/api/v2/%2e%2e/v1/device/n1",
        "/api/v2/../../..",
    ] {
        assert!(call(&format!("GET {path}"), "").is_err(), "{path}");
    }
}

#[test]
fn a_websocket_is_refused() {
    let request = Request {
        transport: Transport::WebSocket,
        method: &Method::GET,
        path_and_query: &PathAndQuery::from_static("/api/v2/tailnet/-/devices"),
        headers: &[],
        body: b"",
    };
    assert!(classify(request, TAILNET).is_err());
}

#[test]
fn a_body_over_1_mib_is_refused() {
    let longest = " ".repeat(1024 * 1024);
    let line = "POST /api/v2/tailnet/-/acl";
    assert_eq!(known(line, &longest), Some((Action::ReplacePolicy, None)));
    assert!(call(line, &format!("{longest} ")).is_err());
}

#[test]
fn an_auth_key_is_named_by_its_capabilities() {
    let found = call(KEYS, AUTH_KEY).unwrap();
    assert_eq!(found.permission.resource.as_deref(), Some(AUTH_LINE));
    assert_eq!(
        found.effects,
        "An auth key that adds devices with tag:ci, tag:web. It works once. Its devices are \
         removed when they go offline. They need approval if the tailnet asks for it. It ends \
         after 3600 seconds. Description: ci runners."
    );
    // The kind, a flag and what else is left out have the meaning that Tailscale gives them.
    let least = r#"{"capabilities":{"devices":{}}}"#;
    let line = "reusable=no;ephemeral=no;preauthorized=no";
    assert_eq!(line_of(least).as_deref(), Some(line));
    let spelled = r#"{"keyType":"auth","capabilities":{"devices":{"create":
        {"reusable":false,"tags":[]}}},"description":""}"#;
    assert_eq!(line_of(spelled).as_deref(), Some(line));
}

#[test]
fn a_different_lifetime_is_a_different_resource() {
    let mut lines = BTreeSet::from([line_of(AUTH_KEY).unwrap()]);
    for (before, after) in [
        ("3600", "3601"),
        (r#""expirySeconds":3600,"#, ""),
        (r#""reusable":false"#, r#""reusable":true"#),
        (r#""ephemeral":true"#, r#""ephemeral":false"#),
        (r#""preauthorized":false"#, r#""preauthorized":true"#),
        ("tag:web", "tag:db"),
        (r#""tag:web","#, ""),
    ] {
        let body = AUTH_KEY.replacen(before, after, 1);
        assert!(lines.insert(line_of(&body).unwrap()), "{after}");
    }
    let same = AUTH_KEY.replacen(r#""tag:web","tag:ci""#, r#""tag:ci","tag:web","tag:ci""#, 1);
    assert_eq!(line_of(&same).as_deref(), Some(AUTH_LINE));
}

#[test]
fn an_unknown_field_makes_it_unclassified() {
    for (body, before, after) in [
        (AUTH_KEY, r#""keyType""#, r#""other":1,"keyType""#),
        (AUTH_KEY, r#""keyType""#, r#""KeyType""#),
        (AUTH_KEY, r#""devices""#, r#""other":{},"devices""#),
        (AUTH_KEY, r#""create""#, r#""delete":{},"create""#),
        (AUTH_KEY, r#""reusable""#, r#""other":1,"reusable""#),
        // Documented, but no line or rule would say so.
        (
            AUTH_KEY,
            r#""reusable""#,
            r#""nodeAttributes":{"custom:a":1},"reusable""#,
        ),
        // A wrong type.
        (AUTH_KEY, "3600", "3600.0"),
        (AUTH_KEY, "3600", r#""3600""#),
        (AUTH_KEY, "3600", "-1"),
        (AUTH_KEY, "3600", "0"),
        (AUTH_KEY, "false", r#""no""#),
        (AUTH_KEY, r#"["tag:web","tag:ci"]"#, r#""tag:ci""#),
        // A value that does not show as it is, or that the line could be read wrong with.
        (AUTH_KEY, "tag:web", "web"),
        (AUTH_KEY, "tag:web", "tag:a;seconds=1"),
        (AUTH_KEY, "tag:web", "tag:a,tag:b"),
        (AUTH_KEY, "tag:web", "tag:"),
        (AUTH_KEY, "ci runners", "ci. It works once"),
        (CLIENT, r#""dns""#, r#""dns;tags=tag:a""#),
        (CLIENT, r#"["dns","devices:core:read"]"#, "[]"),
        (FEDERATED, "repo:example", "repo example"),
        (FEDERATED, "repo:example", "repo\\u202eexample"),
        (FEDERATED, r#""main""#, "1"),
        (FEDERATED, r#""subject":"repo:example/service:*","#, ""),
        (FEDERATED, r#""issuer":"https://issuer.example.org","#, ""),
    ] {
        assert!(body.contains(before), "{before}");
        assert_eq!(line_of(&body.replacen(before, after, 1)), None, "{after}");
    }
    for body in [
        "",
        "{}",
        "[]",
        "null",
        r#"{"capabilities":{}}"#,
        r#"{"capabilities":{"devices":[]}}"#,
        // A list of the values of the fields, in their order.
        r#"["auth",null,{"devices":{}},null,null,null,null,null,null,null]"#,
        r#"{"capabilities":{"devices":{"create":[true,true,true,[]]}}}"#,
    ] {
        assert_eq!(line_of(body), None, "{body}");
    }
    assert_eq!(line_of(&format!("{AUTH_KEY} {{}}")), None);
}

#[test]
fn two_key_types_make_it_unclassified() {
    for (body, kind) in [
        (AUTH_KEY, "client"),
        (AUTH_KEY, "federated"),
        (AUTH_KEY, "api"),
        (AUTH_KEY, "other"),
        (CLIENT, "auth"),
        (CLIENT, "federated"),
        (FEDERATED, "auth"),
        (FEDERATED, "client"),
        (FEDERATED, "api"),
        (API_TOKEN, "auth"),
        (API_TOKEN, "client"),
    ] {
        let mut body: serde_json::Value = serde_json::from_str(body).unwrap();
        body["keyType"] = kind.into();
        assert_eq!(line_of(&body.to_string()), None, "{body}");
    }
    // The fields of two kinds, whichever the body names.
    for (body, more) in [
        (AUTH_KEY, r#""scopes":["dns"]"#),
        (AUTH_KEY, r#""tags":["tag:ci"]"#),
        (AUTH_KEY, r#""issuer":"https://issuer.example.org""#),
        (CLIENT, r#""capabilities":{"devices":{}}"#),
        (CLIENT, r#""subject":"a""#),
        (CLIENT, r#""expirySeconds":60"#),
        (FEDERATED, r#""capabilities":{"devices":{}}"#),
        (FEDERATED, r#""expirySeconds":60"#),
        (API_TOKEN, r#""audience":"a""#),
    ] {
        let both = body.replacen('{', &format!("{{{more},"), 1);
        assert_eq!(line_of(&both), None, "{both}");
    }
    // Without a kind it is an auth key.
    assert_eq!(
        line_of(&CLIENT.replacen(r#""keyType":"client","#, "", 1)),
        None
    );
}

#[test]
fn a_federated_identity_shows_its_issuer_and_subject_in_effects() {
    let found = call(KEYS, FEDERATED).unwrap();
    assert_eq!(
        found.effects,
        "A federated identity with the scopes dns and no tag. It does not end by itself. Issuer \
         https://issuer.example.org. Subject repo:example/service:*. Claim branch is main."
    );
    let audience = FEDERATED.replacen('{', r#"{"audience":"example-audience","#, 1);
    let shown = call(KEYS, &audience).unwrap();
    assert!(shown.effects.contains(" Audience example-audience."));
    // The approval of one is for no other, though a rule for one covers both.
    assert_eq!(shown.permission, found.permission);
    assert_ne!(shown.authority, found.authority);
}

#[test]
fn duplicate_json_keys_are_unclassified() {
    for (body, before, after) in [
        (
            AUTH_KEY,
            r#""keyType":"auth""#,
            r#""keyType":"auth","keyType":"auth""#,
        ),
        (
            AUTH_KEY,
            r#""expirySeconds":3600"#,
            r#""expirySeconds":60,"expirySeconds":3600"#,
        ),
        (
            AUTH_KEY,
            r#""reusable":false"#,
            r#""reusable":true,"reusable":false"#,
        ),
        (AUTH_KEY, r#""devices":{"#, r#""devices":{},"devices":{"#),
        (CLIENT, r#""scopes":["#, r#""scopes":["all"],"scopes":["#),
        (
            CLIENT,
            r#""scopes":["#,
            r#""\u0073copes":["all"],"scopes":["#,
        ),
        (
            FEDERATED,
            r#""branch":"main""#,
            r#""branch":"*","branch":"main""#,
        ),
    ] {
        assert!(body.contains(before), "{before}");
        assert_eq!(line_of(&body.replacen(before, after, 1)), None, "{after}");
    }
}

#[test]
fn only_reads_are_without_a_warning() {
    for (line, _, action, _) in KNOWN {
        let name = serde_json::to_value(action).unwrap();
        let name = name.as_str().unwrap();
        let reads = ["list_", "read_", "preview_", "validate_"];
        let reads = reads.iter().any(|start| name.starts_with(start));
        assert_eq!(action.danger().is_none(), reads, "{line}");
        let noted = matches!(name, "read_policy" | "read_logs" | "read_network_logs");
        assert_eq!(action.note().is_some(), noted, "{line}");
        // The words of an unknown call are for no other.
        assert!(!action.words().call.contains("does not know"), "{line}");
        assert!(
            !action.danger().unwrap_or_default().contains("Unknown"),
            "{line}"
        );
    }
}

fn on_tailnet() -> Provider {
    Provider::Tailscale {
        tailnet: TAILNET.to_owned(),
    }
}

#[test]
fn what_a_known_call_needs_can_be_named() {
    for (line, _, action, resource) in KNOWN {
        assert_eq!(action.check(*resource, &on_tailnet()), Ok(()), "{line}");
        let other = if resource.is_some() { None } else { Some("a") };
        assert!(action.check(other, &on_tailnet()).is_err(), "{line}");
        let nomad = Provider::Nomad {
            namespace: "default".to_owned(),
            region: "global".to_owned(),
        };
        assert!(action.check(*resource, &nomad).is_err(), "{line}");
    }
}

/// An agent that gives a wrong name learns the right ones from this.
#[test]
fn every_action_but_an_unknown_call_is_listed_by_its_name() {
    let names = Action::names();
    for listed in [
        "list_devices",
        "read_device DEVICE",
        "delete_user USER",
        "read_key KEY",
        "create_auth_key LINE",
        "change_webhook WEBHOOK",
        "delete_service SERVICE",
        "list_device_invites",
    ] {
        assert!(names.split(", ").any(|name| name == listed), "{names}");
    }
    assert!(!names.contains("unclassified"), "{names}");
}

#[test]
fn what_no_call_needs_is_refused() {
    let other = |method: &str, path: &str| Action::Unclassified {
        method: method.to_owned(),
        path: path.to_owned(),
    };
    for (action, resource, taken) in [
        (Action::DeleteDevice, Some("n1/routes"), false),
        (Action::DeleteDevice, Some("n1?a=b"), false),
        (Action::ReadDevice, Some("n1?fields=all"), false),
        (Action::ReadDevice, Some("-"), false),
        (Action::DeleteService, Some("web"), false),
        // The same key has one line only.
        (
            Action::CreateAuthKey,
            Some("tags=tag:web,tag:ci;reusable=no;ephemeral=yes;preauthorized=no"),
            false,
        ),
        (Action::CreateAuthKey, Some("tags=tag:ci"), false),
        (
            Action::CreateAuthKey,
            Some("reusable=no;ephemeral=yes;preauthorized=no"),
            true,
        ),
        (
            Action::CreateAuthKey,
            Some("reusable=no;ephemeral=yes;preauthorized=maybe"),
            false,
        ),
        (Action::CreateAuthKey, Some("scopes=dns"), false),
        (
            Action::CreateOauthClient,
            Some("scopes=dns;tags=tag:ci"),
            true,
        ),
        (
            Action::CreateOauthClient,
            Some("tags=tag:ci;scopes=dns"),
            false,
        ),
        (
            Action::CreateOauthClient,
            Some("scopes=dns;seconds=60"),
            false,
        ),
        (
            Action::CreateFederatedIdentity,
            Some("scopes=dns;scopes=dns"),
            false,
        ),
        (Action::CreateApiToken, Some("scopes=dns;seconds=0"), false),
        (other("GET", "/api/v2/no-such-thing"), None, true),
        (other("GET", "/api/v2/no-such-thing?a=b"), None, false),
        (other("GET", "/api/v2/no-such-thing"), Some("a"), false),
        (other("G T", "/api/v2/no-such-thing"), None, false),
        (other("GET", "/api/v1/device/n1"), None, false),
        (
            other("GET", "/api/v2/tailnet/other.ts.net/devices"),
            None,
            false,
        ),
        // The query or the body can make each of these unknown to warden, and not the last.
        (other("DELETE", "/api/v2/device/n1"), None, true),
        (other("POST", "/api/v2/tailnet/-/keys"), None, true),
        (other("GET", "/api/v2/tailnet/-/devices"), None, false),
    ] {
        let named = action.check(resource, &on_tailnet());
        assert_eq!(named.is_ok(), taken, "{action:?} {resource:?}: {named:?}");
    }
}
