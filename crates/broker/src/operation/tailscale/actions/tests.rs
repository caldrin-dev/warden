use std::collections::BTreeSet;

use http::{HeaderName, HeaderValue, uri::PathAndQuery};
use warden_broker_proto::operation::{Provider, Transport};

use super::super::{Classification, Refusal, classify, with_own_login};
use super::words::ALL_TAGS;
use super::*;

pub(crate) const TAILNET: &str = "example.ts.net";
/// The client ID of the identity that warden signs in as.
const PARENT: &str = "TexampleCNTRL-kparentCNTRL";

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
const FEDERATED_LINE: &str = "issuer=https://issuer.example.org;subject=repo:example/service:*;\
    claims=branch=main;scopes=dns";
/// A federated identity as a change needs it.
const FEDERATED_CHANGE: &str = r#"{"keyType":"federated","scopes":["dns"],
    "issuer":"https://issuer.example.org","subject":"a","audience":"b"}"#;
const KEYS: &str = "POST /api/v2/tailnet/-/keys";

fn request_with(line: &str, header: &str, body: &str) -> Result<Classification, Refusal> {
    let (method, path) = line.split_once(' ').expect("a method and a path");
    let path: PathAndQuery = path.parse().expect("a path");
    let (name, value) = (
        header.parse::<HeaderName>().expect("a header"),
        HeaderValue::from_static("DELETE"),
    );
    let request = Request {
        transport: Transport::Http,
        method: &method.parse().expect("a method"),
        host: None,
        path_and_query: &path,
        headers: &[(&name, &value)],
        body: body.as_bytes(),
    };
    with_own_login(classify(request, TAILNET)?, PARENT)
}

pub(crate) fn call(line: &str, body: &str) -> Result<Classification, Refusal> {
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

mod calls;
mod keys;
pub(crate) use calls::KNOWN;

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

/// The first line of a call to the operation of the file at `path`.
fn line_for(method: &str, path: &str) -> String {
    let mut target = path.to_owned();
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
    format!("{method} /api/v2{target}")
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
        let line = line_for(&method, &path);
        if LEFT_OUT.contains(&(method.as_str(), path.as_str())) {
            assert_eq!(known(&line, ""), None, "{line}");
            left_out += 1;
            continue;
        }
        // The body of a new key says which of the scopes it needs. One for attributes of its
        // devices is unknown to warden, with the scope for them.
        let bodies: &[&str] = if line == KEYS {
            assert!(scopes.remove("devices:posture_attributes"));
            &[AUTH_KEY, CLIENT, FEDERATED]
        } else if line == "PUT /api/v2/tailnet/-/keys/k1CNTRL" {
            &[CLIENT, FEDERATED_CHANGE]
        } else {
            &[""]
        };
        if scopes.is_empty() {
            scopes.insert(undescribed(&method, &path));
        }
        // The one exception to the file. It names the scope to make or change a credential, and
        // Tailscale also refuses a maker that has not every scope it gives. These two are those
        // that the bodies above give.
        if bodies.contains(&CLIENT) {
            scopes.extend(["devices:core:read", "dns"]);
        }
        let mut needed = BTreeSet::new();
        for body in bodies {
            assert_ne!(known(&line, body), None, "{line}");
            match call(&line, body).unwrap().needs {
                Needs::Known { scopes, .. } => needed.extend(scopes),
                Needs::Ceiling | Needs::Nothing => panic!("{line} is unknown"),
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
        } else if *body == CLIENT {
            Tags::Named(vec!["tag:ci".to_owned()])
        } else if (line.contains("/device") && !line.ends_with("/device-invites"))
            || line.starts_with("DELETE /api/v2/tailnet/-/keys/")
        {
            Tags::Ceiling
        } else {
            Tags::None
        };
        assert_eq!(tags, expected, "{line}");
    }
}

/// Tailscale makes no identity with one of these scopes and without a tag.
#[test]
fn every_token_with_a_scope_that_needs_a_tag_gets_tags() {
    let listed = operations()
        .into_iter()
        .map(|(method, path, _)| (line_for(&method, &path), ""));
    let known = KNOWN
        .iter()
        .map(|(line, body, ..)| ((*line).to_owned(), *body));
    let mut beyond_devices = BTreeSet::new();
    for (line, body) in listed.chain(known) {
        let found = call(&line, body).unwrap();
        let Needs::Known { scopes, tags } = found.needs else {
            continue;
        };
        if let Tags::Named(tags) = &tags {
            assert!(!tags.is_empty(), "{line}");
        } else if scopes.contains(&"auth_keys") || scopes.contains(&"devices:core") {
            assert_eq!(tags, Tags::Ceiling, "{line}");
        }
        let named = body == AUTH_KEY || body == CLIENT;
        assert_eq!(matches!(tags, Tags::Named(_)), named, "{line}");
        let told = found.effects == ALL_TAGS;
        assert_eq!(told, tags == Tags::Ceiling, "{line}");
        if told && !line.contains("/api/v2/device/") {
            beyond_devices.insert(line.split('?').next().unwrap().to_owned());
        }
    }
    let expected = [
        "DELETE /api/v2/tailnet/-/keys/k1CNTRL",
        "GET /api/v2/tailnet/-/devices",
        "GET /api/v2/tailnet/-/services/svc:web/device/n1CNTRL/approved",
        "GET /api/v2/tailnet/-/services/svc:web/devices",
        "POST /api/v2/tailnet/-/services/svc:web/device/n1CNTRL/approved",
    ];
    assert_eq!(beyond_devices, expected.map(str::to_owned).into());
}

#[test]
fn an_answer_with_a_new_secret_is_told() {
    for (line, body, action, _) in KNOWN {
        // Whoever the issuer vouches for signs in without a secret.
        let of_key = *line == KEYS && *action != Action::CreateFederatedIdentity;
        let said = match action {
            Action::CreateWebhook => ", with the webhook’s secret.",
            Action::InviteDevice | Action::InviteUser => ", with the invite links.",
            _ if of_key => ", with the new key.",
            _ => ".",
        };
        let said = format!("HTTP status and the whole answer of Tailscale{said}");
        assert_eq!(call(line, body).unwrap().disclosure, said, "{line}");
    }
    // Warden cannot tell, and this one does return a new secret.
    let unknown = call("POST /api/v2/webhooks/w1CNTRL/rotate", "").unwrap();
    assert_eq!(unknown.needs, Needs::Ceiling);
    assert_eq!(
        unknown.disclosure,
        "HTTP status and the whole answer of Tailscale, which can hold a new secret."
    );
}

/// What a rule or a list says of an action holds for each of its calls, though the path decides
/// what the token has.
#[test]
fn what_is_said_of_an_action_holds_for_each_of_its_calls() {
    let listed = operations()
        .into_iter()
        .map(|(method, path, _)| line_for(&method, &path));
    let mut said: Vec<(Action, BTreeSet<String>)> = Vec::new();
    for line in listed {
        let found = call(&line, "").unwrap();
        let permission::Action::Tailscale(action) = found.permission.action else {
            panic!("{line} is no call to Tailscale")
        };
        match said.iter_mut().find(|(known, _)| *known == action) {
            Some((_, effects)) => drop(effects.insert(found.effects)),
            None => said.push((action, BTreeSet::from([found.effects]))),
        }
    }
    let mut sometimes = Vec::new();
    for (action, effects) in said {
        let more = action.more(None).unwrap_or_default();
        if effects.len() == 1 {
            assert!(effects.contains(&more), "{action:?}: {effects:?}, {more}");
            continue;
        }
        let of_calls: String = effects.into_iter().collect();
        assert_eq!(more.replace("Can be sent", "Sent"), of_calls, "{action:?}");
        sometimes.push(action);
    }
    let expected = [
        Action::ChangeLogStreaming,
        Action::ReadServices,
        Action::ChangeService,
    ];
    assert_eq!(sometimes.len(), expected.len(), "{sometimes:?}");
    assert!(expected.iter().all(|action| sometimes.contains(action)));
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
        // These act on more than one tailnet, or on invites that no action names.
        ("POST /api/v2/organizations/-/tailnets", "{}"),
        ("POST /api/v2/device-invites/-/accept", "{}"),
        ("DELETE /api/v2/user-invites/1", ""),
    ] {
        assert_eq!(known(line, body), None, "{line} {body}");
    }
}

/// The tool sends a credential of its own there, so no spelling may get one of warden's.
#[test]
fn a_login_of_the_tool_needs_no_token_of_wardens() {
    for (line, body) in [
        ("POST /api/v2/oauth/token", "client_id=a&client_secret=b"),
        ("POST /api/v2/oauth/token?x=1", "client_id=a"),
        ("POST /api/v2/oauth/token/", "client_id=a"),
        ("POST /api/v2/oauth/%74oken", "client_id=a"),
        ("POST /api/v2/oauth%2Ftoken-exchange", "client_id=a"),
        ("POST /api/v2/oauth/token-exchange", "client_id=a&jwt=b"),
        ("POST /api/v2/OAuth/token-exchange", "client_id=a&jwt=b"),
        ("GET /api/v2/oauth/no-such-thing", ""),
    ] {
        let found = call(line, body).unwrap();
        let action = permission::Action::Tailscale(Action::LogIn);
        assert_eq!(found.permission.action, action, "{line}");
        assert_eq!(found.permission.resource, None, "{line}");
        assert_eq!(found.needs, Needs::Nothing, "{line}");
        assert!(found.effects.contains("no token of its own"), "{line}");
        assert!(found.disclosure.contains("a real token"), "{line}");
    }
    // Not read as logins: unknown calls, which get a token of warden's.
    for path in [
        "/api/v2/oauth/x%2f..%2f..%2fdevice/n1",
        "/api/v2/%256fauth/token-exchange",
        "/api/v2/oauth;a/token-exchange",
    ] {
        let found = call(&format!("POST {path}"), "").unwrap();
        let action = permission::Action::Tailscale(Action::Unclassified {
            method: "POST".to_owned(),
            path: path.to_owned(),
        });
        assert_eq!(found.permission.action, action, "{path}");
        assert_eq!(found.needs, Needs::Ceiling, "{path}");
    }
    assert!(Action::LogIn.danger().unwrap().contains("cannot end it"));
    let refused = Action::LogIn.check(None, &on_tailnet());
    assert!(refused.unwrap_err().contains("ahead"));
    assert!(!Action::names().contains("log_in"));
    // Nor by the words for a call that warden does not know.
    let unknown = Action::Unclassified {
        method: "POST".to_owned(),
        path: "/api/v2/oauth/token-exchange".to_owned(),
    };
    assert!(unknown.check(None, &on_tailnet()).is_err());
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
        host: None,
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
fn only_reads_are_without_a_warning() {
    for (line, _, action, _) in KNOWN {
        let name = serde_json::to_value(action).unwrap();
        let name = name.as_str().unwrap();
        let reads = ["list_", "read_", "preview_", "validate_"];
        let reads = reads.iter().any(|start| name.starts_with(start));
        assert_eq!(action.danger().is_none(), reads, "{line}");
        let noted = matches!(
            name,
            "read_policy"
                | "read_logs"
                | "read_network_logs"
                | "list_device_invites"
                | "list_user_invites"
        );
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
    assert!(!names.contains("own_login"), "{names}");
}

/// Whoever may change or delete any other key must not do it to the identity that warden signs in
/// as without the owner being told what it is.
#[test]
fn wardens_own_login_is_not_like_another_key() {
    for (action, own) in [
        (Action::ChangeCredential, Action::ChangeOwnLogin),
        (Action::DeleteKey, Action::DeleteOwnLogin),
    ] {
        assert_eq!(action.on_own_login(), Some(own.clone()));
        assert!(own.words().call.contains("warden’s own login"));
        assert!(own.danger().is_some());
        // No agent can ask for it ahead of the call that shows it.
        let refused = own.check(Some("k1CNTRL"), &on_tailnet());
        assert!(refused.unwrap_err().contains("ahead"));
    }
    let keys = "/api/v2/tailnet/-/keys";
    for (key, is_own) in [
        (PARENT, true),
        ("kparentCNTRL", true),
        ("KPARENTCNTRL", true),
        ("TexampleCNTRL-kotherCNTRL", false),
        ("TexampleCNTRL", false),
    ] {
        let (deleted, _) = known(&format!("DELETE {keys}/{key}"), "").unwrap();
        assert_eq!(deleted == Action::DeleteOwnLogin, is_own, "{key}");
        let (changed, _) = known(&format!("PUT {keys}/{key}"), FEDERATED_CHANGE).unwrap();
        assert_eq!(changed == Action::ChangeOwnLogin, is_own, "{key}");
        // Reading it changes nothing.
        let (read, _) = known(&format!("GET {keys}/{key}"), "").unwrap();
        assert_eq!(read, Action::ReadKey, "{key}");
    }
    for (_, _, action, _) in KNOWN {
        let has_own = matches!(action, Action::ChangeCredential | Action::DeleteKey);
        assert_eq!(action.on_own_login().is_some(), has_own, "{action:?}");
    }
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
            Some("tags=tag:ci;reusable=no;ephemeral=yes;preauthorized=no"),
            true,
        ),
        // Tailscale refuses it without a tag.
        (
            Action::CreateAuthKey,
            Some("reusable=no;ephemeral=yes;preauthorized=no"),
            false,
        ),
        (Action::CreateOauthClient, Some("scopes=auth_keys"), false),
        (
            Action::CreateAuthKey,
            Some("tags=tag:ci;reusable=no;ephemeral=yes;preauthorized=maybe"),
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
            Some("issuer=https://issuer.example.org;subject=a;scopes=dns;scopes=dns"),
            false,
        ),
        (
            Action::CreateFederatedIdentity,
            Some("scopes=dns;issuer=https://issuer.example.org;subject=a"),
            false,
        ),
        // It says whom the identity is for.
        (Action::CreateFederatedIdentity, Some("scopes=dns"), false),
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
