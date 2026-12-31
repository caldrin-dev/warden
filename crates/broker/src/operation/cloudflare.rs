//! Bind every Cloudflare decision to the actual account, permission and resource.
use super::{
    address, digest,
    permission::{Action, Permission},
};
use crate::policy::cloudflare::{Binding, ORIGIN};
use warden_broker_proto::{
    cloudflare::{self, Route},
    operation::{Digest, Provider, Request, Transport},
};

mod cleanup;
pub(crate) mod r2;
mod send;
#[cfg(test)]
mod tests;
pub(crate) use cleanup::sweep;
pub(crate) use send::execute;

pub(crate) struct Classified {
    pub provider: Provider,
    pub permission: Permission,
    pub authority: Digest,
    pub output: Digest,
    pub effects: String,
    pub disclosure: String,
    pub resources: serde_json::Value,
    pub group: String,
}
const DISCLOSURE: &str =
    "The command receives the response body, which may include private data or a new credential.";

fn choose(route: Route, target: &Binding) -> Option<String> {
    let key = format!("{} {}", route.method, route.template);
    let choices: Vec<_> = route.alternatives().collect();
    if let Some(choice) = target.permissions.get(&key) {
        return route.accepts(choice).then(|| choice.clone());
    }
    if route.method == "GET" && route.template == "/zones" {
        return Some("Zone Read".into());
    }
    if let [only] = choices.as_slice() {
        return Some((*only).into());
    }
    // Some services accept unrelated internal search permissions as well.
    // Never select those simply because they occur first in the schema.
    let family = route
        .template
        .strip_prefix("/accounts/{account_id}/")
        .unwrap_or(route.template);
    let preferred = match (route.method, family) {
        ("GET", "/zones/{zone_id}") => "Zone Read",
        ("GET", "d1/database") => "D1 Metadata Read",
        ("POST", "d1/database/{database_id}/query" | "d1/database/{database_id}/raw") => "D1 Write",
        ("GET", "pages/projects") => "Pages Metadata Read",
        ("GET", p) if p.starts_with("pages/") => "Pages Read",
        ("GET", p) if p.starts_with("queues") => "Queues Metadata Read",
        ("POST" | "PUT" | "DELETE" | "PATCH", p) if p.starts_with("queues") => "Queues Write",
        ("GET", "r2/buckets") => "Workers R2 Storage Metadata Read",
        ("GET", "storage/kv/namespaces") => "Workers KV Storage Metadata Read",
        ("GET", "workers/scripts") => "Workers Metadata Read-Only",
        ("GET", p) if p.starts_with("r2/") => "Workers R2 Storage Read",
        ("POST" | "PUT" | "DELETE" | "PATCH", p) if p.starts_with("r2/") => {
            "Workers R2 Storage Write"
        }
        ("GET", p) if p.starts_with("storage/kv/") => "Workers KV Storage Read",
        ("GET", p) if p.starts_with("workers/") => "Workers Scripts Read",
        ("PUT" | "PATCH" | "POST" | "DELETE", p) if p.starts_with("workers/") => {
            "Workers Scripts Write"
        }
        ("GET", p) if p.starts_with("d1/") => "D1 Read",
        ("GET", p) if p.starts_with("/zones/{zone_id}/dns_records") => "DNS Read",
        ("GET" | "HEAD", _) => {
            let mut reads = choices.iter().filter(|g| g.ends_with(" Read"));
            let read = *reads.next()?;
            if reads.next().is_some() {
                return None;
            }
            read
        }
        _ => return None,
    };
    choices.contains(&preferred).then(|| preferred.into())
}

pub(crate) fn manifest(
    request: Request<'_>,
) -> Result<Option<cloudflare::upload::Manifest>, &'static str> {
    use cloudflare::upload::{MARKER, Manifest, VERSION};
    let mut markers = request.headers.iter().filter(|(k, _)| k.as_str() == MARKER);
    let Some((_, version)) = markers.next() else {
        return Ok(None);
    };
    let error = "invalid Cloudflare upload manifest";
    if version.as_bytes() != VERSION
        || markers.next().is_some()
        || !matches!(request.method.as_str(), "PUT" | "POST" | "PATCH")
    {
        return Err(error);
    }
    Manifest::parse(request.body).map(Some).ok_or(error)
}

pub(crate) fn classify(request: Request<'_>, target: &Binding) -> Result<Classified, &'static str> {
    manifest(request)?;
    let path = request.path_and_query.path();
    let method = request.method.as_str();
    let invalid = "Cloudflare cannot be given this request";
    request.validate().map_err(|_| invalid)?;
    address(ORIGIN, request.path_and_query.as_str()).map_err(|_| invalid)?;
    if request.transport != Transport::Http
        || request.headers.iter().any(|(h, _)| {
            !matches!(
                h.as_str(),
                cloudflare::upload::MARKER
                    | "accept"
                    | "accept-language"
                    | "sec-fetch-mode"
                    | "x-cf-cli-mode"
                    | "content-type"
                    | "user-agent"
                    | "if-match"
                    | "if-none-match"
                    | "cf-r2-jurisdiction"
                    | "idempotency-key"
                    | "cf-workers-compatibility-date"
                    | "cloudflare-workers-script-api-date"
                    | "range"
            )
        })
    {
        return Err(invalid);
    }
    let (resources, group) = if let Some((bucket, group)) = r2::permission(method, path) {
        r2::destination(request, &target.account).ok_or(invalid)?;
        (
            serde_json::json!({(format!("com.cloudflare.edge.r2.bucket.{}_default_{bucket}",target.account)):"*"}),
            group.to_owned(),
        )
    } else {
        rest(target, method, path)?
    };
    bind(target, method, path, resources, group)
}

/// A saved or preflight rule is usable only under today's account, zone and group mapping.
pub(crate) fn covers(target: &Binding, action: &Action) -> bool {
    let Action::Cloudflare {
        account,
        method,
        path,
        group,
    } = action
    else {
        return false;
    };
    account == &target.account
        && if let Some((_, expected)) = r2::permission(method, path) {
            group == expected
        } else {
            rest(target, method, path).is_ok_and(|(_, expected)| group == &expected)
        }
}

fn rest(
    target: &Binding,
    method: &str,
    path: &str,
) -> Result<(serde_json::Value, String), &'static str> {
    let route = cloudflare::lookup(method, path).ok_or("unrecognized Cloudflare method or path")?;
    let mut parts = path.trim_start_matches("/client/v4/").split('/');
    let resources = match (parts.next(), parts.next()) {
        (Some("zones"), None) if method == "GET" && !target.zones.is_empty() => {
            serde_json::Value::Object(
                target
                    .zones
                    .iter()
                    .map(|id| {
                        (
                            format!("com.cloudflare.api.account.zone.{id}"),
                            serde_json::json!("*"),
                        )
                    })
                    .collect(),
            )
        }
        (Some("accounts"), Some(id)) if id == target.account => {
            serde_json::json!({(format!("com.cloudflare.api.account.{id}")):"*"})
        }
        (Some("zones"), Some(id)) if target.zones.contains(id) => {
            serde_json::json!({(format!("com.cloudflare.api.account.zone.{id}")):"*"})
        }
        _ => return Err("the request must identify an enrolled Cloudflare account or zone"),
    };
    let group = choose(route, target)
        .ok_or("no unique Cloudflare permission: enroll a permission for this method and route")?;
    Ok((resources, group))
}

fn bind(
    target: &Binding,
    method: &str,
    path: &str,
    resources: serde_json::Value,
    group: String,
) -> Result<Classified, &'static str> {
    let invalid = "Cloudflare cannot be given this request";
    let provider = Provider::Cloudflare {
        account: target.account.clone(),
    };
    let action = Action::Cloudflare {
        method: method.into(),
        path: path.into(),
        account: target.account.clone(),
        group: group.clone(),
    };
    let permission = Permission {
        action,
        resource: None,
    };
    let binding = serde_json::to_string(&(&permission, &resources)).map_err(|_| invalid)?;
    let authority = digest(&format!("cloudflare-v1/{binding}")).map_err(|_| invalid)?;
    let (projection, detail) = match (path.starts_with("/r2-s3/"), method) {
        (true, "HEAD") => (
            "cloudflare-r2-v2/body-content-type-etag-retry-after-head-content-length",
            " The command may also receive the object length.",
        ),
        (true, "GET") => (
            "cloudflare-r2-v2/body-content-type-etag-retry-after-get-content-range",
            " The command may also receive the byte range and total object length.",
        ),
        _ => ("cloudflare-v1/body-content-type-etag-retry-after", ""),
    };
    let output = digest(projection).map_err(|_| invalid)?;
    let effects = format!(
        "Uses {group} on {resources}. Warden sends the approved request once and then requests token revocation."
    );
    Ok(Classified {
        provider,
        permission,
        authority,
        output,
        effects,
        disclosure: format!("{DISCLOSURE}{detail}"),
        resources,
        group,
    })
}
