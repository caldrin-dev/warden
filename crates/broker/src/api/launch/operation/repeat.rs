//! Keep per-launch nonces out of repeat decisions. The operation itself
//! always commits to all original bytes and a fresh live launch.
use super::{Digest, Failure, Launch, Method, Request, Scope, Workflow, denied, sha256_hex};
use crate::operation::rules::Pattern;

fn polling(request: Request<'_>) -> Option<Digest> {
    if request.method != Method::GET {
        return None;
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut changed = false;
    let mut parts = Vec::new();
    for pair in request.path_and_query.query()?.split('&') {
        let (key, val) = pair.split_once('=')?;
        if !seen.insert(key)
            || !val
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
        {
            return None;
        }
        parts.push(match key {
            "index" if val.parse::<u64>().is_ok() => {
                changed = true;
                "index=0"
            }
            "wait" => {
                // Retain the reviewed unit. The stock client's millisecond
                // encoding qualifies only for the same whole-second range.
                let (seconds, marker) = if let Some(seconds) = val.strip_suffix("000ms") {
                    (seconds, "wait=1000ms")
                } else {
                    (val.strip_suffix('s')?, "wait=1s")
                };
                if !matches!(seconds.parse::<u16>().ok()?, 1..=300) {
                    return None;
                }
                changed = true;
                marker
            }
            "namespace" | "region" => pair,
            _ => return None,
        });
    }
    if !changed {
        return None;
    }
    let path = format!("{}?{}", request.path_and_query.path(), parts.join("&"))
        .parse()
        .ok()?;
    Request {
        path_and_query: &path,
        ..request
    }
    .digest()
    .ok()
}

pub(super) fn pattern(
    launch: &Launch,
    scope: &Scope,
    request: Request<'_>,
    workflow: Option<&Workflow>,
    disclosure: &str,
) -> Result<Pattern, Failure> {
    let signature = |primary: &Digest, run: Option<&Digest>, variable: bool| {
        let value = serde_json::to_string(&(
            "proxy-repeat-v1",
            (
                &scope.audience,
                &scope.principal,
                &launch.fingerprint,
                launch.revision,
            ),
            (
                &scope.project,
                &scope.repository,
                &scope.target,
                &scope.destination,
                &launch.origin,
            ),
            (&scope.provider, &scope.authority, &scope.output, disclosure),
            (
                primary,
                run,
                workflow.map(|w| (&w.log, w.cleanup_requested)),
                variable,
            ),
        ))
        .map_err(|_| denied())?;
        Ok::<_, Failure>(sha256_hex(&value))
    };
    let primary = request.digest().map_err(|_| denied())?;
    let exact = signature(&primary, workflow.map(|w| &w.run), false)?;
    let variable = if let Some(w) = workflow {
        w.variable_run
            .as_ref()
            .map(|run| signature(&primary, Some(run), true))
            .transpose()?
    } else {
        polling(request)
            .map(|digest| signature(&digest, None, true))
            .transpose()?
    };
    // The adapter has validated the resource path and identity fields.
    // Never retain query values, request bodies or headers with the label.
    let action = workflow.map_or_else(
        || format!("{} {}", request.method, request.path_and_query.path()),
        |w| format!("deploy {}", w.job),
    );
    let log = workflow
        .and_then(|w| w.log.as_ref())
        .map_or_else(String::new, |l| {
            format!(
                " Includes one {} log from task {}. Logs may contain secrets.",
                l.stream, l.task
            )
        });
    let warden_broker_proto::operation::Provider::Nomad { namespace, region } = &scope.provider;
    let cleanup = if workflow.is_some_and(|w| w.cleanup_requested) {
        " Includes two lookups for the registered job revision. Deletion requires separate approval."
    } else {
        ""
    };
    let identity = if launch.device_wide() {
        "Device-wide "
    } else {
        ""
    };
    let label = format!(
        "Nomad {action} · namespace {namespace} · region {region}\n{identity}{} · {} · {} · project {}\nReturns {disclosure}{log}{cleanup}",
        launch.agent, launch.target, launch.repository, launch.project
    );
    Ok(Pattern {
        exact,
        variable,
        label,
    })
}
