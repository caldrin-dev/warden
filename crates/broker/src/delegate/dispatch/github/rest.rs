//! REST classification is independent of the client's claimed permission.
use super::{Failure, Payload};
use serde_json::Value;
use warden_broker_proto::release::RepoName;

fn positive(s: &str) -> bool {
    s.parse::<u64>().is_ok_and(|i| i > 0 && i.to_string() == s)
}
pub(in crate::delegate::dispatch) fn oid(s: &str) -> bool {
    s.len() == 40
        && s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
pub(in crate::delegate::dispatch) fn branch(s: &str) -> bool {
    s.len() <= 240
        && !s.ends_with('.')
        && !s.contains("..")
        && !s.eq_ignore_ascii_case("HEAD")
        && !s.starts_with('-')
        && s.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && !part.to_ascii_lowercase().ends_with(".lock")
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        })
}
fn item(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn read(parts: &[&str]) -> Option<&'static str> {
    match parts {
        [] => Some("metadata:read"),
        ["pulls", "comments"] | ["pulls"] => Some("pull_requests:read"),
        ["pulls", n]
        | [
            "pulls",
            n,
            "files" | "commits" | "reviews" | "comments" | "merge",
        ] if positive(n) => Some("pull_requests:read"),
        ["pulls", "comments", n] if positive(n) => Some("pull_requests:read"),
        ["issues" | "labels" | "milestones"] | ["issues", "comments"] => Some("issues:read"),
        ["issues", n]
        | ["issues", n, "events" | "labels" | "comments" | "timeline"]
        | ["issues", "comments", n]
            if positive(n) =>
        {
            Some("issues:read")
        }
        ["commits", r, "check-runs" | "check-suites"] if item(r) => Some("checks:read"),
        ["check-runs", n]
        | ["check-runs", n, "annotations"]
        | ["check-suites", n, "check-runs"]
            if positive(n) =>
        {
            Some("checks:read")
        }
        ["commits", r, "status" | "statuses"] if item(r) => Some("statuses:read"),
        ["actions", "runs" | "workflows" | "artifacts"] => Some("actions:read"),
        ["actions", "runs" | "jobs" | "workflows", n]
        | ["actions", "runs", n, "jobs" | "artifacts" | "attempts"]
            if positive(n) =>
        {
            Some("actions:read")
        }
        ["actions", "workflows", r, "runs"] if item(r) => Some("actions:read"),
        ["releases" | "tags" | "branches" | "commits" | "contents" | "readme" | "contributors"] => {
            Some("contents:read")
        }
        ["releases", "latest"] => Some("contents:read"),
        ["releases", n] | ["releases", n, "assets"] | ["releases", "assets", n] if positive(n) => {
            Some("contents:read")
        }
        ["releases", "tags", tag] if item(tag) => Some("contents:read"),
        ["commits" | "compare", r] if item(r) => Some("contents:read"),
        ["git", "trees" | "blobs" | "commits" | "tags", id] if oid(id) => Some("contents:read"),
        ["branches", rest @ ..] | ["git", "ref" | "matching-refs", "heads" | "tags", rest @ ..]
            if branch(&rest.join("/")) =>
        {
            Some("contents:read")
        }
        ["contents", rest @ ..] if rest.iter().all(|p| item(p)) => Some("contents:read"),
        _ => None,
    }
}

pub(super) fn object(v: &Value, allowed: &[&str]) -> bool {
    v.as_object()
        .is_some_and(|map| !map.is_empty() && map.keys().all(|k| allowed.contains(&k.as_str())))
}

pub(super) fn string(v: &Value, key: &str) -> bool {
    v[key]
        .as_str()
        .is_some_and(|s| !s.is_empty() && s.len() <= 65536)
}
fn write(method: &str, parts: &[&str], v: &Value) -> Option<&'static str> {
    match (method, parts) {
        ("POST", ["pulls"])
            if object(
                v,
                &[
                    "title",
                    "body",
                    "head",
                    "base",
                    "draft",
                    "maintainer_can_modify",
                ],
            ) && string(v, "title")
                && v["head"].as_str().is_some_and(branch)
                && v["base"].as_str().is_some_and(branch) =>
        {
            Some("pull_requests:write")
        }
        ("PATCH", ["pulls", n]) if positive(n) && object(v, &["title", "body", "state"]) => {
            Some("pull_requests:write")
        }
        ("POST", ["pulls", n, "reviews"])
            if positive(n)
                && object(v, &["body", "event", "commit_id"])
                && matches!(
                    v["event"].as_str(),
                    Some("COMMENT" | "APPROVE" | "REQUEST_CHANGES")
                ) =>
        {
            Some("pull_requests:write")
        }
        ("PUT", ["pulls", n, "merge"])
            if positive(n)
                && object(
                    v,
                    &["sha", "merge_method", "commit_title", "commit_message"],
                )
                && v["sha"].as_str().is_some_and(oid) =>
        {
            Some("contents:write")
        }
        ("POST", ["issues"]) if object(v, &["title", "body"]) && string(v, "title") => {
            Some("issues:write")
        }
        ("POST", ["issues", n, "comments"])
            if positive(n) && object(v, &["body"]) && string(v, "body") =>
        {
            Some("issues:write")
        }
        ("PATCH", ["issues", n])
            if positive(n) && object(v, &["title", "body", "state", "state_reason"]) =>
        {
            Some("issues:write")
        }
        _ => None,
    }
}

fn query_valid(q: &str) -> bool {
    if q.is_empty() {
        return true;
    }
    if q.len() > 4096
        || !q
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~=&%+,:/".contains(&b))
    {
        return false;
    }
    let mut seen = std::collections::HashSet::new();
    url::form_urlencoded::parse(q.as_bytes()).all(|(k, v)| {
        let valid = match k.as_ref() {
            "per_page" => v.parse::<u8>().is_ok_and(|n| (1..=100).contains(&n)),
            "page" => positive(&v),
            "state"
            | "head"
            | "base"
            | "sort"
            | "direction"
            | "since"
            | "until"
            | "filter"
            | "labels"
            | "milestone"
            | "assignee"
            | "creator"
            | "mentioned"
            | "ref"
            | "sha"
            | "branch"
            | "event"
            | "status"
            | "check_name"
            | "actor"
            | "head_sha"
            | "exclude_pull_requests"
            | "created"
            | "recursive"
            | "path"
            | "after"
            | "before"
            | "author"
            | "committer" => v.len() <= 512 && v.chars().all(|c| !c.is_control()),
            _ => false,
        };
        valid && seen.insert(k.into_owned())
    })
}

pub(super) fn classify(
    repo: &RepoName,
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
) -> Result<(&'static str, Payload), Failure> {
    let base = format!("/repos/{repo}");
    let pieces: Vec<&str> = if path == base {
        vec![]
    } else {
        path.strip_prefix(&format!("{base}/"))
            .ok_or(Failure::Denied)?
            .split('/')
            .collect()
    };
    if method == "GET" && body.is_empty() && query_valid(query) {
        return Ok((read(&pieces).ok_or(Failure::Denied)?, Payload::Empty));
    }
    if !query.is_empty() || body.len() > 256 * 1024 {
        return Err(Failure::Denied);
    }
    let v: Value = serde_json::from_slice(body).map_err(|_| Failure::Invalid)?;
    let right = write(method, &pieces, &v).ok_or(Failure::Denied)?;
    Ok((right, Payload::Json(v.to_string())))
}
