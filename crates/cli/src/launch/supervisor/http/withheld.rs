//! Whether an answer lacks text that the tool shows, because the broker withheld it. A tool prints
//! such a field as if the provider had left it empty.

use serde_json::Value;

/// Whether the broker left out of `body`, its answer to a call to `target`, something that the
/// tool would show or fail without.
pub(super) fn is_partial(target: &str, body: &[u8]) -> bool {
    // It passes on only the status of an error, and of a call whose answer it does not know.
    if body.is_empty() {
        return true;
    }
    let path = target.split('?').next().unwrap_or_default();
    let parts: Vec<&str> = path.split('/').skip(2).collect();
    // Nomad always sends these fields, empty or not.
    let (field, is_shown_on_failure_only) = match parts.as_slice() {
        ["deployment", _] | ["job", _, "deployment"] => ("StatusDescription", false),
        ["evaluation", _] => ("StatusDescription", true),
        ["allocation", _] => ("ClientDescription", false),
        _ => return false,
    };
    let Ok(Value::Object(answer)) = serde_json::from_slice(body) else {
        return false;
    };
    let failed = || {
        let status = answer.get("Status").and_then(Value::as_str);
        matches!(status, Some("failed" | "canceled"))
    };
    !answer.contains_key(field) && (!is_shown_on_failure_only || failed())
}

#[cfg(test)]
mod tests {
    use super::is_partial;

    #[test]
    fn an_answer_is_partial_when_the_tool_would_show_what_it_lacks() {
        for (target, body, partial) in [
            ("/v1/jobs", "", true),
            ("/v1/jobs", "[]", false),
            ("/v1/deployment/1?index=2", r#"{"Status":"failed"}"#, true),
            ("/v1/job/demo/deployment", r#"{"Status":"running"}"#, true),
            ("/v1/job/demo/deployment", "null", false),
            ("/v1/deployment/1", r#"{"StatusDescription":""}"#, false),
            ("/v1/evaluation/1", r#"{"Status":"complete"}"#, false),
            ("/v1/evaluation/1", r#"{"Status":"failed"}"#, true),
            ("/v1/evaluation/1/allocations", "[]", false),
            ("/v1/allocation/1", r#"{"ClientStatus":"failed"}"#, true),
        ] {
            let found = is_partial(target, body.as_bytes());
            assert_eq!(found, partial, "{target} {body}");
        }
    }
}
