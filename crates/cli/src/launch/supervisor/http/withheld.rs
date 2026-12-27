//! Whether an answer lacks what the tool shows, because the broker withheld it. A tool prints such
//! a field as if the provider had left it empty, or leaves it out.

use serde_json::Value;

/// Whether the broker left out of `body`, its answer to a call to `target`, something that the
/// tool would show or fail without.
pub(super) fn is_partial(target: &str, body: &[u8]) -> bool {
    // It passes on only the status of an error, and of a call whose answer it does not know.
    if body.is_empty() {
        return true;
    }
    let Ok(answer) = serde_json::from_slice::<Value>(body) else {
        return false;
    };
    // Nomad always sends the descriptions, empty or not.
    let lacks = |field| answer.as_object().is_some_and(|it| !it.contains_key(field));
    let path = target.split('?').next().unwrap_or_default();
    let parts: Vec<&str> = path.split('/').skip(2).collect();
    match parts.as_slice() {
        ["deployment", _] | ["job", _, "deployment"] => lacks("StatusDescription"),
        ["allocation", _] => lacks("ClientDescription"),
        ["evaluation", _] => {
            let has_failed = matches!(answer["Status"].as_str(), Some("failed" | "canceled"));
            has_failed && lacks("StatusDescription") || is_unplaced(&answer)
        }
        ["job", _, "evaluations"] => answer
            .as_array()
            .is_some_and(|all| all.iter().any(is_unplaced)),
        // The values of the changed fields.
        ["job", _, "plan"] => answer["Diff"]["Type"] == "Edited" || is_unplaced(&answer),
        _ => false,
    }
}

/// Whether `answer` names a group that cannot be placed. The broker passes on no reason for it.
fn is_unplaced(answer: &Value) -> bool {
    answer["FailedTGAllocs"]
        .as_object()
        .is_some_and(|groups| !groups.is_empty())
}

#[cfg(test)]
mod tests {
    use super::is_partial;

    #[test]
    fn an_answer_is_partial_when_the_tool_would_show_what_it_lacks() {
        let unplaced = r#"{"Status":"complete","FailedTGAllocs":{"app":{"NodesFiltered":1}}}"#;
        let placed = r#"{"Status":"complete","FailedTGAllocs":{}}"#;
        for (target, body, partial) in [
            ("/v1/jobs", "", true),
            ("/v1/jobs", "[]", false),
            ("/v1/deployment/1?index=2", r#"{"Status":"failed"}"#, true),
            ("/v1/job/demo/deployment", r#"{"Status":"running"}"#, true),
            ("/v1/job/demo/deployment", "null", false),
            ("/v1/deployment/1", r#"{"StatusDescription":""}"#, false),
            ("/v1/evaluation/1", r#"{"Status":"complete"}"#, false),
            ("/v1/evaluation/1", r#"{"Status":"failed"}"#, true),
            ("/v1/evaluation/1", unplaced, true),
            ("/v1/evaluation/1", placed, false),
            ("/v1/evaluation/1/allocations", "[]", false),
            (
                "/v1/job/demo/evaluations",
                &format!("[{placed},{unplaced}]"),
                true,
            ),
            ("/v1/job/demo/evaluations", &format!("[{placed}]"), false),
            ("/v1/job/demo/plan", unplaced, true),
            ("/v1/job/demo/plan", r#"{"Diff":{"Type":"Edited"}}"#, true),
            ("/v1/job/demo/plan", r#"{"Diff":{"Type":"Added"}}"#, false),
            ("/v1/allocation/1", r#"{"ClientStatus":"failed"}"#, true),
        ] {
            let found = is_partial(target, body.as_bytes());
            assert_eq!(found, partial, "{target} {body}");
        }
    }
}
