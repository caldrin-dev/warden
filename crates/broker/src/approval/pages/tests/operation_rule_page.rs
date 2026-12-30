//! What the pages say of a rule for calls through `warden launch`.

use super::goal;
use super::operation_fixtures::{READ, pages_of_rule, view};
use crate::operation::nomad::Action;
use crate::operation::permission::{self, Permission};

/// The review of a new rule for `action`, that of a saved one and its card.
fn pages(action: Action, resource: Option<&str>, logs: bool) -> [String; 3] {
    let asked = view(&READ, goal("the reason"), false, None);
    let mut scope = asked.operation.as_ref().unwrap().rule_scope().unwrap();
    let action = permission::Action::Nomad(action);
    let op = &asked.operation.as_ref().unwrap().op;
    scope.place = action.place(op.scope().on_target().unwrap().1);
    scope.permission = Permission {
        action,
        resource: resource.map(str::to_owned),
    };
    scope.logs = logs;
    pages_of_rule(&asked, scope).map(maud::Html::into_string)
}

/// What `page` warns of in red.
fn warned(page: &str) -> Option<&str> {
    let (_, note) = page.split_once(r#"<p class="danger-note"><strong>"#)?;
    let (red, _) = note.split_once("</strong>")?;
    let (_, text) = red.split_once("<span>")?;
    text.strip_suffix("</span>")
}

/// The agent chooses the path of a call that warden does not know.
#[test]
fn the_warning_comes_before_a_long_path() {
    for (length, first) in [(100, false), (1000, true)] {
        let action = Action::Unclassified {
            method: "GET".to_owned(),
            path: format!("/v1/{}", "a".repeat(length)),
        };
        for page in pages(action, None, false) {
            let red = page.find("danger-note").expect("a warning");
            let path = page.find("/v1/aaa").expect("a path");
            assert_eq!(red < path, first, "{length}: {page}");
        }
    }
}

#[test]
fn a_rule_says_in_red_the_worst_that_its_calls_can_do() {
    const DEPLOY: &str = "Can run any code, keep access, replace the broker or stop this job.";
    let deploy_with_log = format!("{DEPLOY} The log can contain secrets.");
    for (action, resource, logs, danger) in [
        (Action::DeployJob, Some("web"), false, DEPLOY),
        (Action::DeployJob, Some("web"), true, &deploy_with_log),
        (
            Action::PurgeJob,
            Some("web"),
            false,
            "Stops this job, whatever its version is by then, and deletes it for good.",
        ),
        (
            Action::Exec,
            None,
            false,
            "Can run code in a task, read its secrets and keep access.",
        ),
        (
            Action::ReadLogs,
            None,
            false,
            "Returns logs, which can contain secrets.",
        ),
        (
            Action::ChangeDeployment,
            None,
            false,
            "Can end a deployment, let it go on, or roll its job back.",
        ),
        (
            Action::WriteVariable,
            Some("app/web"),
            false,
            "Jobs that read this variable get what the agent writes.",
        ),
        (
            Action::SearchJobs,
            None,
            false,
            "Repeated searches can find out any stored value, also secrets that warden withholds.",
        ),
    ] {
        for page in pages(action.clone(), resource, logs) {
            assert_eq!(warned(&page), Some(danger), "{action:?}: {page}");
            assert!(!page.contains("Read-only"), "{action:?}: {page}");
        }
    }
}

#[test]
fn a_rule_that_only_reads_says_so() {
    for (action, resource) in [
        (Action::ListJobs, None),
        (Action::ReadJob, Some("web")),
        (Action::ReadNodes, None),
        (Action::ReadAllocation, None),
        (Action::ReadVariable, Some("app/web")),
    ] {
        for page in pages(action.clone(), resource, false) {
            assert_eq!(warned(&page), None, "{action:?}: {page}");
            assert!(page.contains("Read-only"), "{action:?}: {page}");
        }
    }
}

#[test]
fn a_rule_for_deployments_says_that_it_can_set_their_health() {
    for page in pages(Action::ChangeDeployment, None, false) {
        assert!(page.contains("pause, resume, fail, unblock or set the health of any deployment"));
    }
}

/// Pages name moments in UTC. The field takes the time of the owner's device, and says so.
#[test]
fn the_end_date_of_a_rule_is_asked_in_local_time() {
    // The page with the cards, which has the form for a new rule.
    let [.., listed] = pages(Action::DeployJob, Some("web"), false);
    let label = "for=\"rule-end\">End date, in your local time (optional)</label>";
    assert!(listed.contains(label), "{listed}");
}

/// A call is approved once, so a rule for calls has no longest approval.
#[test]
fn a_rule_for_calls_has_no_longest_approval() {
    let [review, edited, card] = pages(Action::DeployJob, Some("web"), false);
    for page in [review, edited] {
        for cap in ["rule-cap", "Longest approval", " each time"] {
            assert!(!page.contains(cap), "{cap}: {page}");
        }
    }
    // The page with the card also has the form for a GitHub rule, which has a duration.
    assert!(!card.contains(" each time ·"), "{card}");
}
