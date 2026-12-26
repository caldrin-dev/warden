//! What the pages say of a rule for calls through `warden launch`.

use super::goal;
use super::operation_fixtures::{READ, pages_of_rule, view};
use crate::operation::nomad::Action;
use crate::operation::permission::{self, Permission};

/// The review of a new rule for `action`, that of a saved one and its card.
fn pages(action: Action, resource: Option<&str>, logs: bool) -> [String; 3] {
    let asked = view(&READ, goal("the reason"), false, None);
    let mut scope = asked.operation.as_ref().unwrap().rule_scope();
    let action = permission::Action::Nomad(action);
    scope.place = action.place(&asked.operation.as_ref().unwrap().op.scope().provider);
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

#[test]
fn a_rule_says_in_red_the_worst_that_its_calls_can_do() {
    const DEPLOY: &str = "The agent can change everything in this job: image, commands, mounts \
                          and privileges. It can also stop the job.";
    let deploy_with_log = format!("{DEPLOY} Its logs can contain secrets.");
    for (action, resource, logs, danger) in [
        (Action::DeployJob, Some("web"), false, DEPLOY),
        (Action::DeployJob, Some("web"), true, &deploy_with_log),
        (
            Action::PurgeJob,
            Some("web"),
            false,
            "The agent can stop this job and delete it from Nomad.",
        ),
        (
            Action::Exec,
            None,
            false,
            "The agent can run any command in any job of any namespace, read secrets and keep \
             access.",
        ),
        (
            Action::ReadLogs,
            None,
            false,
            "The agent can read the logs of any job of any namespace. Logs can contain secrets.",
        ),
        (
            Action::ChangeDeployment,
            None,
            false,
            "The agent can decide whether any deployment of any namespace goes on, and can mark \
             its allocations healthy or unhealthy.",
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
            "By repeating searches, the agent can find out any value stored in them, also \
             secrets that warden withholds.",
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
        assert!(page.contains("or set the health of any deployment"));
    }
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
