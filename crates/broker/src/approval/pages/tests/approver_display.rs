//! The text that an approver device shows of each kind of request, and that it says what the page
//! of the same request says.

use warden_broker_proto::approver::{DecidedWindow, DecisionScope};
use warden_broker_proto::github_permissions::{Permission, PermissionSet};
use warden_broker_proto::launch::Log;
use warden_broker_proto::{Access, Window};

use super::github_fixtures::{
    REPO, access, automatic_view, extras_view, github_view, multi_view, permissions_view,
    replaces_view, resolved, scoped,
};
use super::operation_fixtures::{DEPLOY, EXEC, READ, STOP, UNKNOWN, view as call_view};
use super::release_fixtures::{release_facts, release_view};
use super::set_page::ahead;
use super::signing_fixtures::{signing_destination, signing_request};
use super::{
    LinkHosts, NOW, agent, any_method_destination, api_destination, api_request, approve, goal,
    pending, ssh_destination, ssh_request,
};
use crate::approver::display::{NeedsPasskey, NoDisplay, display, rule_in_words};
use crate::policy::SshMode;
use crate::requests::automatic::{PermissionTerms, RuleTarget};
use crate::requests::{Destination, InstallationCheck, PendingView};

const WHY: &str = "Check the disks";

/// The last line of each text of a fixture.
const FINGERPRINT: &str =
    "fingerprint: exquisite-nautically-cakewalk-oscillator-angelfish (ab01-cd01-ef01)\n";

#[track_caller]
fn assert_text(view: &PendingView, expected: &str) {
    let shown = display(view).unwrap_or_else(|why| panic!("{why}"));
    let expected = format!("warden-display-v1\n{expected}{FINGERPRINT}");
    assert_eq!(shown.text, expected);
}

fn ssh(mode: SshMode) -> PendingView {
    let request = ssh_request(goal(WHY), Window::M15);
    pending(agent("build-agent"), request, ssh_destination(mode))
}

fn api(methods: &[&str]) -> PendingView {
    let request = api_request(goal(WHY), methods);
    pending(agent("build-agent"), request, api_destination())
}

fn signing() -> PendingView {
    let (request, destination) = (signing_request(), signing_destination());
    pending(agent("build-agent"), request, destination)
}

fn github(permissions: &str) -> PendingView {
    let permissions = PermissionSet::parse(permissions).unwrap();
    permissions_view(permissions, InstallationCheck::Holds)
}

fn log() -> Log {
    let (task, stream) = ("web".to_owned(), "stdout".to_owned());
    Log { task, stream }
}

#[test]
fn ssh_with_a_certificate() {
    let mut view = ssh(SshMode::Cert);
    view.request.session = Some("nightly checks".parse().unwrap());
    view.request.link = Some("https://ci.example.com/run/7".parse().unwrap());
    assert_text(
        &view,
        "title: build-agent asks to run commands on switch-01
access: ssh deploy@switch-01 (switch-01.lan:22)
can: Can modify: files and services
warning: Issued certificates stay valid until expiry. Open sessions can continue.
for: 15 min
reason (from the agent): Check the disks
session (from the agent): nightly checks
link (from the agent): https://ci.example.com/run/7
",
    );
}

#[test]
fn ssh_through_the_relay() {
    assert_text(
        &ssh(SshMode::Relay),
        "title: build-agent asks to run commands on switch-01
access: ssh deploy@switch-01 (switch-01.lan:22) via the warden relay
can: Can modify: files and services
for: 15 min
reason (from the agent): Check the disks
",
    );
}

#[test]
fn an_api_read() {
    assert_text(
        &api(&["GET"]),
        "title: build-agent asks to make API calls
access: use secret home-api for GET on https://api.example.com/v1/devices/ (header authorization)
can: Read-only
detail: value Bearer …, pinned CA: no
for: 1 h
reason (from the agent): Check the disks
",
    );
}

#[test]
fn an_api_write_with_a_method_of_the_agent() {
    let request = api_request(goal(WHY), &["GET", "POST", "PURGE"]);
    let view = pending(agent("build-agent"), request, any_method_destination());
    assert_text(
        &view,
        "title: build-agent asks to make API calls
access: use secret home-api for GET, POST, unknown method \"PURGE\" on https://api.example.com/v1/devices/ (header authorization)
can: Can modify: POST, unknown method \"PURGE\"
detail: value Bearer …, pinned CA: no
for: 1 h
reason (from the agent): Check the disks
",
    );
}

#[test]
fn commit_signing() {
    assert_text(
        &signing(),
        "title: build-agent asks to sign commits
access: Sign this agent's commits with key SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8
can: Signs without asking, until it ends or is revoked
detail: warden signs anything this agent commits during the grant, and records each one. A signature means warden signed the commit for this agent, not that you reviewed the change.
for: 30 days
reason (from the agent): Sign my commits on the warden repository
",
    );
}

#[test]
fn a_github_token() {
    let mut view = extras_view("checks:read,metadata:read");
    view.request.goal = goal(WHY);
    view.request.window = Window::D30;
    assert_text(
        &view,
        "title: build-agent asks to get GitHub tokens
access: GitHub tokens for example-owner/example-repo
can: Can push and merge on example-owner/example-repo
permissions: checks: read, contents: write, issues: write, metadata: read, pull_requests: write
beyond the default: checks: read
detail: Every session of build-agent gets what is beyond the default too, in each token that does not ask for less, such as for a plain git push.
detail: Mints tokens for GitHub App 123456, installation 7654321
detail: Once the grant is revoked or expires, it issues no new token. A token already issued cannot be recalled: it works until it expires, at most 1 hour after it was issued.
for: 30 days
reason (from the agent): Check the disks
",
    );
}

#[test]
fn a_permission_asked_ahead() {
    let view = ahead::replacing();
    let Destination::Permission(terms) = &view.destination else {
        panic!("not a permission")
    };
    let project = &terms.scope.project;
    assert_text(
        &view,
        &format!(
            "title: build-agent asks to send calls to cluster
access: Nomad permission on cluster · region global · repo example/service
can: build-agent can deploy any version of job (named below) in namespace default
warning: Can run any code, keep access, replace the broker or stop this job.
warning: Approving this replaces your rule for the same calls, which has the end date 2027-01-16 08:00:00 UTC. Calls that it approved and that have not finished end.
detail: Approval covers all such calls, whatever else they say. You cannot approve just one, as none is made yet.
detail: Sent to https://cluster.example:4646
detail: Project {project}
detail: Launcher policy version 0
for: 8 h
name (from the agent): web
reason (from the agent): Roll out the web fix tonight, with retries
"
        ),
    );
}

#[test]
fn a_call_that_only_reads() {
    let view = call_view(&READ, goal(WHY), false, None);
    let Access::Operation(call) = &view.request.access else {
        panic!("not a call")
    };
    let (project, returned) = (&call.project, READ.texts.disclosure);
    assert_text(
        &view,
        &format!(
            "title: build-agent asks to send one call to cluster
access: Nomad call on cluster · namespace build · region global · repo example/service
can: Read-only: list the jobs
the agent gets back: {returned}
detail: Sent to https://cluster.example:4646
detail: Project {project}
for: One call
call (from the agent): GET /v1/jobs?namespace=build
sends (from the agent): accept: application/json
sends (from the agent): Body:
reason (from the agent): Check the disks
"
        ),
    );
}

#[test]
fn a_deployment_from_a_whole_device() {
    let view = call_view(&DEPLOY, goal(WHY), true, Some(log()));
    let Access::Operation(call) = &view.request.access else {
        panic!("not a call")
    };
    let project = &call.project;
    let (returned, effects) = (DEPLOY.texts.disclosure, DEPLOY.texts.effects);
    assert_text(
        &view,
        &format!(
            "title: build-agent asks to make one deployment on cluster
access: Nomad deployment on cluster · namespace default · region global · repo example/service
can: deploy a version of job (named below)
warning: Can run any code, keep access, replace the broker or stop this job. The log can contain secrets.
warning: Any process on this device can ask for this. The project and the repository are what that process says.
then: PUT /v1/jobs
the agent gets back: {returned}
the agent gets back: Also one log of a task (named below), up to 1 MiB, from the first allocation that Nomad lists. That one may not have the task.
detail: Sent to https://cluster.example:4646
detail: Project {project}
for: One deployment, up to 5 minutes from approval
log (from the agent): stdout of web
job (from the agent): worker
call (from the agent): PUT /v1/job/worker/plan
effects (from the agent): {effects}
sends (from the agent): accept: */*
sends (from the agent): Body: {{\\\"Job\\\":{{\\\"ID\\\":\\\"worker\\\"}}}}
sends (from the agent): Registration PUT /v1/jobs
sends (from the agent): accept: */*
sends (from the agent): Body: {{\\\"Job\\\":{{\\\"ID\\\":\\\"worker\\\"}}}}
reason (from the agent): Check the disks
"
        ),
    );
}

/// The letters and digits of `text`, in lower case: pages and lines differ in the rest.
fn bare(text: &str) -> String {
    let kept = text.chars().filter(|c| c.is_alphanumeric());
    kept.flat_map(char::to_lowercase).collect()
}

/// What `page` says, without its markup.
fn said_on(page: &str) -> String {
    let texts = page.split('<').filter_map(|part| part.split_once('>'));
    let text: String = texts.map(|(_, text)| text).collect();
    bare(&text.replace("&quot;", "\"").replace("&amp;", "&"))
}

/// A name that the agent gave has its own line, so a sentence around one is not compared.
#[test]
fn the_page_says_the_same() {
    let long = ["GET", "POST", "DELETE"];
    for view in vec![
        ssh(SshMode::Cert),
        ssh(SshMode::Relay),
        api(&["GET"]),
        api(&long),
        signing(),
        github("contents:read"),
        github("contents:write"),
        extras_view("checks:read,metadata:read"),
        multi_view(),
        replaces_view(),
        automatic_view(Some("/home/agent/src")),
        call_view(&READ, goal(WHY), false, None),
        call_view(&EXEC, goal(WHY), true, None),
        call_view(&STOP, goal(WHY), false, None),
        call_view(&UNKNOWN, goal(WHY), false, None),
        call_view(&DEPLOY, goal(WHY), false, Some(log())),
        ahead::replacing(),
        ahead::read(),
    ] {
        let shown = display(&view).unwrap_or_else(|why| panic!("{why}"));
        let page = approve(&view, &LinkHosts::default(), NOW).into_string();
        let page = said_on(&page);
        let mut compared = 0;
        for line in shown.text.lines().skip(1) {
            let (label, value) = line.split_once(": ").unwrap();
            let is_own = matches!(label, "can" | "warning" | "detail" | "the agent gets back");
            if !is_own || value.contains("(named below)") {
                continue;
            }
            let value = value.strip_prefix("Read-only: ").unwrap_or(value);
            assert!(page.contains(&bare(value)), "{line}\n{page}");
            compared += 1;
        }
        assert!(compared > 0, "{}", shown.text);
    }
}

fn refusal(view: &PendingView) -> Option<NeedsPasskey> {
    match display(view) {
        Err(NoDisplay::NeedsPasskey(why)) => Some(why),
        _ => None,
    }
}

#[test]
fn what_only_the_passkey_approves_has_no_text() {
    let release = release_view(release_facts(None));
    assert_eq!(refusal(&release), Some(NeedsPasskey::Release));
    for sensitive in [
        "administration:write",
        "secrets:read",
        "issues:admin",
        "pull_requests:admin",
    ] {
        let why = refusal(&github(sensitive));
        assert_eq!(why, Some(NeedsPasskey::SensitiveGithub), "{sensitive}");
    }
    let mut unresolved = multi_view();
    unresolved.github = None;
    assert_eq!(display(&unresolved).err(), Some(NoDisplay::Inconsistent));
    let mut other = ssh(SshMode::Cert);
    other.destination = api_destination();
    assert_eq!(display(&other).err(), Some(NoDisplay::Inconsistent));
}

/// Approving would enable the rule again. One that only ran out was stopped by nobody.
#[test]
fn a_permission_that_would_enable_a_stopped_rule_has_no_text() {
    let mut view = ahead::replacing();
    let Destination::Permission(terms) = &view.destination else {
        panic!("not a permission")
    };
    let (scope, rule) = (terms.scope.clone(), terms.replaces.clone().unwrap());
    let mut with = |state: &str, end: Option<i64>| {
        let mut rule = rule.clone();
        rule.state = state.to_owned();
        rule.scope.expires_at = end;
        let terms = PermissionTerms::new(scope.clone(), Some(rule)).unwrap();
        view.destination = Destination::Permission(Box::new(terms));
        refusal(&view)
    };
    for end in [None, Some(NOW - 1), Some(NOW + 60)] {
        for stopped in ["paused", "needs_review"] {
            assert_eq!(with(stopped, end), Some(NeedsPasskey::StoppedRule));
        }
        assert_eq!(with("enabled", end), None);
    }
}

/// The name is the agent's, so it stands last, in quotes that it cannot close, and at most as long
/// as the longest name of a job.
#[test]
fn the_words_of_a_rule_quote_what_the_agent_named_at_the_end() {
    let view = ahead::replacing();
    let Destination::Permission(terms) = &view.destination else {
        panic!("not a permission")
    };
    let mut rule = terms.replaces.clone().unwrap().scope;
    rule.expires_at = None;
    let mut words = |name: &str| {
        if let RuleTarget::Operation(operation) = &mut rule.target {
            operation.permission.resource = Some(name.to_owned());
        }
        rule_in_words(&rule)
    };
    let said = "build-agent can deploy any version of job (named at the end) in namespace \
                default on cluster, with no end date. Name from the agent: ";
    let long = "j".repeat(129);
    for (name, shown) in [
        ("web", "\"web\"".to_owned()),
        (
            "x\".If_this_was_you\\",
            r#""x\u{22}.If_this_was_you\u{5c}""#.to_owned(),
        ),
        (&long, format!("\"{}…\"", "j".repeat(128))),
    ] {
        assert_eq!(words(name), format!("{said}{shown}"));
    }
}

/// The limit counts the bytes after escaping, and nothing is cut to fit.
#[test]
fn a_text_has_at_most_16_kib() {
    let with = |filler: usize| {
        let access = access(&[REPO], None);
        let mut github = resolved(vec![scoped(1001, REPO, None)]);
        github.permissions.full = PermissionSet::parse("contents:read").unwrap();
        let mut view = github_view(access, Some(github));
        if let Destination::GithubToken(policy) = &mut view.destination {
            policy.app_id = "7".repeat(filler);
        }
        view
    };
    let shortest = display(&with(0)).ok().unwrap().text.len();
    let room = 16 * 1024 - shortest;
    assert_eq!(display(&with(room)).ok().unwrap().text.len(), 16 * 1024);
    assert_eq!(refusal(&with(room + 1)), Some(NeedsPasskey::TooLong));
}

#[test]
fn the_windows_are_the_asked_one_and_the_usual_shorter_ones() {
    let offered = |view: &PendingView| {
        let shown = display(view).ok().unwrap();
        assert_eq!(shown.scopes, [DecisionScope::Once]);
        let windows: Vec<String> = shown.windows.iter().map(ToString::to_string).collect();
        windows.join(",")
    };
    for (asked, expected) in [
        ("1m", "1m"),
        ("15m", "15m"),
        ("2h30m", "15m,1h,2h30m"),
        ("1d", "15m,1h,4h,1d"),
        ("30d", "15m,1h,4h,1d,30d"),
    ] {
        let mut view = ssh(SshMode::Cert);
        view.request.window = asked.parse().unwrap();
        assert_eq!(offered(&view), expected);
    }
    let mut capped = api(&["GET"]);
    capped.request.window = Window::D7;
    if let Destination::Api(policy) = &mut capped.destination {
        policy.provider_max = Some(Window::H1);
    }
    assert_eq!(offered(&capped), "15m,1h");
    let text = display(&capped).ok().unwrap().text;
    assert!(
        text.contains("\nfor: 7 days, of which at most 1 h\n"),
        "{text}"
    );
    let call = display(&call_view(&READ, goal(WHY), false, None));
    assert_eq!(call.ok().unwrap().windows, [DecidedWindow::None]);
}

/// Of what the owner had left out of a grant that approving ends.
#[test]
fn what_you_had_left_out_is_told_when_it_is_asked_again() {
    let mut view = replaces_view();
    let github = view.github.as_mut().unwrap();
    let left_out: Permission = "issues:write".parse().unwrap();
    github.replaces.truncate(1);
    github.replaces[0].left_out = vec![left_out.clone()];
    github.replaces[0].left_out_repositories = vec![super::github_fixtures::name(REPO)];
    let said = format!("\ndetail: You had left out of it: {REPO}; issues: write\n");
    let text = display(&view).ok().unwrap().text;
    assert!(text.contains(&said), "{text}");
    view.github.as_mut().unwrap().permissions.left_out_before = vec![left_out];
    let text = display(&view).ok().unwrap().text;
    assert!(!text.contains("issues: write\ndetail"), "{text}");
}
