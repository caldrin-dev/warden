//! The pages of calls to AWS, one of each kind that looks different, and what they say.

use std::sync::Arc;

use maud::Html;
use serde_json::json;
use warden_broker_proto::operation::{Operation, OperationAccess, Provider, Transport};
use warden_broker_proto::{Access, Window};

use super::super::{approve, history, pending as pending_page};
use super::operation_fixtures::{
    ANSWERED, READ as NOMAD, SEED_TIME, access, active, pages_of_rule, past, seed_scope, view,
    waiting,
};
use super::operation_words::lists;
use super::{LinkHosts, NOW, agent, fingerprint, goal};
use crate::api::launch::{Extent, Review, Texts};
use crate::approver::display::{display, rule_in_words};
use crate::notify::doorbell;
use crate::operation::aws::tests::{Call, call, ec2, json as json_call, lambda, target_with};
use crate::operation::permission::{Action, summary};
use crate::requests::automatic::{RuleTarget, page_fixture};
use crate::requests::{ActiveOperations, Destination, OperationState, PendingView};
use zeroize::Zeroizing;

const WHY: &str = "Find out why the nightly build stopped";

fn read() -> Call {
    ec2(
        "Action=DescribeInstances&Version=2016-11-15&Filter.1.Name=tag%3Ateam&Filter.1.Value.1=build",
    )
}

fn stop() -> Call {
    ec2("Action=StopInstances&Version=2016-11-15&InstanceId.1=i-0123456789abcdef0")
}

fn terminate() -> Call {
    ec2("Action=TerminateInstances&Version=2016-11-15&InstanceId.1=i-0123456789abcdef0")
}

/// It is in the groups of permissions, secrets and code, and changes something.
fn start_build() -> Call {
    json_call("codebuild", "CodeBuild_20161006.StartBuild")
        .body(r#"{"projectName":"nightly","buildspecOverride":"version: 0.2"}"#)
}

/// The longest name that a call without one has.
fn unknown() -> Call {
    let start = "/2015-03-31/unlisted/";
    let end = "?a-setting-that-decides=1&another=2";
    let path: String = "nightly-build/".chars().cycle().take(950).collect();
    lambda("DELETE", &format!("{start}{path}{end}"))
}

fn create_stack() -> Call {
    let host = "cloudformation.eu-west-1.amazonaws.com";
    call("POST", host, "/", ("cloudformation", "eu-west-1"))
        .with("content-type", "application/x-www-form-urlencoded")
        .body("Action=CreateStack&StackName=nightly&TemplateBody=%7B%22Resources%22%3A%7B%7D%7D")
}

/// What the approval page of `call` shows, at the target `build`, which sends `CreateStack` with
/// the whole role.
fn asked(call: &Call) -> PendingView {
    let found = call.at_target(&target_with("cloudformation:CreateStack"));
    let found = found.unwrap_or_else(|why| panic!("{why}"));
    let mut scope = seed_scope();
    scope.target = Some("build".parse().unwrap());
    scope.provider = Some(found.provider.clone());
    scope.authority = found.authority.clone();
    scope.output = found.output.clone();
    let op = call.read(|request| Operation::bind(&scope, request, SEED_TIME));
    let op = op.unwrap();
    let [path, line, details] = call.shown();
    let access = OperationAccess {
        provider: found.provider,
        target: "build".parse().unwrap(),
        repository: scope.repository.clone(),
        project: scope.project.clone(),
        transport: Transport::Http,
        method: line.split(' ').next().unwrap().to_owned(),
        path,
        action: found.permission.action.stored(),
        job: None,
        digest: op.digest(),
        generation: scope.generation.clone(),
        deployment: false,
        logs: false,
    };
    let texts = Texts {
        line: "",
        job: None,
        details: "",
        effects: "",
        disclosure: found.disclosure,
    };
    let who = (agent("build-agent"), goal(WHY), false);
    let digest = op.digest();
    let mut review = Review::fixture(op, found.permission, who, &texts, Extent::Call);
    review.line = line;
    review.effects = found.effects;
    review.details = Zeroizing::new(details);
    let mut view = view(&NOMAD, goal(WHY), false, None);
    view.fingerprint = fingerprint(1);
    view.request.access = Access::Operation(Box::new(access));
    view.request.window = Window::M15;
    view.destination = Destination::Operation(digest);
    view.operation = Some(Arc::new(review));
    view
}

fn page(call: &Call) -> Html {
    approve(&asked(call), &LinkHosts::default(), NOW)
}

fn stored(call: &Call) -> OperationAccess {
    match asked(call).request.access {
        Access::Operation(stored) => *stored,
        other => panic!("{other:?}"),
    }
}

fn rules(call: &Call) -> [Html; 3] {
    let asked = asked(call);
    let scope = asked.operation.as_ref().unwrap().rule_scope().unwrap();
    pages_of_rule(&asked, scope)
}

/// The approval pages, and the lists with a call of each.
pub(super) fn pages() -> Vec<(&'static str, Html)> {
    let hosts = LinkHosts::default();
    let calls = [
        read(),
        stop(),
        terminate(),
        start_build(),
        unknown(),
        create_stack(),
    ];
    let kept: Vec<_> = calls.iter().map(stored).collect();
    let waits: Vec<_> = (50..)
        .zip(&kept)
        .map(|(n, call)| waiting(n, call.clone(), WHY))
        .collect();
    let approved = (60..).zip(&kept);
    let approved = ActiveOperations {
        readable: approved
            .map(|(n, call)| active(n, call.clone(), WHY, OperationState::Ready))
            .collect(),
        unreadable: Vec::new(),
        passes: Vec::new(),
    };
    let over: Vec<_> = kept
        .iter()
        .map(|call| past(call.clone(), WHY, "approved", Some(ANSWERED)))
        .collect();
    let [read, stop, terminate, build, unknown, stack] = calls;
    vec![
        ("approve-aws-read", page(&read)),
        ("approve-aws-change", page(&stop)),
        ("approve-aws-delete", page(&terminate)),
        ("approve-aws-secret-and-code", page(&build)),
        ("approve-aws-unknown", page(&unknown)),
        ("approve-aws-whole-role", page(&stack)),
        ("pending-aws", pending_page(&waits, &hosts, NOW)),
        ("grants-aws", access(&approved, 4, NOW)),
        ("history-aws", history(&over, &hosts)),
    ]
}

/// The review of a rule for some of them.
pub(super) fn rule_pages() -> Vec<(&'static str, Html)> {
    let [change, _, change_saved] = rules(&stop());
    let [read, ..] = rules(&read());
    let [delete, ..] = rules(&terminate());
    let [build, ..] = rules(&start_build());
    let [unknown, _, unknown_saved] = rules(&unknown());
    let [whole, ..] = rules(&create_stack());
    vec![
        ("operation-rule-aws-change", change),
        ("operation-rule-aws-change-saved", change_saved),
        ("operation-rule-aws-read", read),
        ("operation-rule-aws-delete", delete),
        ("operation-rule-aws-secret-and-code", build),
        ("operation-rule-aws-unknown", unknown),
        ("operation-rule-aws-unknown-saved", unknown_saved),
        ("operation-rule-aws-whole-role", whole),
    ]
}

/// What a reader sees of `html`.
fn text(html: &str) -> String {
    let mut text = String::new();
    let mut is_tag = false;
    for c in html.chars() {
        match c {
            '<' => is_tag = true,
            '>' => is_tag = false,
            _ if !is_tag => text.push(c),
            _ => {}
        }
    }
    text
}

const PLACE: &str = "AWS account 123456789012 · role warden-build · region eu-west-1";

#[test]
fn a_page_says_what_the_call_is_where_it_goes_and_what_it_sends() {
    let html = page(&stop()).into_string();
    let page = text(&html);
    let mut rest = page.as_str();
    for said in [
        "It changes something in the account.",
        "Call ec2:StopInstances",
        PLACE,
        "POST /",
        "Action=StopInstances&amp;Version=2016-11-15&amp;InstanceId.1=i-0123456789abcdef0",
        WHY,
        "The credential for this call allows only: ec2:StopInstances.",
        "The agent gets back",
        "may include private data or a new credential",
        "One call",
        "x-www-form-urlencoded",
    ] {
        let (_, after) = rest
            .split_once(said)
            .unwrap_or_else(|| panic!("{said} is missing or out of order: {page}"));
        rest = after;
    }
    assert!(html.contains(r#"class="badge modify""#), "{html}");
    assert!(!html.contains("danger-note"), "{html}");
    // The decision never covers a part of it.
    assert!(html.contains("unpinned"), "{html}");
}

/// Neither AWS's marks nor the curated list is complete.
#[test]
fn a_read_is_never_said_to_be_harmless() {
    let kept = stored(&read());
    let approval = page(&read()).into_string();
    let rules = rules(&read()).map(|page| ("rule", page.into_string()));
    let pages = lists(&kept).into_iter().chain(rules);
    for (name, page) in pages.chain([("approve", approval)]) {
        let said = "It reads data from the account and returns it to the session.";
        assert!(page.contains(said), "{name}: {page}");
        for harmless in ["Read-only", "badge readonly", "badge modify", "danger-note"] {
            assert!(!page.contains(harmless), "{harmless} {name}: {page}");
        }
    }
}

/// Every page has every warning of a call in several groups, and its place.
#[test]
fn every_page_says_the_same_of_a_call_to_aws() {
    for call in [
        read(),
        stop(),
        terminate(),
        start_build(),
        unknown(),
        create_stack(),
    ] {
        let kept = stored(&call);
        let action = Action::of(&kept);
        let warnings = action.warnings(&action.place(&kept.provider));
        let approval = ("approve", page(&call).into_string());
        for (name, page) in lists(&kept).into_iter().chain([approval]) {
            let shown = text(&page);
            assert!(shown.contains(PLACE), "{name}: {page}");
            for warning in &warnings {
                assert!(shown.contains(&*warning.text), "{name}: {page}");
            }
        }
        for page in rules(&call) {
            let page = text(&page.into_string());
            let place =
                "On build · AWS account 123456789012 · role warden-build · region eu-west-1";
            assert!(page.contains(place), "{page}");
            for warning in &warnings {
                assert!(page.contains(&*warning.text), "{page}");
            }
        }
    }
}

#[test]
fn a_whole_role_call_says_so_first_and_in_red() {
    for (call, why) in [
        (unknown(), "warden does not know this operation"),
        (
            create_stack(),
            "the target lists this operation in whole_role",
        ),
    ] {
        let [review, ..] = rules(&call);
        for page in [page(&call), review] {
            let page = page.into_string();
            let (_, note) = page.split_once("danger-note").expect("a red note");
            let said = format!("AWS limits this call only by the role warden-build: {why}.");
            assert!(text(note).contains(&said), "{page}");
            let first = note.find("<strong>").map(|at| &note[at..]).unwrap();
            let first = first.split_once("</strong>").unwrap().0;
            assert!(text(first).ends_with(&said), "{page}");
            assert!(!page.contains("allows only"), "{page}");
        }
    }
}

#[test]
fn a_rule_page_says_what_the_rule_covers() {
    let forms = "The rule covers every such call, whatever else it says, in any version of the \
                 API. Warden asks you again if the credential for it would allow other actions than \
                 these.";
    for page in rules(&stop()) {
        let page = text(&page.into_string());
        for said in [
            "build-agent can make any ec2:StopInstances call in eu-west-1, on anything the role \
             warden-build can reach",
            "The credential for this call allows only: ec2:StopInstances.",
            forms,
        ] {
            assert!(page.contains(said), "{said}: {page}");
        }
    }
    let [build, ..] = rules(&start_build());
    let build = text(&build.into_string());
    assert!(
        build.contains("whatever else it says. Warden asks"),
        "{build}"
    );
    let [stack, ..] = rules(&create_stack());
    let stack = text(&stack.into_string());
    let whole = "Warden asks you again if warden no longer sends it with the whole role for this \
                 reason.";
    assert!(stack.contains(whole), "{stack}");
}

/// The agent chooses the name of a call that warden does not know.
#[test]
fn a_long_name_is_whole_where_it_is_decided_and_short_in_a_list() {
    let kept = stored(&unknown());
    let Action::Aws(operation) = Action::of(&kept) else {
        panic!("a call to AWS")
    };
    let name = operation.name().replace('&', "&amp;");
    let whole = format!("<bdi>{name}</bdi>");
    let approval = page(&unknown()).into_string();
    // It pushes neither the warning nor the place off the screen.
    let role = "role <bdi>warden-build</bdi>";
    assert!(approval.find(role).unwrap() < approval.find(&whole).unwrap());
    let length = operation.name().len() + kept.method.len() + 1 + kept.path.len();
    let query = "?a-setting-that-decides=1&another=2".len();
    let said = format!("This call has {} characters.", length + query);
    let at = approval
        .find(&said)
        .unwrap_or_else(|| panic!("{said}: {approval}"));
    assert!(at < approval.find(&whole).unwrap(), "{approval}");
    for page in rules(&unknown()) {
        let page = page.into_string();
        let line = page
            .find(&format!("make any {whole} call"))
            .expect("a rule");
        assert!(page.find("danger-note").unwrap() < line, "{page}");
        assert!(page.find(role).unwrap() < line, "{page}");
    }
    for (name, page) in lists(&kept) {
        assert!(page.contains("The details have all of it."), "{name}");
        assert!(page.contains("Whole operation"), "{name}: {page}");
    }
    let line = summary(&kept);
    assert!(line.len() < 450, "{line}");
}

#[test]
fn what_a_call_sends_is_escaped() {
    let hostile = r#"{"projectName":"<script>alert(1)</script>"}"#;
    let page = page(&start_build().body(hostile)).into_string();
    assert!(!page.contains("<script>alert"), "{page}");
    // In the page and in its details.
    assert_eq!(page.matches("&lt;script&gt;alert(1)").count(), 2, "{page}");
}

#[test]
fn a_long_body_is_shortened_and_the_details_have_all_of_it() {
    let sent = |filler: usize| {
        page(&stop().body(&format!(
            "Action=StopInstances&InstanceId.1={}",
            "x".repeat(filler)
        )))
        .into_string()
    };
    let shortened = "This body is shortened. Technical details have all of it.";
    assert!(!sent(100).contains(shortened));
    let page = sent(2000);
    assert!(page.contains(shortened), "{page}");
    assert_eq!(page.matches(&"x".repeat(2000)).count(), 1, "{page}");
}

#[test]
fn the_notification_names_the_operation_and_its_place() {
    let request = asked(&stop()).request;
    let line = summary(&stored(&stop()));
    let url = "https://warden.example.ts.net/approve/x".parse();
    let rung = doorbell(&agent("build-agent"), &line, &request, url.unwrap());
    assert_eq!(
        rung.title,
        "warden: build-agent wants AWS call on build to call ec2:StopInstances as role \
         warden-build of account 123456789012 in eu-west-1: POST /"
    );
}

/// What the new rule is told as, on a phone.
fn told(call: &Call) -> String {
    let asked = asked(call);
    let scope = asked.operation.as_ref().unwrap().rule_scope().unwrap();
    let (mut rule, _) = page_fixture();
    rule.scope.target = RuleTarget::Operation(Box::new(scope));
    rule.scope.expires_at = None;
    rule_in_words(&rule.scope)
}

#[test]
fn a_new_rule_is_told_with_its_place_and_an_unknown_name_as_the_agents() {
    assert_eq!(
        told(&stop()),
        "build-agent can make any ec2:StopInstances call in eu-west-1, on anything the role \
         warden-build can reach in AWS account 123456789012 on build, with no end date"
    );
    assert_eq!(
        told(&lambda("PUT", "/2015-03-31/unlisted?acl")),
        "build-agent can make any (named at the end) call in eu-west-1, on anything the role \
         warden-build can reach in AWS account 123456789012 on build, with no end date. Name from \
         the agent: \"lambda PUT /2015-03-31/unlisted?acl\""
    );
}

#[test]
fn an_approver_device_shows_every_warning_and_quotes_an_unknown_name() {
    let shown = display(&asked(&start_build())).unwrap().text;
    for line in [
        "access: AWS call on build · AWS account 123456789012 · role warden-build · region \
         eu-west-1 · repo ",
        "can: call codebuild:StartBuild\n",
        "warning: It can give access that lives outside warden and that warden cannot end.\n",
        "warning: Its answer includes environment variables, which can hold secrets.\n",
        "warning: It runs a build, whose commands the call can set.\n",
        "warning: It changes something in the account.\n",
        "detail: The credential for this call allows only: codebuild:StartBuild, iam:PassRole.",
        "sends (from the agent): Body: ",
    ] {
        assert_eq!(shown.matches(line).count(), 1, "{line}: {shown}");
    }
    let read = display(&asked(&read())).unwrap().text;
    let said = "\ndetail: It reads data from the account and returns it to the session.\n";
    assert!(read.contains(said), "{read}");
    assert!(!read.contains("Read-only"), "{read}");
    let unknown = display(&asked(&lambda("PUT", "/2015-03-31/unlisted?acl")));
    let unknown = unknown.unwrap().text;
    for line in [
        "can: call an operation (named below)\n",
        "operation (from the agent): lambda PUT /2015-03-31/unlisted?acl\n",
    ] {
        assert!(unknown.contains(line), "{line}: {unknown}");
    }
}

/// Such a call is not taken for one that only reads or that has a narrow credential.
#[test]
fn a_stored_call_to_aws_that_cannot_be_read_has_the_strongest_warning() {
    for damaged in [
        json!(null),
        json!({"aws": {"service": "ec2", "operation": "DescribeInstances"}}),
        json!({"aws": {"service": "ec2", "operation": "DescribeInstances",
            "limit": {"actions": ["ec2:DescribeInstances"]}, "more": 1}}),
    ] {
        let mut kept = stored(&read());
        assert!(matches!(kept.provider, Provider::Aws { .. }));
        kept.action = damaged;
        for (name, page) in lists(&kept) {
            let said = "AWS limits this call only by the role warden-build";
            assert!(page.contains(said), "{name}: {page}");
            assert!(!page.contains("allows only"), "{name}: {page}");
        }
    }
}
