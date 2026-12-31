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
use crate::operation::aws::tests::{
    Call, call, ec2, json as json_call, lambda, target_in, target_with,
};
use crate::operation::permission::{Action, summary};
use crate::requests::automatic::{RuleTarget, page_fixture};
use crate::requests::{ActiveOperations, Destination, OperationState, PendingView};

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

/// A form with `body` to `host`, signed for `scope`.
fn form(host: &str, scope: (&str, &str), body: &str) -> Call {
    call("POST", host, "/", scope)
        .with("content-type", "application/x-www-form-urlencoded")
        .body(body)
}

fn create_stack() -> Call {
    form(
        "cloudformation.eu-west-1.amazonaws.com",
        ("cloudformation", "eu-west-1"),
        "Action=CreateStack&StackName=nightly&TemplateBody=%7B%22Resources%22%3A%7B%7D%7D",
    )
}

/// AWS takes it without a signature.
fn assume_role() -> Call {
    form(
        "sts.eu-west-1.amazonaws.com",
        ("sts", "eu-west-1"),
        "Action=AssumeRoleWithWebIdentity&Version=2011-06-15&RoleSessionName=nightly&\
         RoleArn=arn%3Aaws%3Aiam%3A%3A210987654321%3Arole%2Fother&WebIdentityToken=example",
    )
}

/// Its service has one host for every region.
fn create_user() -> Call {
    form(
        "iam.amazonaws.com",
        ("iam", "us-east-1"),
        "Action=CreateUser&Version=2010-05-08&UserName=nightly",
    )
}

/// Its policy is longer than what a page shows of a body, by `filler` characters and some.
fn put_policy(filler: usize) -> Call {
    let policy = "%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22s3%3AGetObject%22%2C\
                  %22Resource%22%3A%22arn%3Aaws%3As3%3A%3A%3Anightly-build%2F";
    let body = format!(
        "Action=PutUserPolicy&Version=2010-05-08&UserName=nightly&PolicyName=read&\
         PolicyDocument={policy}{}%22%7D",
        "logs-".repeat(filler / 5)
    );
    form("iam.amazonaws.com", ("iam", "us-east-1"), &body)
}

/// Its body is no text, and a header decides whether it waits.
fn invoke() -> Call {
    lambda("POST", "/2015-03-31/functions/nightly/invocations")
        .with("content-type", "application/json")
        .with("content-encoding", "gzip")
        .with("x-amz-invocation-type", "Event")
        .bytes(b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff")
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
    let shown = call.shown(&found.permission.action);
    let (method, uri) = shown.line.split_once(' ').unwrap();
    let access = OperationAccess {
        provider: found.provider,
        target: "build".parse().unwrap(),
        repository: scope.repository.clone(),
        project: scope.project.clone(),
        transport: Transport::Http,
        method: method.to_owned(),
        path: uri.split('?').next().unwrap().to_owned(),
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
    review.line = shown.line;
    review.effects = found.effects;
    review.details = shown.details;
    review.sent = shown.sent;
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
        ("approve-aws-unsigned", page(&assume_role())),
        ("approve-aws-global", page(&create_user())),
        ("approve-aws-cut-body", page(&put_policy(2000))),
        ("approve-aws-binary-body", page(&invoke())),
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
    let [unsigned, ..] = rules(&assume_role());
    let [global, ..] = rules(&create_user());
    vec![
        ("operation-rule-aws-unsigned", unsigned),
        ("operation-rule-aws-global", global),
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
        "Body (from the agent)",
        "Action = StopInstances\nVersion = 2016-11-15\nInstanceId.1 = i-0123456789abcdef0",
        WHY,
        "The credential for this call allows only: ec2:StopInstances.",
        "The agent gets back",
        "may include private data or a new credential",
        "One call",
        "x-www-form-urlencoded",
        "Body: Action=StopInstances&amp;Version=2016-11-15&amp;InstanceId.1=i-0123456789abcdef0",
    ] {
        let (_, after) = rest
            .split_once(said)
            .unwrap_or_else(|| panic!("{said} is missing or out of order: {page}"));
        rest = after;
    }
    assert!(html.contains(r#"class="badge modify""#), "{html}");
    assert!(!html.contains("danger-note"), "{html}");
    // All of it is in view.
    assert!(!html.contains("Scroll to read"), "{html}");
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

const EVERYWHERE: &str = "AWS account 123456789012 · role warden-build · every region";

/// Every page has every warning of a call, the worst first, the red ones in red, and its place.
#[test]
fn every_page_says_the_same_of_a_call_to_aws() {
    let access = "It can give access that lives outside warden and that warden cannot end.";
    let changes = "It changes something in the account.";
    let unsigned = "AWS takes this call without a credential. Neither the role warden-build nor \
                    warden limits it: what it does depends only on what it sends.";
    // The red warnings, and the one that is not red if there is one.
    let cases: [(Call, &str, &[&str], Option<&str>); 6] = [
        (stop(), PLACE, &[], Some(changes)),
        (
            terminate(),
            PLACE,
            &["It deletes something in the account."],
            None,
        ),
        (
            start_build(),
            PLACE,
            &[
                access,
                "Its answer includes environment variables, which can hold secrets.",
                "It runs a build, whose commands the call can set.",
            ],
            Some(changes),
        ),
        (
            unknown(),
            PLACE,
            &[
                "AWS limits this call only by the role warden-build: warden does not know this \
                 operation.",
                "It deletes something in the account.",
            ],
            None,
        ),
        (
            assume_role(),
            PLACE,
            &[
                unsigned,
                access,
                "It returns credentials for a role or an account.",
            ],
            Some("It can change something in the account."),
        ),
        (create_user(), EVERYWHERE, &[access], Some(changes)),
    ];
    for (call, place, red, change) in cases {
        let kept = stored(&call);
        let approval = [("approve", page(&call))];
        let rule = rules(&call).map(|page| ("rule", page));
        let pages = approval.into_iter().chain(rule);
        let pages = pages.map(|(name, page)| (name, page.into_string()));
        for (name, page) in pages.chain(lists(&kept)) {
            assert!(text(&page).contains(place), "{name}: {page}");
            let mut rest = page.as_str();
            for said in red.iter().copied().chain(change) {
                let (before, after) = rest
                    .split_once(said)
                    .unwrap_or_else(|| panic!("{name}: {said} is missing or late: {page}"));
                rest = after;
                // Nothing is red in History, where nothing is decided.
                if name == "history" {
                    continue;
                }
                let is_change = change == Some(said);
                let opened = before.rfind(r#"class="danger-note""#);
                let badge = before.rfind(r#"class="badge modify""#);
                assert_eq!(badge > opened, is_change, "{name}: {said}: {page}");
            }
        }
    }
}

/// Where the role limits nothing, no page says that the call is on what the role can reach.
#[test]
fn a_rule_for_a_call_that_needs_no_signature_names_no_limit() {
    let first = "build-agent can make any sts:AssumeRoleWithWebIdentity call in eu-west-1, which \
                 AWS takes without a credential, so that neither the role warden-build nor warden \
                 limits it";
    let again = "Warden asks you again if what it knows of this operation changes, or if the kinds \
                 of warning for it change.";
    for page in rules(&assume_role()) {
        let page = text(&page.into_string());
        assert!(page.contains(first) && page.contains(again), "{page}");
        assert!(!page.contains("can reach"), "{page}");
        assert!(!page.contains("only by the role"), "{page}");
    }
    let said = told(&assume_role());
    assert_eq!(said, format!("{first}, on build, with no end date"));
}

/// The region of a global service is only the one that its calls are signed for.
#[test]
fn nothing_names_a_region_as_the_limit_of_a_global_service() {
    let first = "build-agent can make any iam:CreateUser call, in the whole account, on anything \
                 the role warden-build can reach";
    for page in rules(&create_user()) {
        let page = text(&page.into_string());
        assert!(page.contains(first), "{page}");
        assert!(page.contains(&format!("On build · {EVERYWHERE}")), "{page}");
        assert!(!page.contains("us-east-1"), "{page}");
    }
    assert!(told(&create_user()).starts_with(first));
    assert!(summary(&stored(&create_user())).contains("in every region: POST /"));
    let shown = display(&asked(&create_user())).unwrap().text;
    assert!(shown.contains(EVERYWHERE), "{shown}");
    // It has a host without a region too, and regions.
    let s3 = call(
        "GET",
        "s3.amazonaws.com",
        "/bucket?location",
        ("s3", "us-east-1"),
    );
    let found = s3.at_target(&target_in("us-east-1", "")).ok().unwrap();
    let mut kept = stored(&read());
    kept.action = found.permission.action.stored();
    kept.provider = found.provider;
    for (name, page) in lists(&kept) {
        assert!(text(&page).contains("region us-east-1"), "{name}: {page}");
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
    let forms = "The rule covers every such call, whatever else it says, in any version or \
                 generation of the API. Warden asks you again if the credential for it would allow \
                 other actions than these, or if the kinds of warning for it change.";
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
    let [stack, ..] = rules(&create_stack());
    let stack = text(&stack.into_string());
    let whole = "Warden asks you again if warden no longer sends it with the whole role for this \
                 reason, or if the kinds of warning for it change.";
    assert!(stack.contains(whole), "{stack}");
}

/// Two generations of an API can share a host and a name, and a rule tells them apart only where it
/// has the exact path.
#[test]
fn a_rule_page_says_that_it_covers_every_generation_of_an_operation() {
    let gateway = |uri: &str| {
        let host = "apigateway.eu-west-1.amazonaws.com";
        call("DELETE", host, uri, ("apigateway", "eu-west-1"))
    };
    let es = |uri: &str| {
        let host = "es.eu-west-1.amazonaws.com";
        call("POST", host, uri, ("es", "eu-west-1"))
    };
    let analytics = "KinesisAnalytics_20180523.DeleteApplication";
    for (call, is_said) in [
        // One line of the catalog with two routes, two lines, and one with two targets.
        (gateway("/restapis/abc/stages/prod"), true),
        (gateway("/v2/apis/abc/stages/prod"), true),
        (es("/2021-01-01/packages/associate/a/b"), true),
        (json_call("kinesisanalytics", analytics), true),
        (start_build(), false),
        (gateway("/v2/unlisted"), false),
    ] {
        let [page, ..] = rules(&call);
        let page = text(&page.into_string());
        let said = "whatever else it says, in any version or generation of the API. Warden";
        assert_eq!(page.contains(said), is_said, "{page}");
        let plain = "whatever else it says. Warden";
        assert_eq!(page.contains(plain), !is_said, "{page}");
    }
}

/// The agent chooses the name of a call that warden does not know.
#[test]
fn a_long_name_is_whole_where_it_is_decided_and_short_in_a_list() {
    let kept = stored(&unknown());
    let Action::Aws(operation) = Action::of(&kept) else {
        panic!("a call to AWS")
    };
    let sent = operation.name().replace('&', "&amp;");
    let name = &sent;
    // Not in warden's letters.
    let whole = format!("<code><bdi>{name}</bdi></code>");
    let approval = page(&unknown()).into_string();
    // It pushes neither the warning nor the place off the screen.
    let role = "· role warden-build ·";
    assert!(approval.find(role).unwrap() < approval.find(&whole).unwrap());
    // The name is a part of the line, so it is not counted twice.
    let length = kept.method.len() + 1 + kept.path.len();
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
    let start = operation.shortened_name().expect("a long name");
    for (name, page) in lists(&kept) {
        let short = format!("Call <code><bdi>{start}</bdi>…</code>");
        assert!(page.contains(&short), "{name}: {page}");
        let note = "This name and this path are shortened. The details have all of them.";
        assert!(page.contains(note), "{name}: {page}");
        let (before, after) = page.split_once("Whole operation").expect("the whole name");
        assert!(!before.contains(&sent), "{name}: {page}");
        assert!(after.contains(&sent), "{name}: {page}");
    }
    let line = summary(&kept);
    assert!(line.len() < 450, "{line}");
}

#[test]
fn what_a_call_sends_is_escaped() {
    let hostile = r#"{"projectName":"<script>alert(1)</script>"}"#;
    let html = page(&start_build().body(hostile)).into_string();
    assert!(!html.contains("<script>alert"), "{html}");
    // In the page and in its details.
    assert_eq!(html.matches("&lt;script&gt;alert(1)").count(), 2, "{html}");
    let hidden = "Action=StopInstances&InstanceId.1=a%E2%80%AE%0Ab";
    let html = page(&stop().body(hidden)).into_string();
    assert!(!html.contains('\u{202e}'), "{html}");
    assert!(html.contains(r"InstanceId.1 = a\u{202e}\u{a}b"), "{html}");
}

/// The bar of a reason marks what the session wrote. A rule is decided on the same.
#[test]
fn the_body_is_readable_and_marked_as_the_words_of_the_agent() {
    let marked = |heading: &str, value: &str| {
        format!(
            r#"<div class="field reason"><span>{heading} (from the agent)</span><code class="request-bytes"><bdo class="said" dir="ltr">{value}</bdo></code></div>"#
        )
    };
    let json = r#"{"projectName":"nightly","buildspecOverride":"version: 0.2"}"#;
    let template = "Action = CreateStack\nStackName = nightly\nTemplateBody = {\"Resources\":{}}";
    let quoted = |text: &str| text.replace('"', "&quot;");
    for (call, part) in [
        (start_build(), marked("Body", &quoted(json))),
        (create_stack(), marked("Body", &quoted(template))),
        (
            invoke(),
            marked(
                "Headers",
                "content-encoding: gzip\nx-amz-invocation-type: Event",
            ),
        ),
        (
            invoke(),
            "<span>A body of 10 bytes that warden does not show as text.</span>".to_owned(),
        ),
    ] {
        let [review, ..] = rules(&call);
        for page in [page(&call), review] {
            let page = page.into_string();
            assert_eq!(page.matches(&part).count(), 1, "{part}: {page}");
            assert!(!page.contains("bytes are shown here"), "{page}");
        }
    }
}

#[test]
fn a_cut_body_says_how_much_is_shown_where_it_ends() {
    let call = put_policy(2000);
    let html = page(&call).into_string();
    let (before, after) = html
        .split_once("<strong>Only the first 1000 of ")
        .expect("where it is cut");
    let total = call.shown(&asked(&call).operation.unwrap().permission.action);
    let (_, body) = total.details.rsplit_once("Body: ").unwrap();
    let said = format!(
        "{} bytes are shown here. Technical details has all of it.</strong>",
        body.len()
    );
    assert!(after.starts_with(&said), "{html}");
    assert!(
        before.ends_with("</div><div class=\"field tight\">"),
        "{html}"
    );
    assert!(html.contains("characters of this call and not all of it. Scroll to read them."));
    // It is never said to be all.
    assert!(!html.contains("Scroll to read all"), "{html}");
    assert_eq!(html.matches(&"logs-".repeat(400)).count(), 1, "{html}");
}

/// The line about the length is for a call that a phone does not show whole.
#[test]
fn only_a_long_call_says_how_long_it_is() {
    let build = |filler: usize| {
        let body = format!(r#"{{"projectName":"{}"}}"#, "x".repeat(filler));
        page(&start_build().body(&body)).into_string()
    };
    assert!(!build(142).contains("Scroll to read"));
    let long = build(143);
    let said = "This call has 167 characters. Scroll to read all of it.";
    assert!(long.contains(said), "{long}");
    // It is long by its path, and its body is not there to read.
    let binary = page(&invoke()).into_string();
    let said = "This page shows 97 characters of this call and not all of it.";
    assert!(binary.contains(said), "{binary}");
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
         warden-build of account 123456789012 in region eu-west-1: POST /"
    );
    // A phone cuts the end off, so the agent's name for a call comes after the place.
    for (call, said) in [
        (
            lambda("PUT", "/2015-03-31/unlisted?acl"),
            "AWS call on build to send, with the whole role warden-build of account 123456789012 \
             in region eu-west-1, a call that warden does not know: lambda PUT \
             /2015-03-31/unlisted?acl: PUT /2015-03-31/unlisted",
        ),
        (
            create_stack(),
            "AWS call on build to call cloudformation:CreateStack with the whole role warden-build \
             of account 123456789012 in region eu-west-1: POST /",
        ),
        (
            assume_role(),
            "AWS call on build to call sts:AssumeRoleWithWebIdentity, which AWS takes without a \
             credential, as role warden-build of account 123456789012 in region eu-west-1: POST /",
        ),
    ] {
        assert_eq!(summary(&stored(&call)), said);
    }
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
    // The worst comes first, also for a call that AWS takes without a signature.
    let unsigned = display(&asked(&assume_role())).unwrap().text;
    let (_, first) = unsigned.split_once("warning: ").unwrap();
    assert!(first.starts_with("AWS takes this call without a credential. Neither the role"));
    assert!(!unsigned.contains("allows only"), "{unsigned}");
}

/// Such a call is not taken for one that only reads or that has a narrow credential.
#[test]
fn a_stored_call_to_aws_that_cannot_be_read_has_the_strongest_warning() {
    for damaged in [
        json!(null),
        json!({"aws": {"service": "ec2", "operation": "DescribeInstances"}}),
        json!({"aws": {"service": "ec2", "operation": "DescribeInstances",
            "limit": {"actions": ["ec2:DescribeInstances"]}, "groups": ["read"], "more": 1}}),
        // Written before the kinds of warning were a part of it.
        json!({"aws": {"service": "ec2", "operation": "DescribeInstances",
            "limit": {"actions": ["ec2:DescribeInstances"]}}}),
        // That of another provider, which only reads.
        json!({"nomad": "list_jobs"}),
    ] {
        let mut kept = stored(&read());
        assert!(matches!(kept.provider, Provider::Aws { .. }));
        kept.action = damaged;
        for (name, page) in lists(&kept) {
            let said = "AWS limits this call only by the role warden-build";
            assert!(page.contains(said), "{name}: {page}");
            assert!(!page.contains("allows only"), "{name}: {page}");
            assert!(!page.contains("Read-only"), "{name}: {page}");
        }
    }
}

/// A part that is missing is said to be, where an empty one could be overlooked.
#[test]
fn a_damaged_rule_for_aws_names_what_warden_does_not_know() {
    let asked = asked(&stop());
    let mut scope = asked.operation.as_ref().unwrap().rule_scope().unwrap();
    scope.place.role = None;
    scope.place.region = None;
    for page in pages_of_rule(&asked, scope.clone()) {
        let page = text(&page.into_string());
        for said in [
            "AWS account 123456789012 · unknown role · unknown region",
            "make any ec2:StopInstances call in an unknown region, on anything the unknown role \
             can reach",
        ] {
            assert!(page.contains(said), "{page}");
        }
    }
    let (mut rule, _) = page_fixture();
    rule.scope.target = RuleTarget::Operation(Box::new(scope));
    let told = rule_in_words(&rule.scope);
    let said = "in an unknown region, on anything the unknown role can reach";
    assert!(told.contains(said), "{told}");
}
