//! The review of a rule that is saved with the approval of a call: what will go on without the owner,
//! and the call that the same passkey approves.

use maud::Html;
use serde_json::{Value, json};
use warden_broker_proto::Access;
use warden_broker_proto::launch::call::{Call, CallAccess, CallAction};
use warden_broker_proto::operation::Digest;

use super::super::super::approve::TOKEN;
use super::super::super::automatic;
use super::super::super::call_rule::{ForCall, end_is_over, not_possible};
use super::{
    BODY, FETCH_UNSEEN, MUTATION, NOW, OLD, PUSH_REFS_ONLY, PUSH_UNSEEN, PendingView,
    REPOSITORY_ID, Shown, commit, escaped, github, issue, lines_of, long_branch, page_of, push,
    service, ssh, view, view_of,
};
use crate::requests::automatic::{
    BoundKey, CallPermission, Eligibility, ReachKind, Rule, RulePlan, RuleTarget, RuleVersion,
    page_fixture,
};

/// How far a rule can reach, the narrowest first.
const REACHES: [&str; 4] = ["session", "repository", "project", "all_sessions"];

/// The plan of a rule for the call of `view` that reaches as far as `reach`.
pub(super) fn plan(view: &PendingView, reach: &str) -> RulePlan {
    let Access::Call(access) = &view.request.access else {
        panic!("not a call");
    };
    let mut plan = page_fixture().1;
    plan.scopes[0].agent = view.agent.clone();
    let scope = json!({
        "app": access.app, "reach": reaching(access, reach), "permission": permission(access),
        "destination": Digest::of(b"destination"),
    });
    plan.scopes[0].target = RuleTarget::Call(serde_json::from_value(scope).unwrap());
    plan
}

fn reaching(access: &CallAccess, reach: &str) -> Value {
    let account = match access.action {
        CallAction::Github { .. }
        | CallAction::Fetch {}
        | CallAction::PushRefs {}
        | CallAction::Push { .. } => Some("example"),
        CallAction::Api { .. } | CallAction::Ssh { .. } | CallAction::Commit {} => None,
    };
    let (project, repository) = (&access.project, &access.repository);
    let id = account.and(access.repository_id);
    let mut reaching = match reach {
        "session" => json!({"project": project, "repository": repository, "repository_id": id,
                            "session": access.session}),
        "repository" => {
            json!({"project": project, "repository": repository, "repository_id": id})
        }
        "project" => json!({"project": project, "account": account}),
        "all_sessions" => json!({"account": account}),
        other => panic!("no reach: {other}"),
    };
    reaching["scope"] = json!(reach);
    reaching
}

fn permission(access: &CallAccess) -> Value {
    match &access.action {
        CallAction::Github { right, .. } => json!({"kind": "github", "rights": right}),
        CallAction::Fetch {} => json!({"kind": "fetch"}),
        CallAction::PushRefs {} | CallAction::Push { .. } => {
            json!({"kind": "push", "prefixes": ["topic/"]})
        }
        CallAction::Api {
            service,
            method,
            path,
        } => json!({"kind": "api", "service": service, "method": method, "path": path}),
        CallAction::Ssh { target, user } => json!({"kind": "ssh", "target": target, "user": user}),
        CallAction::Commit {} => json!({"kind": "commit"}),
    }
}

pub(super) fn review_of(view: &PendingView, plan: &RulePlan) -> Html {
    let of_call = ForCall::of(plan, view).unwrap();
    of_call.review(TOKEN, "reviewed", "{}")
}

fn review(call: Call, reach: &str) -> Html {
    let view = view(call);
    review_of(&view, &plan(&view, reach))
}

fn read_pulls() -> Call {
    let path = "/repos/example/service/pulls";
    github(
        "GET",
        path,
        "state=open",
        "pull_requests:read",
        Shown::of(b""),
    )
}

fn restart() -> Call {
    ssh::ssh("systemctl restart app", Shown::of(b"y\n"))
}

/// A call of each kind, in the order of its permission.
pub(super) fn calls() -> Vec<(&'static str, Call)> {
    let [_, send, _] = service::calls();
    let [sign, ..] = commit::calls();
    vec![
        ("read", read_pulls()),
        ("change", issue(Shown::of(BODY.as_bytes()))),
        ("fetch", Call::Fetch {}),
        ("push", push("topic/a", OLD)),
        ("push-refs", Call::PushRefs {}),
        ("service", send),
        ("ssh", restart()),
        ("commit", sign),
    ]
}

fn renewed() -> Html {
    let view = view(restart());
    let mut old = page_fixture().0;
    let new = plan(&view, "session");
    old.scope = new.scopes[0].clone();
    let mut until = new;
    until.scopes[0].expires_at = Some(NOW + 86_400);
    review_of(&view, &until.replacing(old, None))
}

/// Every reach of a call of each kind, by the name of its page. The list for a push has the reviews of
/// the push.
fn reviews() -> Vec<(&'static str, Html)> {
    let names = [
        [
            "automatic-call-read-session",
            "automatic-call-read-repository",
            "automatic-call-read",
            "automatic-call-read-all",
        ],
        [
            "automatic-call-change",
            "automatic-call-change-repository",
            "automatic-call-change-project",
            "automatic-call-change-all",
        ],
        [
            "automatic-call-fetch-session",
            "automatic-call-fetch",
            "automatic-call-fetch-project",
            "automatic-call-fetch-all",
        ],
        ["automatic-call-push-session", "automatic-call-push", "", ""],
        [
            "automatic-call-service",
            "automatic-call-service-repository",
            "automatic-call-service-project",
            "automatic-call-service-all",
        ],
        [
            "automatic-call-ssh",
            "automatic-call-ssh-repository",
            "automatic-call-ssh-project",
            "automatic-call-ssh-all",
        ],
        [
            "automatic-call-commit-session",
            "automatic-call-commit",
            "automatic-call-commit-project",
            "automatic-call-commit-all",
        ],
    ];
    let calls = calls().into_iter().filter(|(kind, _)| *kind != "push-refs");
    let mut pages = Vec::new();
    for (names, (_, call)) in names.into_iter().zip(calls) {
        for (name, reach) in names.into_iter().zip(REACHES) {
            if !name.is_empty() {
                pages.push((name, review(call.clone(), reach)));
            }
        }
    }
    pages
}

/// `call` where everything that its launcher and its project name is as long as it can be.
fn long(call: Call) -> PendingView {
    let repository = format!(
        "{}/{}",
        &"example-".repeat(5)[..39],
        &"long-service-name-".repeat(6)[..100]
    );
    let project = "long-project-".repeat(5)[..64].parse().unwrap();
    let session = "long-session-".repeat(5)[..64].parse().unwrap();
    view_of(call, &repository, project, session)
}

/// Calls with long names of their own: of a push, of a service and on a host.
fn long_calls() -> [PendingView; 3] {
    let path = format!("/v1/{}", "generated-directory/".repeat(20));
    let service = Call::Api {
        service: "long-service-name-".repeat(2)[..32].parse().unwrap(),
        method: "POST".to_owned(),
        path,
        query: String::new(),
        headers: Vec::new(),
        body: Shown::of(b"{}"),
    };
    [
        long(push(&long_branch(), OLD)),
        long(service),
        long(ssh::longest()),
    ]
}

/// The plan of a rule for `view`, one of [`long_calls`]. A push has a long prefix too.
fn long_plan(view: &PendingView, reach: &str) -> RulePlan {
    let mut plan = plan(view, reach);
    if let RuleTarget::Call(covers) = &mut plan.scopes[0].target
        && let CallPermission::Push { prefixes } = &mut covers.permission
    {
        *prefixes = vec![
            format!("topic/{}", "generated-branch/".repeat(8)),
            "fix/".to_owned(),
        ];
    }
    plan
}

fn long_reviews() -> Vec<(&'static str, Html)> {
    let [push, service, command] = long_calls();
    let of = |view, reach| review_of(view, &long_plan(view, reach));
    vec![
        ("automatic-call-push-long", of(&push, "repository")),
        ("automatic-call-service-long", of(&service, "session")),
        ("automatic-call-ssh-long", of(&command, "session")),
        ("automatic-call-ssh-project-long", of(&command, "project")),
    ]
}

/// A list of `rules` alone.
fn list(rules: &[Rule]) -> Html {
    automatic::page(rules, &[], None, NOW, None)
}

/// A rule that is on for a call of each kind.
fn each_kind() -> Vec<Rule> {
    let calls = calls().into_iter().filter(|(kind, _)| *kind != "push-refs");
    calls
        .map(|(_, call)| saved(call, "repository", BoundKey::Live))
        .collect()
}

/// Rules with the longest names, for a session, a repository and a project.
fn long_rules() -> Vec<Rule> {
    // In the order of the calls backwards. A push stays in its repository.
    let reaches = ["session", "project", "repository"];
    let labels = ["long-session-", "long-project-", "long-project-"];
    let calls = long_calls().into_iter().rev();
    let rules = calls
        .zip(reaches)
        .zip(labels)
        .map(|((view, reach), label)| {
            let mut rule = page_fixture().0;
            rule.scope = long_plan(&view, reach).scopes.remove(0);
            rule.label = Some(label.repeat(5)[..64].to_owned());
            rule
        });
    rules.collect()
}

pub(in super::super) fn pages() -> Vec<(&'static str, Html)> {
    let mut pages = reviews();
    pages.extend(long_reviews());
    let session = Some(ReachKind::Session);
    pages.extend([
        ("automatic-call-ssh-renewed", renewed()),
        ("automatic-call-unshown", not_possible(TOKEN)),
        ("automatic-call-over", end_is_over(TOKEN, session)),
        ("automatic-call-list", list(&listed())),
        ("automatic-call-list-paused", list(&listed()[2..3])),
        ("automatic-call-list-kinds", list(&each_kind())),
        ("automatic-call-list-long", list(&long_rules())),
    ]);
    pages
}

/// What is in view before the owner opens anything, without the details.
fn in_view(page: &str) -> String {
    let mut rest = page;
    let mut seen = String::new();
    while let Some((before, details)) = rest.split_once("<details") {
        seen.push_str(before);
        rest = details.split_once("</details>").unwrap().1;
    }
    seen + rest
}

/// What warden says itself that it does not show of a request of git, it checks. The launcher hid
/// nothing there.
#[test]
fn no_rule_is_made_of_a_call_with_a_hidden_part() {
    let hidden = || Shown::unshown(&[b'x'; 9_000]);
    let graphql = |body| github("POST", "/graphql", "", "issues:write", body);
    let unshown = [
        issue(hidden()),
        graphql(hidden()),
        service::unshown(),
        ssh::ssh("sh -s", hidden()),
        commit::unshown(),
    ];
    let shown = [
        issue(Shown::of(BODY.as_bytes())),
        graphql(Shown::of(MUTATION.as_bytes())),
        Call::Fetch {},
        Call::PushRefs {},
        push("topic/a", OLD),
    ];
    let shown = shown.into_iter().chain(service::calls());
    let shown = shown.chain(ssh::calls()).chain(commit::calls());
    for (calls, expected) in [
        (Vec::from(unshown), Eligibility::NotShown),
        (shown.collect(), Eligibility::Offered),
    ] {
        for call in calls {
            let action = call.action();
            let found = Eligibility::of(&view(call), true);
            assert_eq!(found, expected, "{action:?}");
        }
    }
}

/// How a review with this `class` of note has it. The first sentence of a warning is bold.
fn warned(class: &str, said: &str) -> String {
    let (what, more) = said.split_once(". ").unwrap_or((said, ""));
    match class {
        "danger-note" => format!("</svg><span>{what}.</span></strong> {more}</p>"),
        "warning" => {
            format!("<p class=\"warning rule-warning\"><strong>{what}.</strong> {more}</p>")
        }
        class => format!("<p class=\"{class}\">{said}</p>"),
    }
}

/// The question of a review, for what the rule `does`. A host in it is named as the app is.
fn question(does: &str) -> String {
    let (does, host) = match does.strip_suffix(" build-host") {
        Some(does) => (does, " <em><bdi>build-host</bdi></em>"),
        None => (does, ""),
    };
    format!(
        "<h1><span class=\"prompt\">Let </span><em><bdi>desk-app</bdi></em> \
         <bdi>{}</bdi>{host}<span class=\"prompt\"> without asking you?</span></h1>",
        escaped(does)
    )
}

#[test]
fn a_review_asks_warns_and_has_the_call_that_it_approves() {
    let asked = [
        (
            "read pull requests",
            "detail",
            "You will not see the calls.",
            vec!["GET /repos/example/service/pulls?state=open", "Read-only"],
        ),
        (
            "change issues",
            "warning",
            "Any change that this GitHub permission allows, not only this one. You will not see \
             the calls.",
            vec!["POST /repos/example/service/issues", BODY],
        ),
        (
            "fetch with git",
            "detail",
            "It can read all code and history there. You will not see what it reads.",
            vec!["git fetch", FETCH_UNSEEN],
        ),
        (
            "push",
            "warning",
            "It can also remove commits from these branches. You will not see what it pushes.",
            vec![
                "git push topic/a",
                "Can modify: branch topic/a",
                PUSH_UNSEEN,
            ],
        ),
        (
            "push",
            "warning",
            "It can also remove commits from these branches. You will not see what it pushes.",
            vec!["list of branches for a git push", PUSH_REFS_ONLY],
        ),
        (
            "send POST /v1/incidents",
            "warning",
            "Any query, headers and body, not only these. You will not see them.",
            vec![
                "status-api: POST /v1/incidents",
                "accept: application/json",
                "The nightly build fails",
            ],
        ),
        (
            "run any command on build-host",
            "danger-note",
            "Any command, not only this one. It can do all that deploy can do there. You will not \
             see the commands.",
            vec![
                "systemctl restart app",
                "Can modify: files and services",
                ssh::RUNS,
            ],
        ),
        (
            "sign commits",
            "warning",
            "Any commit, whatever it changes. You will not see them. The signature is valid in any \
             repository.",
            vec!["Can sign one commit", commit::SIGNS],
        ),
    ];
    for ((name, call), (does, class, note, shown)) in calls().into_iter().zip(asked) {
        let of_call = view(call.clone());
        let page = review(call, "session").into_string();
        let seen = in_view(&page);
        assert!(seen.contains(&question(does)), "{name}: {seen}");
        let warned = warned(class, note);
        assert!(seen.contains(&warned), "{name}: {warned}: {seen}");
        for part in shown {
            // The lines of the page are markup already, and the rest is text. The owner has read the
            // call on its own page, so it is in the details.
            let has = |html: &str| html.contains(part) || html.contains(&escaped(part));
            assert!(has(&page), "{name}: {part}: {page}");
            assert!(!has(&seen), "{name}: {part}: {seen}");
        }
        // Each line that the page of the call has, and none that is not there.
        let alone = page_of(&of_call).into_string();
        for (label, value) in lines_of(&of_call).concat() {
            let value = escaped(&value);
            assert_eq!(page.contains(&value), alone.contains(&value), "{label}");
        }
        assert_eq!(
            seen.matches("danger-note").count(),
            usize::from(name == "ssh")
        );
        // A call is approved once, so nothing here lasts for a time. Nor is there an agent.
        for never in ["15 min", "Approve this request for", "agent", "call-length"] {
            assert!(!page.contains(never), "{name}: {never}: {page}");
        }
    }
}

#[test]
fn no_identifier_is_in_view() {
    for (name, call) in calls() {
        let is_on_github = !["service", "ssh", "commit"].contains(&name);
        for reach in REACHES {
            // A push stays in its repository.
            let is_of_one = ["session", "repository"].contains(&reach);
            if name.starts_with("push") && !is_of_one {
                continue;
            }
            let page = review(call.clone(), reach).into_string();
            let seen = in_view(&page);
            for id in 30..=35 {
                let id = format!("{id:032x}");
                assert!(!seen.contains(&id), "{name}: {id}: {seen}");
            }
            // Nor the one by which GitHub knows the repository.
            assert_eq!(
                page.contains(&REPOSITORY_ID.to_string()),
                is_on_github && is_of_one,
                "{name}: {page}"
            );
            assert!(!seen.contains(&REPOSITORY_ID.to_string()), "{name}: {seen}");
            assert!(!seen.contains("Technical details"), "{name}: {seen}");
            assert!(!seen.contains("SHA256:"), "{name}: {seen}");
            assert!(!seen.contains("SHA-256"), "{name}: {seen}");
            assert!(!seen.contains("<code>"), "{name}: {seen}");
            assert!(!page.contains("<details open"), "{name}: {page}");
            assert!(
                page.contains("<summary>Details</summary>"),
                "{name}: {page}"
            );
            assert!(!page.contains("Technical details"), "{name}: {page}");
        }
    }
}

/// The session or the project of the rule is named under its sentence, by the launcher's words. Both
/// are in the details, with the call.
#[test]
fn the_rule_names_whose_calls_it_covers() {
    let said = |what: &str, name: &str| {
        format!(
            "<p class=\"detail\">{what}: <bdi class=\"said\">{name}</bdi> (from the launcher)</p>"
        )
    };
    let session = &said("Session", "Fix the build");
    let project = &said("Project", "service");
    for (reach, sentence, named) in [
        ("session", "in this session.", Some(session)),
        (
            "repository",
            "in any session of this project that works on example/service.",
            Some(project),
        ),
        (
            "project",
            "in any session of this project, also for repositories added later.",
            Some(project),
        ),
        (
            "all_sessions",
            "in any session, in any project where this is allowed, also later ones.",
            None,
        ),
    ] {
        let page = review(restart(), reach).into_string();
        let sentence =
            format!("<p>desk-app can run any command on build-host as deploy {sentence}</p>");
        let after = page.split_once(&sentence).map(|(_, after)| after);
        let after = after.unwrap_or_else(|| panic!("{sentence}: {page}"));
        let next = named.map_or("</div></div>", String::as_str);
        assert!(after.starts_with(next), "{reach}: {after}");
        for each in [session, project] {
            assert_eq!(
                page.contains(each.as_str()),
                named == Some(each),
                "{reach}: {page}"
            );
        }
        for what in ["Session", "Project"] {
            let heading = format!("<span>{what} (from the launcher)</span>");
            assert_eq!(page.matches(&heading).count(), 1, "{reach}: {page}");
        }
    }
}

/// Each reach leads to its own review, and keeps the end that the owner chose. The chosen one is no
/// link.
#[test]
fn each_reach_on_offer_is_a_link_to_its_own_review() {
    let names = [
        ("session", "This session"),
        ("repository", "This repository"),
        ("project", "This project"),
        ("all_sessions", "All sessions"),
    ];
    for (name, call) in calls() {
        let on_offer = if name.starts_with("push") { 2 } else { 4 };
        for (chosen, _) in &names[..on_offer] {
            for end in [None, Some(NOW + 60)] {
                let view = view(call.clone());
                let mut plan = plan(&view, chosen);
                plan.scopes[0].expires_at = end;
                let page = review_of(&view, &plan).into_string();
                let end = end.map_or_else(String::new, |end| format!("&amp;expires_at={end}"));
                for (i, (reach, said)) in names.iter().enumerate() {
                    let row = "<span class=\"radio\"></span>";
                    let link = format!(
                        "<a class=\"choice\" href=\"?reach={reach}{end}#chosen\">{row}{said}</a>"
                    );
                    let is_link = i < on_offer && reach != chosen;
                    assert_eq!(page.contains(&link), is_link, "{name}: {link}: {page}");
                    let row = format!(
                        "<div class=\"choice\" aria-current=\"true\">{row}<div>\
                         <strong>{said}</strong><p>desk-app can "
                    );
                    assert_eq!(page.contains(&row), reach == chosen, "{name}: {page}");
                }
                // An end can be taken away again.
                let endless = format!("href=\"?reach={chosen}#chosen\">No end date</a>");
                assert_eq!(page.contains(&endless), !end.is_empty(), "{name}: {page}");
                assert_eq!(page.matches("aria-current=\"true\"").count(), 1, "{page}");
                let kept = format!("<input type=\"hidden\" name=\"reach\" value=\"{chosen}\">");
                assert!(page.contains(&kept), "{name}: {page}");
            }
        }
    }
}

#[test]
fn a_renewed_rule_says_what_it_replaces_and_when_it_ends() {
    let page = renewed().into_string();
    let replaced = "This replaces the rule that you saved for the same calls before";
    assert_eq!(page.matches(replaced).count(), 1, "{page}");
    assert!(in_view(&page).contains(replaced), "{page}");
    let end = "Ends <strong>16 Jan 2027, 08:00 UTC</strong>";
    assert!(page.contains(end), "{page}");
    let first = review(restart(), "session").into_string();
    assert!(!first.contains("This replaces"), "{first}");
    assert!(
        first.contains("Ends <strong>When you remove it</strong>"),
        "{first}"
    );
}

/// A saved rule for `call`, whose app has what `key` says.
fn saved(call: Call, reach: &str, key: BoundKey) -> Rule {
    let view = view(call);
    let mut rule = page_fixture().0;
    rule.scope = plan(&view, reach).scopes.remove(0);
    rule.key = key;
    rule
}

fn version_of(rule: &Rule) -> String {
    let version = RuleVersion {
        scope: rule.scope.clone(),
        key: rule.key,
        enabled: true,
    };
    automatic::version(&rule.id, 1, &version, NOW).into_string()
}

#[test]
fn a_rule_of_an_app_that_is_gone_says_so_of_the_app() {
    for (key, said) in [
        (
            BoundKey::Revoked,
            "This app is removed, so the rule gives nothing.",
        ),
        (
            BoundKey::Replaced,
            "The app's key changed, so this gives nothing to the new key.",
        ),
    ] {
        let rule = saved(restart(), "session", key);
        let version = version_of(&rule);
        let list = automatic::saved(&[rule], NOW).into_string();
        for page in [&version, &list] {
            assert!(page.contains(&escaped(said)), "{page}");
            assert!(!page.contains("agent"), "{page}");
            assert!(!page.contains("Agent"), "{page}");
        }
        let chip = "<span class=\"chip\">App removed</span>";
        assert_eq!(list.contains(chip), key == BoundKey::Revoked, "{list}");
    }
}

/// The rules of the fixture of the list: two that are on, a paused one, and one of a removed app.
fn listed() -> Vec<Rule> {
    let mut on_host = saved(restart(), "session", BoundKey::Live);
    on_host.label = Some("Fix <the> build".to_owned());
    let mut pushes = saved(push("topic/a", OLD), "repository", BoundKey::Live);
    pushes.scope.expires_at = Some(NOW + 86_400);
    pushes.label = Some("service".to_owned());
    let mut reads = saved(read_pulls(), "project", BoundKey::Live);
    reads.state = "paused".to_owned();
    let signs = saved(calls().remove(7).1, "all_sessions", BoundKey::Revoked);
    vec![on_host, pushes, reads, signs]
}

/// The card says what goes on, where and until when. Nothing on it leads to where such a rule cannot
/// be changed, and a stopped one says how to get it back.
#[test]
fn a_card_says_what_goes_on_and_offers_only_what_stops_it() {
    let session = "<p>Only in the session <bdi class=\"said\">Fix &lt;the&gt; build</bdi> \
                   (from the launcher)</p>";
    let danger = "<span>Can do all that deploy can do there.</span></strong> You do not see the \
                  commands.</p>";
    let again = "It is off. To use it again, choose Always approve… on the next such call from the \
                     same session, project or repository, and choose the same reach.";
    let cards = [
        (
            "Run any command on <bdi class=\"name\">build-host</bdi> as <bdi class=\"name\">deploy</bdi>",
            vec![session, danger, " · Until you remove it", ">Pause<"],
            vec![again, "class=\"chip\""],
        ),
        (
            "Push to <bdi class=\"name\">topic/</bdi> branches",
            vec![
                "<p>Any session of the project <bdi class=\"said\">service</bdi> (from the launcher) on example/service</p>",
                " · Until 16 Jan 2027, 08:00 UTC",
                ">Pause<",
            ],
            vec![again, "danger-note", "class=\"chip\""],
        ),
        (
            "Read pull requests",
            vec![
                "<p>Any session of one project, for the GitHub account example</p>",
                ">Paused<",
                again,
            ],
            vec![">Pause<", "Until"],
        ),
        (
            "Sign any commit",
            vec![
                "<p>Any session of any project</p>",
                ">App removed<",
                "This app is removed, so the rule gives nothing.",
            ],
            vec![">Pause<", again],
        ),
    ];
    for (rule, (title, has, has_not)) in listed().into_iter().zip(cards) {
        let page = automatic::saved(&[rule], NOW).into_string();
        assert!(page.contains(&format!("<h2>{title}</h2>")), "{page}");
        let seen = in_view(page.split_once("<dialog").unwrap().0);
        for said in has {
            assert!(seen.contains(said), "{title}: {said}: {seen}");
        }
        let never = ["edit=", "Edit rule", "Review and enable", "<code>"];
        for said in has_not.into_iter().chain(never) {
            assert!(!seen.contains(said), "{title}: {said}: {seen}");
        }
        assert!(seen.contains(">Remove</button>"), "{title}: {seen}");
        assert!(page.contains(">Remove rule</button>"), "{title}: {page}");
    }
}

/// A repository can have the name of an earlier one. GitHub's ID tells them apart, as those of the
/// project and the session tell two with one label apart.
#[test]
fn the_details_of_a_rule_tell_apart_what_has_the_same_name() {
    let repository = &format!("<p class=\"detail\">example/service · ID {REPOSITORY_ID}</p>");
    let project = format!("Project ID <code>{:032x}</code>", 31);
    let session = format!("Session ID (from the launcher) <code>{:032x}</code>", 32);
    let named = "<p class=\"detail\">example/service</p>";
    for (call, reach, expected) in [
        (Call::Fetch {}, "session", [true, true, true, false]),
        (Call::Fetch {}, "repository", [true, true, false, false]),
        (Call::Fetch {}, "project", [false, true, false, false]),
        (Call::Fetch {}, "all_sessions", [false; 4]),
        // Warden knows the ID only of a repository on GitHub that it calls.
        (restart(), "session", [false, true, true, true]),
    ] {
        let rule = saved(call.clone(), reach, BoundKey::Live);
        let list = automatic::saved(std::slice::from_ref(&rule), NOW).into_string();
        for page in [version_of(&rule), list, review(call, reach).into_string()] {
            let own = page.split_once("Identity <code>").unwrap().1;
            let own = own.split_once("<h2>").map_or(own, |(own, _)| own);
            let found = [repository, &project, &session, named].map(|part| own.contains(part));
            assert_eq!(found, expected, "{reach}: {own}");
        }
    }
}

/// The passkey approves the call too, which is said beside the button. Every review opens at the end
/// of what its reach says, and one with an end that has passed leads back to one without.
#[test]
fn a_review_says_what_else_is_approved_and_opens_at_its_reach() {
    let beside = "<p class=\"detail\">This also approves the call that is waiting.</p>\
                  <div class=\"btns\">";
    for (name, call) in calls() {
        let page = review(call, "session").into_string();
        assert!(in_view(&page).contains(beside), "{name}: {page}");
        assert!(
            page.contains("</div><span id=\"chosen\"></span><a "),
            "{name}: {page}"
        );
        assert!(page.contains("action=\"#chosen\""), "{name}: {page}");
    }
    let call = format!("/approve/{TOKEN}");
    let review = format!("{call}/automatic?reach=session#chosen");
    for (reach, back) in [(Some(ReachKind::Session), &review), (None, &call)] {
        let page = end_is_over(TOKEN, reach).into_string();
        assert!(
            page.contains(&format!("href=\"{back}\">Back</a>")),
            "{page}"
        );
    }
}

/// What the launcher wrote stays text, also where the question and the sentence repeat a part of it.
#[test]
fn the_launchers_words_stay_text_in_a_review() {
    let mut view = view(restart());
    view.request.goal = "<b>x</b> & y".parse().unwrap();
    let page = review_of(&view, &plan(&view, "session")).into_string();
    assert!(!page.contains("<b>"), "{page}");
    assert!(page.contains("&lt;b&gt;x&lt;/b&gt; &amp; y"), "{page}");
}
