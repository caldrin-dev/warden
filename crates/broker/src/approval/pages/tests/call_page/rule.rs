//! The review of a rule that is saved with the approval of a call: what will go on without the owner,
//! and the call that the same passkey approves.

use maud::Html;
use serde_json::{Value, json};
use warden_broker_proto::Access;
use warden_broker_proto::launch::call::{Call, CallAccess, CallAction};
use warden_broker_proto::operation::Digest;

use super::super::super::approve::TOKEN;
use super::super::super::automatic;
use super::super::super::call_rule::{ForCall, not_possible};
use super::{
    BODY, FETCH_UNSEEN, MUTATION, NOW, OLD, PUSH_REFS_ONLY, PUSH_UNSEEN, PendingView, Shown,
    commit, escaped, github, issue, lines_of, page_of, push, service, ssh, view,
};
use crate::requests::automatic::{
    BoundKey, Eligibility, Rule, RulePlan, RuleTarget, RuleVersion, page_fixture,
};

/// The plan of a rule for the call of `view` that reaches as far as `reach`.
fn plan(view: &PendingView, reach: &str) -> RulePlan {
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

fn review_of(view: &PendingView, plan: &RulePlan) -> Html {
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
fn calls() -> Vec<(&'static str, Call)> {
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

pub(in super::super) fn pages() -> Vec<(&'static str, Html)> {
    let [_, send, _] = service::calls();
    let [sign, ..] = commit::calls();
    vec![
        ("automatic-call-read", review(read_pulls(), "project")),
        (
            "automatic-call-change",
            review(issue(Shown::of(BODY.as_bytes())), "session"),
        ),
        ("automatic-call-fetch", review(Call::Fetch {}, "repository")),
        (
            "automatic-call-push",
            review(push("topic/a", OLD), "repository"),
        ),
        ("automatic-call-service", review(send, "session")),
        ("automatic-call-ssh", review(restart(), "session")),
        ("automatic-call-ssh-all", review(restart(), "all_sessions")),
        ("automatic-call-ssh-renewed", renewed()),
        ("automatic-call-commit", review(sign, "repository")),
        ("automatic-call-unshown", not_possible(TOKEN)),
    ]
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
        (shown.collect(), Eligibility::AppCall),
    ] {
        for call in calls {
            let action = call.action();
            let found = Eligibility::of(&view(call), true);
            assert_eq!(found, expected, "{action:?}");
        }
    }
}

#[test]
fn a_review_asks_warns_and_has_the_call_that_it_approves() {
    let warned = |class: &str, said: &str| match class {
        "danger-note" => format!("</svg><span>{said}</span></strong></p>"),
        class => format!("<p class=\"{class}\">{said}</p>"),
    };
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
        let title = format!(
            "<h1><span class=\"prompt\">Let </span><em><bdi>desk-app</bdi></em> \
             <bdi>{}</bdi><span class=\"prompt\"> without asking you?</span></h1>",
            escaped(does)
        );
        let seen = in_view(&page);
        assert!(seen.contains(&title), "{name}: {seen}");
        let warned = warned(class, note);
        assert!(seen.contains(&warned), "{name}: {warned}: {seen}");
        for part in shown {
            // The lines of the page are markup already, and the rest is text.
            let found = seen.contains(part) || seen.contains(&escaped(part));
            assert!(found, "{name}: {part}: {seen}");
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
        let is_push = name.starts_with("push");
        for reach in ["session", "repository"] {
            let page = review(call.clone(), reach).into_string();
            let seen = in_view(&page);
            for id in 30..=35 {
                let id = format!("{id:032x}");
                assert!(!seen.contains(&id), "{name}: {id}: {seen}");
            }
            assert!(!seen.contains("Technical details"), "{name}: {seen}");
            assert!(!seen.contains("SHA256:"), "{name}: {seen}");
            // The commits and the pack are what a push is approved by.
            assert!(is_push || !seen.contains("SHA-256"), "{name}: {seen}");
            assert!(!page.contains("<details open"), "{name}: {page}");
            assert!(
                page.contains("<summary>Details</summary>"),
                "{name}: {page}"
            );
            assert!(!page.contains("Technical details"), "{name}: {page}");
        }
    }
}

/// The session and the project are named once, by the launcher's words.
#[test]
fn the_rule_names_whose_calls_it_covers() {
    let session = "<span>Session (from the launcher)</span><bdi class=\"said\">Fix the build</bdi>";
    let project = "<span>Project (from the launcher)</span><bdi class=\"said\">service</bdi>";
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
        if let Some(named) = named {
            let next = format!("<div class=\"field reason\">{named}</div>");
            assert!(after.starts_with(&next), "{reach}: {after}");
        }
        for each in [session, project] {
            assert_eq!(page.matches(each).count(), 1, "{reach}: {each}: {page}");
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
                    let link = format!("href=\"?reach={reach}{end}\">{said}</a>");
                    let is_link = i < on_offer && reach != chosen;
                    assert_eq!(page.contains(&link), is_link, "{name}: {link}: {page}");
                }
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
    assert!(page.contains("Until 20"), "{page}");
    let first = review(restart(), "session").into_string();
    assert!(!first.contains("This replaces"), "{first}");
    assert!(first.contains("Until paused or removed"), "{first}");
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

/// A repository can have the name of an earlier one. GitHub's ID tells them apart, as those of the
/// project and the session tell two with one label apart.
#[test]
fn the_details_of_a_rule_tell_apart_what_has_the_same_name() {
    let repository = "<p class=\"detail\">example/service · ID 1001</p>";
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

/// What the launcher wrote stays text, also where the question and the sentence repeat a part of it.
#[test]
fn the_launchers_words_stay_text_in_a_review() {
    let mut view = view(restart());
    view.request.goal = "<b>x</b> & y".parse().unwrap();
    let page = review_of(&view, &plan(&view, "session")).into_string();
    assert!(!page.contains("<b>"), "{page}");
    assert!(page.contains("&lt;b&gt;x&lt;/b&gt; &amp; y"), "{page}");
}
