//! The page of a set: several permissions that the owner decides with one passkey.

pub(super) mod ahead;

use maud::Html;
use warden_broker_proto::{Access, AgentName, CreateRequest, Goal, TargetName, Window};

use super::github_fixtures::extras_view;
use super::signing_fixtures::{signing_destination, signing_request};
use super::{
    NOW, agent, api_destination, api_request, fingerprint, goal, id, long_agent, long_goal,
    pending, pending_entries, ssh_destination, ssh_request,
};
use crate::approval::pages::{pending_page, sets};
use crate::approval::sets::Offer;
use crate::policy::SshMode;
use crate::requests::automatic::{ExactScope, RuleTarget, page_fixture};
use crate::requests::{
    LinkHosts, PendingEntry, PendingList, PendingSet, PendingView, SetEntry, SetReview,
};

/// Why the request for an SSH target that is not set up cannot be approved.
const UNKNOWN_TARGET: &str = "unknown target \"switch-02\"";

/// What the agent asks for in one request of a set, and how the page can answer it.
struct Asked {
    /// `None` if it is damaged.
    request: Option<CreateRequest>,
    view: Result<PendingView, String>,
    offer: Offer,
}

/// `view`, for which Always approve saves a rule.
fn with_rule(view: PendingView) -> Asked {
    let (_, mut plan) = page_fixture();
    if view.github.is_none() {
        let exact = ExactScope::new(&view.request.access, &view.destination, None).unwrap();
        plan.scopes[0].target = RuleTarget::Exact(exact);
    }
    Asked {
        request: Some(view.request.clone()),
        view: Ok(view),
        offer: Ok((plan, "1".repeat(64))),
    }
}

/// `view`, for which no rule can be saved.
fn without_rule(view: PendingView) -> Asked {
    let mut asked = with_rule(view);
    asked.offer = Err("the agent has no enrolled key".to_owned());
    asked
}

fn api(methods: &[&str]) -> PendingView {
    let request = api_request(goal("x"), methods);
    pending(agent("build-agent"), request, api_destination())
}

fn ssh() -> PendingView {
    let request = ssh_request(goal("x"), Window::H4);
    pending(
        agent("build-agent"),
        request,
        ssh_destination(SshMode::Relay),
    )
}

fn signing() -> PendingView {
    pending(
        agent("build-agent"),
        signing_request(),
        signing_destination(),
    )
}

/// SSH to a target that is not set up, which can only be left out.
fn unapprovable() -> Asked {
    let mut request = ssh_request(goal("x"), Window::H4);
    if let Access::Ssh { target, .. } = &mut request.access {
        *target = TargetName::try_from("switch-02".to_owned()).unwrap();
    }
    Asked {
        request: Some(request),
        view: Err(UNKNOWN_TARGET.to_owned()),
        offer: Err(String::new()),
    }
}

/// A request whose row is damaged, which can only be left out.
fn damaged() -> Asked {
    Asked {
        request: None,
        view: Err("warden cannot read what is stored of this request".to_owned()),
        offer: Err(String::new()),
    }
}

/// Four kinds: one with a sensitive permission, one that cannot be approved.
fn mixed() -> Vec<Asked> {
    vec![
        with_rule(extras_view("administration:write")),
        with_rule(api(&["GET"])),
        without_rule(signing()),
        unapprovable(),
    ]
}

/// The page of `asked`, all for `why`.
fn page_for(agent: &AgentName, why: &Goal, asked: Vec<Asked>) -> Html {
    let mut entries = Vec::with_capacity(asked.len());
    let (mut refusals, mut offers) = (Vec::new(), Vec::new());
    for (n, one) in (1..).zip(asked) {
        let for_why = |request| CreateRequest {
            goal: why.clone(),
            ..request
        };
        refusals.push(one.view.as_ref().err().cloned());
        offers.push(one.offer);
        entries.push(SetEntry {
            id: id(n),
            fingerprint: one.request.is_some().then(|| fingerprint(n)),
            view: one.view.map(|view| PendingView {
                id: id(n),
                fingerprint: fingerprint(n),
                request: for_why(view.request),
                ..view
            }),
            request: one.request.map(for_why),
        });
    }
    let set = SetReview {
        id: id(99),
        agent: agent.clone(),
        expires_at: NOW + 1740,
        entries,
    };
    sets::page(&set, &refusals, &offers, &LinkHosts::default(), NOW)
}

/// Pending with a set of four between two requests made alone.
fn pending_with_set() -> Html {
    let asked = mixed();
    let permissions = (20..)
        .zip(&asked)
        .filter_map(|(n, one)| {
            let github = one.view.as_ref().ok()?.github.as_ref()?;
            Some((id(n), github.permissions.full.clone()))
        })
        .collect();
    let entries = (20..)
        .zip(asked)
        .map(|(n, one)| PendingEntry {
            id: id(n),
            agent: agent("build-agent"),
            fingerprint: fingerprint(n),
            request: CreateRequest {
                goal: goal("Deploy the nightly build and open a pull request if it fails"),
                ..one.request.unwrap()
            },
            destination: one.view.ok().map(|view| view.destination),
            expires_at: NOW + 200,
            is_left: false,
        })
        .collect();
    let list = PendingList {
        readable: pending_entries().drain(..2).collect(),
        sets: vec![PendingSet {
            id: id(99),
            entries,
        }],
        permissions,
        ..PendingList::default()
    };
    pending_page(&list, &LinkHosts::default(), NOW)
}

pub(super) fn set_pages() -> Vec<(&'static str, Html)> {
    let bot = agent("build-agent");
    let why = goal("Deploy the nightly build and open a pull request if it fails");
    let twelve = (0..3).flat_map(|_| {
        [
            with_rule(ssh()),
            with_rule(api(&["GET", "POST"])),
            with_rule(extras_view("checks:read")),
            without_rule(signing()),
        ]
    });
    vec![
        ("approve-set", page_for(&bot, &why, mixed())),
        (
            "approve-set-damaged",
            page_for(&bot, &why, vec![with_rule(ssh()), damaged()]),
        ),
        (
            "approve-set-one",
            page_for(&bot, &why, vec![with_rule(ssh())]),
        ),
        (
            "approve-set-twelve",
            page_for(&long_agent(), &long_goal(), twelve.collect()),
        ),
        ("pending-set", pending_with_set()),
    ]
}

/// The line of a permission on the card of a set has the warnings that its own card would have,
/// without its details open.
#[test]
fn each_permission_of_a_set_warns_in_its_line_on_pending() {
    let page = pending_with_set().into_string();
    let lines: Vec<&str> = page
        .split("<li data-member=")
        .skip(1)
        .map(|rest| rest.split_once("</li>").unwrap().0)
        .collect();
    let warnings: [&[&str]; 4] = [
        &["sensitive-line", "administration", "Can modify: "],
        &["Read-only"],
        &["Signs without asking"],
        &["Its current policy could not be read right now."],
    ];
    assert_eq!(lines.len(), warnings.len(), "{page}");
    for (line, warnings) in lines.iter().zip(warnings) {
        for warning in warnings {
            assert!(line.contains(warning), "{warning}: {line}");
        }
        // Read aloud as one text, the name and its warnings are still separate words.
        assert!(line.contains(r#"</span> <div class="marks">"#), "{line}");
    }
    assert!(!lines[1].contains("Can modify"), "{}", lines[1]);
}

/// The card of the request `n` in `page`.
fn card(page: &str, n: u8) -> &str {
    let (_, rest) = page.split_once(&format!("id=\"entry-{n}\"")).unwrap();
    rest.split_once("</section>").unwrap().0
}

/// A damaged request says so in its title, has nothing to choose and keeps the others as they are.
#[test]
fn a_damaged_request_of_a_set_can_only_be_left_out() {
    let asked = vec![with_rule(ssh()), damaged()];
    let page = page_for(&agent("bot"), &goal("x"), asked).into_string();
    let refused = card(&page, 2);
    assert!(
        refused.contains("a request that cannot be read"),
        "{refused}"
    );
    assert!(!refused.contains("<input"), "{refused}");
    assert_eq!(card(&page, 1).matches(r#"type="radio""#).count(), 3);
}

/// What cannot be approved says why, and has nothing to choose.
#[test]
fn an_entry_that_cannot_be_approved_says_why_and_offers_no_choice() {
    let page = page_for(&agent("bot"), &goal("x"), mixed()).into_string();
    let refused = card(&page, 4);
    assert!(refused.contains("unknown target"), "{refused}");
    assert!(!refused.contains("<input"), "{refused}");
    // Without a rule there are two choices, and the card says why.
    let no_rule = card(&page, 3);
    assert_eq!(no_rule.matches(r#"type="radio""#).count(), 2, "{no_rule}");
    assert!(no_rule.contains("no enrolled key"), "{no_rule}");
    assert_eq!(card(&page, 1).matches(r#"type="radio""#).count(), 3);
    assert!(!page.contains(" checked"), "nothing is chosen beforehand");
}
