//! What the pages say of a rule for the next releases of a repository.

use maud::Html;
use warden_broker_proto::{Access, CreateRequest, Window};

use super::super::{access, automatic, rule_changes, sets};
use super::automatic_fixtures::linked;
use super::release_fixtures::{KEY, release_policy};
use super::signing_fixtures::{signing_destination, signing_request};
use super::{LinkHosts, NOW, agent, approve, fingerprint, goal, history, id};
use crate::approval::pages::format::utc_parts;
use crate::approver::display::rule_in_words;
use crate::requests::automatic::{
    CurrentSettings, Eligibility, ReleasePermissionTerms, ReleasesScope, Rule, RuleScope,
    RuleTarget, page_fixture, releases_example,
};
use crate::requests::history::Details;
use crate::requests::{
    Destination, HistoryEntry, PendingEntry, PendingList, PendingSet, PendingView, ReleaseSettings,
    SetEntry, SetReview,
};

/// A saved rule for 3 releases that gave one of them.
fn saved_rule() -> Rule {
    let mut rule = page_fixture().0;
    rule.scope.target = RuleTarget::Releases(releases_example(3));
    rule.scope.cap = Window::D1;
    rule.scope.expires_at = Some(NOW + 7 * 86_400);
    rule.releases_given = 1;
    rule
}

pub(super) fn pages() -> Vec<(&'static str, Html)> {
    let saved = automatic::saved(&[saved_rule()], NOW);
    vec![
        (
            "access-release-rule",
            access(&[], &[], &LinkHosts::default(), NOW, 0, &saved),
        ),
        ("automatic-release-edit", edit_form(&saved_rule())),
        ("automatic-release-review", edit_review(1, 3)),
        ("approve-release-ahead", ahead(None)),
        ("approve-release-ahead-replaces", ahead(Some(saved_rule()))),
        ("approve-release-ahead-plain-token", ahead_plain_token()),
        ("approve-release-ahead-set", ahead_in_set()),
        ("pending-release-ahead", ahead_pending()),
        ("pending-release-unavailable", unavailable()),
        ("pending-release-set", pending_set()),
        ("approve-release-set", approval_set()),
        ("history-release-ahead", ahead_history()),
    ]
}

const AGENT_REASON: &str = "Ship the fixes of this week as they are merged";

fn ahead_request() -> CreateRequest {
    CreateRequest {
        goal: goal(AGENT_REASON),
        access: Access::ReleasePermission {
            repository: releases_example(2).repository,
            count: releases_example(2).count,
        },
        window: Window::D1,
        session: None,
        link: None,
    }
}

/// What approving the next 2 releases saves for the agent with `key`, in the place of `replaces`.
fn ahead_for_key(key: String, replaces: Option<Rule>) -> Destination {
    let (scope, settings) = (releases_example(2), release_policy().settings);
    let terms = ReleasePermissionTerms::new(key, scope, settings, replaces).unwrap();
    Destination::ReleasePermission(Box::new(terms))
}

/// [`ahead_for_key`] of an agent with a signing key.
fn ahead_destination(replaces: Option<Rule>) -> Destination {
    ahead_for_key(saved_rule().scope.key_fingerprint, replaces)
}

fn ahead_view(replaces: Option<Rule>) -> PendingView {
    PendingView {
        id: id(1),
        agent: agent("build-agent"),
        fingerprint: fingerprint(1),
        request: ahead_request(),
        destination: ahead_destination(replaces),
        expires_at: NOW + 240,
        release: None,
        github: None,
        api: None,
        operation: None,
        is_left: false,
    }
}

fn ahead(replaces: Option<Rule>) -> Html {
    approve(&ahead_view(replaces), &LinkHosts::default(), NOW)
}

/// The page for an agent with a bearer key, whose request also replaces a rule: the most that there
/// is to warn of.
fn ahead_plain_token() -> Html {
    let mut view = ahead_view(None);
    let key = format!("token:{}", "Ef5".repeat(14) + "z");
    view.destination = ahead_for_key(key, Some(saved_rule()));
    approve(&view, &LinkHosts::default(), NOW)
}

/// The page of a set with this permission, for which there is no Always approve.
fn ahead_in_set() -> Html {
    let view = ahead_view(Some(saved_rule()));
    let set = SetReview {
        id: id(99),
        agent: view.agent.clone(),
        expires_at: NOW + 240,
        entries: vec![SetEntry {
            id: view.id.clone(),
            fingerprint: Some(view.fingerprint.clone()),
            request: Some(view.request.clone()),
            view: Ok(view),
        }],
    };
    let offers = [Err(Eligibility::SavesItsRule.reason_in_set().unwrap())];
    sets::page(&set, &[None], &offers, &LinkHosts::default(), NOW)
}

fn ahead_pending() -> Html {
    super::super::pending(&[entry(ahead_view(None))], &LinkHosts::default(), NOW)
}

fn entry(view: PendingView) -> PendingEntry {
    PendingEntry {
        id: view.id,
        agent: view.agent,
        fingerprint: view.fingerprint,
        request: view.request,
        destination: Some(view.destination),
        expires_at: view.expires_at,
        is_left: false,
    }
}

fn unavailable() -> Html {
    let mut alone = entry(ahead_view(None));
    alone.destination = None;
    super::super::pending(&[alone], &LinkHosts::default(), NOW)
}

/// The signing request keeps the set open after the release request ends.
fn together() -> [PendingView; 2] {
    let signing = PendingView {
        id: id(2),
        fingerprint: fingerprint(2),
        request: CreateRequest {
            goal: goal(AGENT_REASON),
            ..signing_request()
        },
        destination: signing_destination(),
        ..ahead_view(None)
    };
    [ahead_view(None), signing]
}

fn pending_set() -> Html {
    let list = PendingList {
        sets: vec![PendingSet {
            id: id(99),
            entries: together().into_iter().map(entry).collect(),
        }],
        ..PendingList::default()
    };
    super::super::pending_page(&list, &LinkHosts::default(), NOW)
}

fn approval_set() -> Html {
    let set = SetReview {
        id: id(99),
        agent: agent("build-agent"),
        expires_at: NOW + 240,
        entries: together()
            .into_iter()
            .map(|view| SetEntry {
                id: view.id.clone(),
                fingerprint: Some(view.fingerprint.clone()),
                request: Some(view.request.clone()),
                view: Ok(view),
            })
            .collect(),
    };
    let offers = [
        Err(Eligibility::SavesItsRule.reason_in_set().unwrap()),
        Err("the agent has no enrolled key".to_owned()),
    ];
    sets::page(&set, &[None, None], &offers, &LinkHosts::default(), NOW)
}

/// Requests for 2 releases: one that the owner approved for `approved` of them, if that can be read,
/// and one that they denied.
fn history_of(approved: Option<u8>) -> Html {
    let entry = |n, status: &str, details| HistoryEntry {
        id: id(n),
        agent: agent("build-agent"),
        fingerprint: fingerprint(n),
        request: ahead_request(),
        status: status.to_owned(),
        created_at: NOW - 600,
        granted_secs: None,
        details,
    };
    let saved = Details {
        saved_rule: Some(linked(saved_rule().id)),
        saved_releases: approved.map(|count| count.try_into().unwrap()),
        ..Details::default()
    };
    let entries = [
        entry(11, "approved", saved),
        entry(12, "denied", Details::default()),
    ];
    history(&entries, &LinkHosts::default())
}

fn ahead_history() -> Html {
    history_of(Some(1))
}

#[test]
fn history_says_how_many_releases_the_owner_approved() {
    let asked = "<code>the next 2 releases of example-owner/example-repo</code>";
    for (approved, said) in [
        (
            Some(1),
            "<code>the next release of example-owner/example-repo</code>",
        ),
        (None, "<code>releases of example-owner/example-repo</code>"),
    ] {
        let page = history_of(approved).into_string();
        assert!(page.contains(said), "{said}: {page}");
        // That of the denied one.
        assert_eq!(page.matches(asked).count(), 1, "{page}");
    }
}

/// The form to edit `rule`.
fn edit_form(rule: &Rule) -> Html {
    automatic::page(&[], &[], Some(rule), NOW, None)
}

/// The review of an edit of [`saved_rule`], which gave `given` of its releases, that approves
/// `count` more.
fn edit_review(given: i64, count: u8) -> Html {
    let mut rule = saved_rule();
    rule.releases_given = given;
    let mut plan = page_fixture().1;
    let mut scope = rule.scope.clone();
    scope.target = RuleTarget::Releases(releases_example(count));
    plan.scopes = vec![scope];
    automatic::review(&plan.replacing(rule, None), "reviewed", "{}", None)
}

const ENDS_GRANTS: &str = "Saving this ends the release grants that the rule gave. A release in \
                           progress stops, and its remaining steps need your approval.";

#[test]
fn the_form_asks_for_a_number_and_an_end() {
    let form = |given| {
        let mut rule = saved_rule();
        rule.releases_given = given;
        edit_form(&rule).into_string()
    };
    let page = form(1);
    for said in [
        "for=\"rule-releases\">Releases left from now on</label>",
        "type=\"number\" min=\"1\" max=\"20\" required value=\"2\">",
        "for=\"rule-end\">End date, in your local time</label>",
        "<input type=\"hidden\" name=\"cap\"",
        ENDS_GRANTS,
    ] {
        assert!(page.contains(said), "{said}: {page}");
    }
    let (_, end) = page.split_once("id=\"rule-end\"").unwrap();
    let (end, _) = end.split_once('>').unwrap();
    assert!(end.ends_with(" required"), "{end}");
    for unsaid in ["(optional)", "Longest approval", "id=\"rule-cap\""] {
        assert!(!page.contains(unsaid), "{unsaid}: {page}");
    }
    // None is left, and the field takes no zero.
    assert!(form(3).contains("required value=\"1\">"));
}

/// The number approved can stay the same and still give a release more, or change and give none.
#[test]
fn the_review_of_an_edit_compares_what_is_left() {
    for (given, count, change) in [
        (1, 3, Some(("2", "3"))),
        (3, 3, Some(("0", "3"))),
        (1, 2, None),
    ] {
        let page = edit_review(given, count).into_string();
        let row = change.map(|(old, new)| {
            format!(
                "<p class=\"detail\"><bdi>Releases left</bdi></p><p>From <code><bdi>{old}</bdi>\
                 </code> to <code><bdi>{new}</bdi></code></p>"
            )
        });
        match row {
            Some(row) => assert!(page.contains(&row), "{row}: {page}"),
            None => assert!(!page.contains("From <code>"), "{page}"),
        }
        assert_eq!(
            page.contains("Nothing changed."),
            change.is_none(),
            "{given} {count}: {page}"
        );
    }
}

#[test]
fn the_review_of_an_edit_says_what_was_left_and_what_ends() {
    let page = edit_review(1, 3).into_string();
    for said in [
        "The next 3 releases",
        "Releases left on the saved rule: 2. The new number counts from now on.",
        ENDS_GRANTS,
        "Each release gets one grant. After a failed step, or once that grant ended, the agent \
         asks you.",
    ] {
        assert!(page.contains(said), "{said}: {page}");
    }
    assert!(!page.contains("Matching requests are approved"), "{page}");
}

/// Its one heading names the agent and the repository.
#[test]
fn the_agent_has_no_heading_of_its_own() {
    let card = automatic::saved(&[saved_rule()], NOW).into_string();
    assert!(!card.contains("<h2><bdi>build-agent</bdi></h2>"), "{card}");
    let heading = "<h2><bdi>build-agent</bdi> can release <bdi>example-owner/example-repo</bdi>";
    assert!(card.contains(heading), "{card}");
}

#[test]
fn the_saved_rule_says_how_many_are_left_and_warns() {
    let card = automatic::saved(&[saved_rule()], NOW).into_string();
    for said in [
        "2 of 3 releases left",
        "example-owner/example-repo",
        "You will not see a release before it is made",
        "Until ",
    ] {
        assert!(card.contains(said), "{said}: {card}");
    }
    for unsaid in ["each time", "lasts longer than an hour"] {
        assert!(!card.contains(unsaid), "{unsaid}: {card}");
    }
}

/// The review of a rule, of which no release was made yet.
#[test]
fn a_review_names_the_number_and_only_the_steps_that_there_are() {
    let review = |scope: &RuleScope| {
        let mut plan = page_fixture().1;
        plan.scopes = vec![scope.clone()];
        automatic::review(&plan, "reviewed", "{}", None).into_string()
    };
    let mut scope = saved_rule().scope;
    let page = review(&scope);
    for said in [
        "The next 3 releases",
        "Each one: sign and create the tag, sign ",
        ", publish the draft.",
    ] {
        assert!(page.contains(said), "{said}: {page}");
    }
    for unsaid in ["each time", "lasts longer than an hour"] {
        assert!(!page.contains(unsaid), "{unsaid}: {page}");
    }

    let mut one = releases_example(1);
    one.manifest = None;
    one.publish = false;
    scope.target = RuleTarget::Releases(one);
    let page = review(&scope);
    for said in [
        "<p>The next release</p>",
        "Each one: sign and create the tag.</p>",
    ] {
        assert!(page.contains(said), "{said}: {page}");
    }
}

#[test]
fn a_list_says_how_many_releases_the_rule_is_for() {
    let mut scope = saved_rule().scope;
    let said = rule_in_words(&scope);
    let start = "build-agent can make 3 releases of example-owner/example-repo, until ";
    assert!(said.starts_with(start));
    scope.target = RuleTarget::Releases(releases_example(1));
    let said = rule_in_words(&scope);
    assert!(said.contains("can make 1 release of "));
}

/// The section that compares the saved rule, before it gave a release, with what `change` makes of
/// it.
fn changed(change: impl FnOnce(&mut ReleasesScope)) -> String {
    let old = saved_rule().scope;
    let mut target = releases_example(3);
    change(&mut target);
    let mut new = old.clone();
    new.target = RuleTarget::Releases(target);
    let current = CurrentSettings::Release {
        signing_key: "SHA256:example".to_owned(),
        settings: ReleaseSettings {
            tagger_name: "Release Bot".to_owned(),
            tagger_email: "release@example.com".to_owned(),
            manifest: None,
            app_id: "987654".to_owned(),
        },
    };
    rule_changes::section(&old, &new, Some(&current), Some(3)).into_string()
}

#[test]
fn a_new_version_lists_what_changed() {
    // Up to the apostrophe, whatever its escape.
    const ELSE: &str = "Something else in the release key";
    const COMPARE: &str = "Compare what is set now with what you expect";

    assert!(changed(|_| {}).contains("Nothing changed."));

    let count = changed(|new| new.count = 5.try_into().unwrap());
    assert!(count.contains("<bdi>Releases left</bdi>"), "{count}");
    assert!(!count.contains(ELSE) && !count.contains(COMPARE), "{count}");

    // The number is not in the digest, so it does not explain another one.
    let hidden = changed(|new| {
        new.count = 5.try_into().unwrap();
        new.destination_digest = "5".repeat(64);
    });
    assert!(
        hidden.contains(ELSE) && hidden.contains("987654"),
        "{hidden}"
    );

    let listed = changed(|new| {
        new.destination_digest = "5".repeat(64);
        new.key_fingerprint = "SHA256:another".to_owned();
        new.manifest = None;
        new.publish = false;
    });
    for what in [
        "Signing key",
        "Manifest file pattern",
        "Publishes the draft",
    ] {
        assert!(
            listed.contains(&format!("<bdi>{what}</bdi>")),
            "{what}: {listed}"
        );
    }
    // What else may have changed with these is there to compare.
    assert!(
        !listed.contains(ELSE) && listed.contains(COMPARE),
        "{listed}"
    );
}

#[test]
fn the_page_says_what_is_approved_unseen() {
    let page = ahead(None).into_string();
    for said in [
        "The next 2 releases</span> of ",
        "example-owner/example-repo",
        KEY,
        "You will not see a release before it is made",
        "Only commits on the default branch",
        "id=\"release-count\"",
        // A browser must not fill in another number than the page says.
        "type=\"number\" min=\"1\" max=\"20\" required value=\"2\" autocomplete=\"off\" \
         aria-describedby=\"release-range\">",
        "<p class=\"detail\" id=\"release-range\">From 1 to 20.</p>",
        "Without asking you for",
        "The rule ends this long after you approve.",
        "aria-label=\"Approve with passkey\"",
    ] {
        assert!(page.contains(said), "{said}: {page}");
    }
    for unsaid in [
        "Approve once",
        "Always approve…",
        "replaces your rule",
        "Without asking you, whatever else",
    ] {
        assert!(!page.contains(unsaid), "{unsaid}: {page}");
    }
    let order = [
        "</h1>",
        "The next 2 releases</span>",
        "You will not see a release before it is made",
        "Only commits on the default branch",
        "id=\"release-count\"",
        AGENT_REASON,
    ]
    .map(|part| page.find(part).unwrap_or_else(|| panic!("{part}: {page}")));
    assert!(order.is_sorted(), "{order:?}: {page}");
}

#[test]
fn the_page_warns_of_a_plain_token_beside_the_other_warning() {
    let page = ahead_plain_token().into_string();
    let order = [
        "You will not see a release before it is made",
        "<p class=\"danger-note\">",
        "This agent uses a plain token.",
        "Only commits on the default branch",
    ]
    .map(|part| page.find(part).unwrap_or_else(|| panic!("{part}: {page}")));
    assert!(order.is_sorted(), "{order:?}: {page}");
    let page = ahead(None).into_string();
    assert!(!page.contains("plain token"), "{page}");
}

#[test]
fn the_page_says_what_it_replaces() {
    const START: &str = "Approving this replaces your rule for this repository, which ";
    const CARRIES: &str = "Nothing carries over. Release grants that it gave end: a release in \
                           progress stops, and its remaining steps need your approval.";
    let mut enabled = saved_rule();
    enabled.releases_given = 2;
    let (mut paused, mut review) = (enabled.clone(), enabled.clone());
    paused.state = "paused".to_owned();
    review.state = "needs_review".to_owned();
    // What it had left is of no use, whatever its state.
    let (mut ended, mut ended_paused) = (enabled.clone(), paused.clone());
    ended.scope.expires_at = Some(NOW);
    ended_paused.scope.expires_at = Some(NOW);
    let (date, time) = utc_parts(NOW + 7 * 86_400);
    let (ended_on, ended_at) = utc_parts(NOW);
    let has_ended = format!("ended {ended_on} {ended_at}.");
    for (rule, which) in [
        (
            enabled,
            format!("has 1 of 3 releases left and ends {date} {time}."),
        ),
        (paused, "is paused and has 1 of 3 releases left.".to_owned()),
        (
            review,
            "needs your review and has 1 of 3 releases left.".to_owned(),
        ),
        (ended, has_ended.clone()),
        (ended_paused, has_ended),
    ] {
        let page = ahead(Some(rule)).into_string();
        let said = format!("{START}{which} {CARRIES}");
        assert!(page.contains(&said), "{said}: {page}");
        let replaced = page.find(START).unwrap();
        let count = page.find("id=\"release-count\"").unwrap();
        assert!(replaced < count, "{page}");
    }
}

/// A set has no field for the number, and its Approve saves the rule.
#[test]
fn a_set_shows_the_number_as_text() {
    let page = ahead_in_set().into_string();
    for said in [
        "The next 2 releases</span>",
        "Saves the rule, which ends this long after you approve.",
        "You will not see a release before it is made",
        "Approving this replaces your rule for this repository",
    ] {
        assert!(page.contains(said), "{said}: {page}");
    }
    for unsaid in [
        "id=\"release-count\"",
        "each for up to",
        "For the duration above.",
    ] {
        assert!(!page.contains(unsaid), "{unsaid}: {page}");
    }
}
