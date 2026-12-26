//! Choosing what to allow of a GitHub token request, and the pages of an approval that
//! leaves some of it out.

use maud::Html;
use warden_broker_proto::github_permissions::{Permission, PermissionSet};
use warden_broker_proto::github_token::{GithubTokenAccess, GrantRepository};
use warden_broker_proto::{GrantAccess, Window};

use super::super::super::SCRIPT;
use super::super::super::choose::choice_in;
use super::super::approve::TOKEN;
use super::super::choose::{link, page, refused};
use super::github_fixtures::{
    LONG, REPO, TAP, access, github_token_policy, github_view, name, replaced, resolved, scope_of,
    scoped,
};
use super::{NOW, active, approve, grants, history, history_entries, idle};
use crate::requests::history::Details;
use crate::requests::{
    ApiPart, Choice, Destination, GithubPending, HistoryEntry, InstallationCheck, LEAVE_ONE,
    LeftOut, LinkHosts, PendingView, Resolution, StoredPermissions,
};

const REPOSITORIES: [(u64, &str); 10] = [
    (1001, REPO),
    (1002, TAP),
    (1003, LONG),
    (1004, "example-owner/api"),
    (1005, "example-owner/build-tools"),
    (1006, "example-owner/dashboard"),
    (1007, "example-owner/docs"),
    (1008, "example-owner/infrastructure"),
    (1009, "example-owner/mobile-app"),
    (1010, "example-owner/website"),
];

/// On top of the three of the default, `metadata:read` aside.
const EXTRAS: &str = "actions:write,administration:write,checks:read,deployments:write,\
                      metadata:read,packages:write,pages:write,secrets:read,statuses:write,\
                      workflows:write";

/// A request for 10 repositories and 12 permissions, as the most an owner has to read.
fn many() -> PendingView {
    let extras = PermissionSet::parse(EXTRAS).unwrap();
    let default = PermissionSet::legacy();
    let full = default.union(&extras);
    let mut github = resolved(
        REPOSITORIES
            .iter()
            .map(|(id, text)| scoped(*id, text, None))
            .collect(),
    );
    github.permissions = StoredPermissions {
        beyond_default: full.extras_beyond(&default).iter().collect(),
        full,
        left_out_before: Vec::new(),
    };
    github.extras = Some(extras.clone());
    let names = REPOSITORIES.iter().map(|(_, text)| name(text)).collect();
    let access = GithubTokenAccess::new(names, None, Some(extras)).unwrap();
    let mut view = github_view(access, Some(github));
    view.request.window = Window::M30;
    view
}

/// What is left of [`many`] with the first `repositories` and with `permissions`.
fn part_of_many(repositories: usize, permissions: &str) -> PendingView {
    let mut view = many();
    let github = view.github.as_mut().unwrap();
    let kept = PermissionSet::parse(permissions).unwrap();
    let left_out = |p: &Permission| !kept.covers(p);
    github.left_out = LeftOut {
        repositories: REPOSITORIES[repositories..]
            .iter()
            .map(|(id, text)| GrantRepository {
                name: name(text),
                id: *id,
            })
            .collect(),
        permissions: github.permissions.full.iter().filter(left_out).collect(),
    };
    github.resolution = Resolution::Resolved(
        REPOSITORIES[..repositories]
            .iter()
            .map(|(id, text)| scoped(*id, text, None))
            .collect(),
    );
    github.permissions.beyond_default.retain(|p| !left_out(p));
    github.permissions.full = kept;
    github.extras = None;
    view
}

pub(super) fn part() -> PendingView {
    part_of_many(3, "contents:write,issues:write,pull_requests:write")
}

/// All the repositories of [`many`] with the permissions of [`part`], which a live grant
/// of the agent already gives.
fn fewer_permissions() -> PendingView {
    let mut view = part_of_many(10, "contents:write,issues:write,pull_requests:write");
    let github = view.github.as_mut().unwrap();
    let mut grant = replaced(21, &REPOSITORIES);
    grant.permissions = github.permissions.full.clone();
    github.also_live = vec![grant];
    view
}

fn github(view: &PendingView) -> &GithubPending {
    view.github.as_ref().unwrap()
}

/// The choice that leaves [`part`].
fn choice() -> Choice {
    let permissions = ["contents:write", "issues:write", "pull_requests:write"];
    Choice {
        repositories: vec![1001, 1002, 1003],
        permissions: permissions.map(str::to_owned).to_vec(),
        ..Choice::default()
    }
}

fn choose(view: &PendingView, ticks: Option<&Choice>) -> Html {
    page(view, TOKEN, ticks)
}

const METHODS: &[&str] = &["GET", "HEAD", "POST", "DELETE"];

/// A request for every method of an API item.
fn api() -> PendingView {
    super::pending(
        super::agent("build-agent"),
        super::api_request(super::goal("Remove the old devices"), METHODS),
        super::api_destination(),
    )
}

/// What is left of [`api`] with `methods`.
pub(super) fn part_of_api(methods: &[&str]) -> PendingView {
    let mut view = api();
    let Destination::Api(policy) = &view.destination else {
        panic!("an API destination");
    };
    let kept: Vec<String> = methods.iter().map(|m| (*m).to_owned()).collect();
    let mut left_out: Vec<String> = METHODS
        .iter()
        .filter(|m| !methods.contains(m))
        .map(|m| (*m).to_owned())
        .collect();
    left_out.sort_unstable();
    let part = ApiPart {
        kept: policy.scope(Some(&kept), Some("/v1/devices/")).unwrap(),
        left_out,
    };
    view.api = Some(part);
    view
}

/// The pages of a choice for an API request.
fn api_pages() -> Vec<(&'static str, Html)> {
    let hosts = LinkHosts::default();
    vec![
        ("approve-api-methods", approve(&api(), &hosts, NOW)),
        ("choose-api-methods", choose(&api(), None)),
        (
            "approve-api-methods-part",
            approve(&part_of_api(&["GET", "HEAD"]), &hosts, NOW),
        ),
    ]
}

#[test]
fn every_method_has_a_tick_that_says_what_it_can_do() {
    let html = choose(&api(), None).into_string();
    assert_eq!(ticks(&html), (4, 4), "{html}");
    assert_eq!(html.matches(r#"<label class="choice">"#).count(), 4);
    assert_eq!(html.matches("Can modify.").count(), 2, "{html}");
    assert!(html.contains("GET does not bring HEAD"), "{html}");
    assert!(
        html.contains("https://api.example.com/v1/devices/"),
        "{html}"
    );
    for never in ["<script", "Approve once", r#"id="approve""#] {
        assert!(!html.contains(never), "{never}: {html}");
    }
}

#[test]
fn the_page_of_fewer_methods_says_so_and_sends_what_it_keeps() {
    let view = part_of_api(&["GET", "HEAD"]);
    let html = approval(&view);
    assert!(html.contains("You are leaving out"), "{html}");
    assert!(html.contains("<code><bdi>DELETE</bdi></code>"), "{html}");
    assert!(html.contains(" Read-only"), "{html}");
    assert!(!html.contains("Can modify"), "{html}");
    let keep = html.split(r#"data-keep=""#).nth(1).unwrap();
    let keep = keep.split('"').next().unwrap().replace("&quot;", "\"");
    let sent: Choice = serde_json::from_str(&keep).unwrap();
    assert_eq!(sent.methods, ["GET", "HEAD"]);
    let change = html.split("/choose?").nth(1).unwrap();
    let change = change.split('"').next().unwrap().replace("&amp;", "&");
    assert_eq!(choice_in(Some(&change)), Ok(Some(sent)));
    assert!(!html.contains(r#"id="set-up-rule""#), "{html}");
    assert!(html.contains(&format!(r#"data-target="{}""#, view.destination_digest())));
    let modifies = approval(&part_of_api(&["GET", "POST"]));
    assert!(modifies.contains("Can modify: POST"), "{modifies}");
}

/// A client that needs every repository, and two extras that hold the approval up.
fn fixed() -> PendingView {
    let mut view = many();
    let github = view.github.as_mut().unwrap();
    github.accepts_partial = false;
    github.not_allowed = vec!["secrets:read".parse().unwrap()];
    github.installation = InstallationCheck::Missing(vec!["pages:write".parse().unwrap()]);
    view
}

fn granted_in_part() -> crate::requests::ActiveGrant {
    let part = part();
    let set = github(&part).permissions.full.clone();
    let grant = github_token_policy().grant(scope_of(&REPOSITORIES[..3]), set, None);
    let mut grant = active(14, many().request, GrantAccess::GithubToken(grant));
    grant.withheld = github(&part).left_out.told();
    grant
}

/// A request approved in part whose grant is live, and one whose grant was revoked.
fn past_in_part() -> Vec<HistoryEntry> {
    let details = Details {
        grant: Some(super::id(14)),
        withheld: github(&part()).left_out.told(),
        grant_expires: Some(NOW + 1_800),
        ..Details::default()
    };
    let mut entries = history_entries();
    entries.truncate(2);
    for entry in &mut entries {
        entry.request = many().request;
        entry.details = details.clone();
        "approved".clone_into(&mut entry.status);
    }
    "revoked".clone_into(&mut entries[1].status);
    entries[1].details.revoked_at = Some(NOW - 60);
    entries
}

/// The pages of a choice, for the checks of every page and the screenshots.
pub(super) fn choose_pages() -> Vec<(&'static str, Html)> {
    let hosts = LinkHosts::default();
    let live = vec![granted_in_part()];
    let again = link(TOKEN, Some(&choice()));
    vec![
        ("approve-github-token-many", approve(&many(), &hosts, NOW)),
        ("choose-github-token", choose(&many(), None)),
        (
            "choose-github-token-changed",
            choose(&many(), Some(&choice())),
        ),
        ("choose-github-token-fixed", choose(&fixed(), None)),
        (
            "choose-github-token-refused",
            refused(LEAVE_ONE, TOKEN, Some(&again)),
        ),
        ("approve-github-token-part", approve(&part(), &hosts, NOW)),
        (
            "approve-github-token-fewer-permissions",
            approve(&fewer_permissions(), &hosts, NOW),
        ),
        (
            "grants-github-token-part",
            grants(&live, &idle(&live), &hosts, NOW, 0),
        ),
        (
            "history-github-token-part",
            history(&past_in_part(), &hosts),
        ),
    ]
    .into_iter()
    .chain(api_pages())
    .collect()
}

fn approval(view: &PendingView) -> String {
    approve(view, &LinkHosts::default(), NOW).into_string()
}

/// How many ticks `html` has, and how many of them are set.
fn ticks(html: &str) -> (usize, usize) {
    let boxes: Vec<&str> = html
        .split(r#"<input type="checkbox""#)
        .skip(1)
        .map(|rest| rest.split('>').next().unwrap())
        .collect();
    let set = boxes.iter().filter(|b| b.contains(" checked")).count();
    (boxes.len(), set)
}

#[test]
fn every_item_has_a_tick_and_nothing_can_be_approved_there() {
    let html = choose(&many(), None).into_string();
    assert_eq!(ticks(&html), (22, 22), "{html}");
    // Each in a label, which names it and makes the whole row a target.
    assert_eq!(html.matches(r#"<label class="choice">"#).count(), 22);
    assert!(
        html.contains(&format!(
            r#"<form action="/approve/{TOKEN}" method="get" autocomplete="off"><input type="hidden" name="trim" value="1">"#
        )),
        "{html}"
    );
    assert!(html.contains(r#"<button class="btn approve" type="submit">Review</button>"#));
    assert_eq!(html.matches("<button").count(), 1, "{html}");
    for never in [
        "<script",
        "Approve once",
        r#"id="approve""#,
        r#"value="metadata:read""#,
    ] {
        assert!(!html.contains(never), "{never}: {html}");
    }
    // A sensitive permission says what it can do, on its own row.
    assert_eq!(html.matches("Sensitive: can ").count(), 3, "{html}");
    assert_eq!(html.matches("Beyond the default.").count(), 9, "{html}");
}

#[test]
fn an_earlier_choice_sets_the_ticks() {
    let html = choose(&many(), Some(&choice())).into_string();
    assert_eq!(ticks(&html), (22, 6), "{html}");
    for set in [
        r#"name="r" value="1003" checked>"#,
        r#"name="p" value="issues:write" checked>"#,
        r#"name="r" value="1004">"#,
        r#"name="p" value="workflows:write">"#,
    ] {
        assert!(html.contains(set), "{set}: {html}");
    }
}

/// Its repositories are sent whatever the choice, and what holds the approval up is said
/// where it can be unticked.
#[test]
fn a_client_that_needs_every_repository_has_them_fixed() {
    let html = choose(&fixed(), Some(&choice())).into_string();
    assert!(
        html.contains("This agent\u{2019}s warden cannot use a grant with fewer repositories."),
        "{html}"
    );
    let fixed_tick =
        r#"<input type="checkbox" checked disabled aria-describedby="repositories-fixed">"#;
    assert_eq!(html.matches(fixed_tick).count(), 10, "{html}");
    let sent = r#"<input type="hidden" name="r" value=""#;
    assert_eq!(html.matches(sent).count(), 10, "{html}");
    assert_eq!(ticks(&html), (22, 13), "{html}");
    assert!(
        html.contains("Not on your list of allowed extras"),
        "{html}"
    );
    assert!(html.contains("The App does not hold this on GitHub"));
}

#[test]
fn the_page_of_a_part_says_what_is_left_out_and_sends_what_it_keeps() {
    let view = part();
    let html = approval(&view);
    assert!(html.contains("You are leaving out"), "{html}");
    assert!(html.contains("3 of the 10 repositories asked for"));
    assert!(html.contains("Can push and merge on these 3 repositories"));
    assert!(html.contains("<code><bdi>example-owner/website</bdi></code>"));
    assert!(html.contains(r#"<code class="perm sensitive">workflows: write</code>"#));
    assert!(html.contains(&format!(r#"data-target="{}""#, view.destination_digest())));
    let keep = html.split(r#"data-keep=""#).nth(1).unwrap();
    let keep = keep.split('"').next().unwrap().replace("&quot;", "\"");
    assert_eq!(serde_json::from_str::<Choice>(&keep).unwrap(), choice());
    assert!(SCRIPT.contains("keep: approval.dataset.keep && JSON.parse(approval.dataset.keep)"));
    // The way back has the same ticks.
    let change = html.split("/choose?").nth(1).unwrap();
    let change = change.split('"').next().unwrap().replace("&amp;", "&");
    assert_eq!(choice_in(Some(&change)), Ok(Some(choice())));
    assert!(html.contains(&format!(
        r#"<a class="text-link" href="/approve/{TOKEN}">Back to everything asked</a>"#
    )));
    // A rule matches a whole request.
    assert!(!html.contains(r#"id="set-up-rule""#), "{html}");
    assert!(html.contains(r#"id="no-rule""#), "{html}");
    assert!(html.contains(r#"id="approve""#), "{html}");
}

/// The top of the page, which is all a phone shows at first, says what kind of part it is.
#[test]
fn the_chip_of_a_part_says_what_there_is_less_of() {
    let chip = |view: &PendingView| {
        let html = approval(view);
        let rest = html.split_once(r#"<p class="notice-count">"#).unwrap().1;
        rest.split_once("</p>").unwrap().0.to_owned()
    };
    let permissions = "contents:write,issues:write,pull_requests:write";
    let all = github(&many()).permissions.full.to_string();
    assert_eq!(
        chip(&part_of_many(3, &all)),
        "3 of the 10 repositories asked for"
    );
    assert_eq!(
        chip(&part_of_many(10, permissions)),
        "Fewer permissions than asked for"
    );
    assert_eq!(
        chip(&part()),
        "3 of the 10 repositories asked for, with fewer permissions"
    );
    assert_eq!(chip(&many()), "This request covers 10 repositories");
}

#[test]
fn a_whole_request_offers_a_choice_when_there_is_one() {
    let html = approval(&many());
    assert!(
        html.contains(&format!(
            r#"<a class="text-link" href="/approve/{TOKEN}/choose">Choose what to allow</a>"#
        )),
        "{html}"
    );
    assert!(!html.contains("data-keep"), "{html}");
    assert!(!html.contains("You are leaving out"), "{html}");
    assert!(html.contains(r#"id="set-up-rule""#), "{html}");

    let mut one = resolved(vec![scoped(1001, REPO, None)]);
    one.permissions.full = PermissionSet::parse("contents:read").unwrap();
    let view = github_view(access(&[REPO], None), Some(one));
    assert!(!approval(&view).contains("/choose"));
}

/// Denying costs nothing only if one live grant gives all that is left.
#[test]
fn says_when_a_live_grant_already_gives_what_is_left() {
    const SAYS: &str = "already has a grant for all that is left";
    let held = |list: &[(u64, &str)], permissions: &str| {
        let mut view = part_of_many(2, "contents:write,issues:write");
        let mut grant = replaced(21, list);
        grant.permissions = PermissionSet::parse(permissions).unwrap();
        view.github.as_mut().unwrap().also_live = vec![grant];
        approval(&view)
    };
    let all = "contents:write,issues:write,pages:write";
    assert!(held(&REPOSITORIES[..3], all).contains(SAYS));
    assert!(!held(&REPOSITORIES[..1], all).contains(SAYS));
    assert!(!held(&REPOSITORIES[..3], "contents:write").contains(SAYS));
    // The same name for another repository.
    assert!(!held(&[(1001, REPO), (2002, TAP)], all).contains(SAYS));
}

#[test]
fn access_and_history_say_what_was_not_granted() {
    let live = vec![granted_in_part()];
    let access = grants(&live, &idle(&live), &LinkHosts::default(), NOW, 0).into_string();
    let past = history(&past_in_part(), &LinkHosts::default()).into_string();
    for (html, times) in [(&access, 1), (&past, 2)] {
        assert_eq!(html.matches("Approved in part").count(), times, "{html}");
        assert_eq!(html.matches("Not granted: ").count(), times, "{html}");
        assert!(html.contains("<bdi>example-owner/website</bdi>"), "{html}");
        assert!(html.contains("workflows: write"), "{html}");
    }
}
