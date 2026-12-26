//! Choosing what to allow of a GitHub token request or an API request: the page with a tick
//! for each item, and what the other pages say of an approval that leaves some out. Nothing
//! is approved here: the ticks lead to the approval page of what is left, which the server
//! writes.

use maud::{Html, html};
use url::form_urlencoded::Serializer;
use warden_broker_proto::github_permissions::{Permission, sensitive_meaning};
use warden_broker_proto::{AgentName, READ_ONLY_METHODS, Withheld};

use super::end_states::{Chip, end_state_parts};
use super::format::utc_parts;
use super::github_token::permission;
use super::{layout, warning_icon};
use crate::policy::{ApiScope, is_known_method};
use crate::requests::{
    Choice, Destination, GithubPending, InstallationCheck, PendingView, ReplacedGrant, Resolution,
    ScopedRepository,
};

/// The approval page of the whole request behind `token`.
fn whole(token: &str) -> String {
    format!("/approve/{token}")
}

/// The choose page of the request behind `token`, with the ticks of `choice`, or with
/// everything ticked.
pub(in crate::approval) fn link(token: &str, choice: Option<&Choice>) -> String {
    let page = format!("/approve/{token}/choose");
    let Some(choice) = choice else {
        return page;
    };
    let query = format!("{page}?");
    let start = query.len();
    let mut query = Serializer::for_suffix(query, start);
    query.append_pair("trim", "1");
    for id in &choice.repositories {
        query.append_pair("r", &id.to_string());
    }
    for permission in &choice.permissions {
        query.append_pair("p", permission);
    }
    for method in &choice.methods {
        query.append_pair("m", method);
    }
    query.finish()
}

fn repositories(github: &GithubPending) -> &[ScopedRepository] {
    match &github.resolution {
        Resolution::Resolved(list) => list,
        Resolution::NotAccessible => &[],
    }
}

/// The permissions that can be left out: all but `metadata:read`, which GitHub requires.
fn permissions(github: &GithubPending) -> impl Iterator<Item = Permission> + '_ {
    let all = github.permissions.full.iter();
    all.filter(|p| p.name() != "metadata")
}

/// The choice that leaves what the page of a part shows; `None` on any other page.
fn kept(view: &PendingView) -> Option<Choice> {
    if let Some(part) = &view.api {
        return Some(Choice {
            methods: part.kept.method_names(),
            ..Choice::default()
        });
    }
    let github = view.github.as_ref().filter(|g| !g.left_out.is_empty())?;
    Some(Choice {
        repositories: repositories(github).iter().map(|r| r.id).collect(),
        permissions: permissions(github).map(|p| p.to_string()).collect(),
        ..Choice::default()
    })
}

/// What the page of `view` leaves out; `None` when that is nothing.
fn left_out(view: &PendingView) -> Option<Withheld> {
    if let Some(part) = &view.api {
        return Some(Withheld {
            methods: part.left_out.clone(),
            ..Withheld::default()
        });
    }
    view.github.as_ref()?.left_out.told()
}

/// Whether the page of `view` is of a part of the request.
pub(super) fn is_part(view: &PendingView) -> bool {
    left_out(view).is_some()
}

/// Whether the request of `view` renews a grant without a part of the default that the
/// owner left out before.
pub(super) fn lacks_default(view: &PendingView) -> bool {
    let github = view.github.as_ref();
    github.is_some_and(|github| !github.permissions.left_out_before.is_empty())
}

/// What the script sends back as `keep`: exactly what the page shows, when that is not
/// all that was asked.
pub(super) fn keep(view: &PendingView) -> Option<String> {
    let Choice {
        repositories,
        permissions,
        methods,
    } = kept(view)?;
    let mut keep = serde_json::json!({"repositories": repositories, "permissions": permissions});
    if !methods.is_empty() {
        keep["methods"] = methods.into();
    }
    Some(keep.to_string())
}

/// The live grant of the agent that already gives all that `github` does, the one that
/// ends last if there are several. A grant for scheduled reads is not one: no other
/// request gets a token from it.
fn already_held(github: &GithubPending) -> Option<&ReplacedGrant> {
    let grants = github.replaces.iter().chain(&github.also_live);
    grants
        .filter(|grant| !grant.scheduled)
        .filter(|grant| {
            grant.permissions.covers_all(&github.permissions.full)
                && repositories(github).iter().all(|r| {
                    let mut held = grant.scope.list().iter();
                    held.any(|held| held.id == r.id && held.name.matches(&r.name))
                })
        })
        .max_by_key(|grant| grant.not_after)
}

/// What the approval page says of the choice: the way to make one or, on the page of a
/// part of the request, what is left out and the ways to change that.
pub(super) fn on_approval(view: &PendingView, token: &str) -> Html {
    html! {
        @if let Some(withheld) = left_out(view) {
            div.left-out {
                strong { "You are leaving out" }
                ul {
                    @if !withheld.repositories.is_empty() {
                        li { "Repositories: " (repository_names(&withheld, "")) }
                    }
                    @if withheld.permissions.is_some() {
                        li { "Permissions: " (permission_names(&withheld)) }
                    }
                    @if !withheld.methods.is_empty() {
                        li { "Methods: " (method_names(&withheld)) }
                    }
                }
            }
            @if let Some(github) = &view.github { (nothing_new(&view.agent, github)) }
            div.choice-links {
                a.text-link href=(link(token, kept(view).as_ref())) { "Change" }
                a.text-link href=(whole(token)) { "Back to everything asked" }
            }
        } @else if view.offers_choice() {
            div.choice-links {
                a.text-link href=(link(token, None)) { "Choose what to allow" }
            }
        }
    }
}

/// Says that denying costs the agent nothing, when it does not.
fn nothing_new(agent: &AgentName, github: &GithubPending) -> Html {
    html! {
        @if let Some(grant) = already_held(github) {
            @let (date, time) = utc_parts(grant.not_after);
            p.already-held {
                bdi { (agent) } " already has a grant for all that is left, until "
                (date) " " (time) ". If you deny this request, it keeps that grant."
            }
        }
    }
}

/// `names`, comma separated, and `end` after the last. Each is in one box with what
/// follows it, so that no line starts with a comma.
fn in_boxes(names: &[Html], end: &str) -> Html {
    html! {
        @for (i, name) in names.iter().enumerate() {
            @if i > 0 { " " }
            span.name { (name) @if i + 1 < names.len() { "," } @else { (end) } }
        }
    }
}

fn repository_names(withheld: &Withheld, end: &str) -> Html {
    let names = withheld.repositories.iter();
    let names: Vec<Html> = names
        .map(|name| html! { code { bdi { (name) } } })
        .collect();
    in_boxes(&names, end)
}

fn permission_names(withheld: &Withheld) -> Html {
    let list = withheld.permissions.as_deref().unwrap_or_default();
    let names: Vec<Html> = list
        .split(',')
        .filter(|item| !item.is_empty())
        .map(|item| {
            item.parse::<Permission>().map_or_else(
                |_| html! { code { bdi { (item) } } },
                |item| permission(&item, &[]),
            )
        })
        .collect();
    in_boxes(&names, "")
}

fn method_names(withheld: &Withheld) -> Html {
    let mut methods: Vec<&String> = withheld.methods.iter().collect();
    methods.sort_by_key(|method| !is_known_method(method));
    let names: Vec<Html> = methods
        .into_iter()
        .map(|name| {
            html! {
                @if !is_known_method(name) { "unknown method " }
                code { bdi { (name) } }
            }
        })
        .collect();
    in_boxes(&names, "")
}

/// What the owner left out of a request, on the card of its grant and in History.
pub(super) fn not_granted(withheld: &Withheld) -> Html {
    let both = !withheld.repositories.is_empty() && withheld.permissions.is_some();
    html! {
        span.detail.withheld {
            "Not granted: " (repository_names(withheld, if both { ";" } else { "" }))
            @if both { " " }
            (permission_names(withheld))
            (method_names(withheld))
        }
    }
}

/// The page with a tick for each item of the request behind `token`, which `view` holds
/// whole. `ticks` are those of an earlier choice; without one, everything is ticked.
pub(in crate::approval) fn page(view: &PendingView, token: &str, ticks: Option<&Choice>) -> Html {
    let content = html! {
        main.review.choose {
            h1 { "Choose what to allow" }
            p {
                "Untick what " strong { bdi { (view.agent) } } " should not get. Nothing is \
                 approved here: you decide on the next page."
            }
            div.field.reason {
                span { "Reason from " bdi { (view.agent) } }
                bdi.said { (view.request.goal) }
            }
            // The browser must not put back ticks that the address does not have.
            form action=(whole(token)) method="get" autocomplete="off" {
                input type="hidden" name="trim" value="1";
                @if let Some(github) = &view.github {
                    (repository_ticks(github, ticks))
                    (permission_ticks(github, ticks))
                } @else if let Some(scope) = view.asked_scope() {
                    (method_ticks(&view.destination, &scope, ticks))
                }
                div.actions {
                    div.btns {
                        a.btn.ghost href=(whole(token)) { "Back" }
                        button.btn.approve type="submit" { "Review" }
                    }
                }
            }
        }
    };
    layout("Choose what to allow", None, false, &content)
}

fn repository_ticks(github: &GithubPending, ticks: Option<&Choice>) -> Html {
    let fixed = !github.accepts_partial;
    html! {
        fieldset.choices {
            legend.label { "Repositories" }
            @if fixed {
                p.detail #repositories-fixed {
                    "This agent\u{2019}s warden cannot use a grant with fewer repositories."
                }
            }
            @for repository in repositories(github) {
                // A disabled tick is not sent, so a fixed one has its value beside it.
                @if fixed { input type="hidden" name="r" value=(repository.id); }
                label.choice {
                    @if fixed {
                        input type="checkbox" checked disabled aria-describedby="repositories-fixed";
                    } @else {
                        input type="checkbox" name="r" value=(repository.id)
                            checked[ticks.is_none_or(|t| t.repositories.contains(&repository.id))];
                    }
                    span {
                        code { bdi { (repository.name) } }
                        @if let Some(old) = &repository.renamed_from {
                            " (approved as " code { bdi { (old) } } ")"
                        }
                    }
                }
            }
        }
    }
}

fn permission_ticks(github: &GithubPending, ticks: Option<&Choice>) -> Html {
    let extras = &github.permissions.beyond_default;
    html! {
        fieldset.choices {
            legend.label { "Permissions" }
            @for item in permissions(github) {
                @let value = item.to_string();
                label.choice {
                    input type="checkbox" name="p" value=(value)
                        checked[ticks.is_none_or(|t| t.permissions.contains(&value))];
                    span {
                        (permission(&item, extras))
                        @if item.is_sensitive() {
                            span.detail { "Sensitive: can " (sensitive_meaning(&item)) "." }
                        }
                        @if extras.contains(&item) {
                            span.detail { "Beyond the default." }
                        }
                        @if let Some(why) = blocks(github, &item) {
                            strong.detail { (why) }
                        }
                    }
                }
            }
            p.detail { code.perm { "metadata: read" } " always comes with these: GitHub requires it." }
        }
    }
}

/// What a method can do, as the badge of the approval page counts it.
fn method_meaning(method: &str) -> &'static str {
    match method {
        "HEAD" => "Can read, headers only.",
        _ if READ_ONLY_METHODS.contains(&method) => "Can read.",
        _ if is_known_method(method) => "Can modify.",
        _ => "Unknown to warden, named by the agent. Can modify.",
    }
}

fn method_ticks(destination: &Destination, scope: &ApiScope, ticks: Option<&Choice>) -> Html {
    let mut methods = scope.method_names();
    methods.sort_by_key(|method| !is_known_method(method));
    html! {
        fieldset.choices {
            legend.label { "Methods" }
            @if let Destination::Api(policy) = destination {
                p.detail {
                    "On " code { bdi { (policy.origin.ascii_serialization()) (scope.path_prefix()) } }
                }
            }
            @for method in &methods {
                label.choice {
                    input type="checkbox" name="m" value=(method)
                        checked[ticks.is_none_or(|t| t.methods.contains(method))];
                    span {
                        code { bdi { (method) } }
                        span.detail { (method_meaning(method)) }
                    }
                }
            }
            @if READ_ONLY_METHODS.iter().all(|m| methods.iter().any(|held| held == m)) {
                p.detail { "Each method is allowed on its own: GET does not bring HEAD." }
            }
        }
    }
}

/// Why nothing can be approved while `item` is ticked, if that is so.
fn blocks(github: &GithubPending, item: &Permission) -> Option<&'static str> {
    if github.not_allowed.contains(item) {
        return Some("Not on your list of allowed extras: untick it to approve the rest.");
    }
    match &github.installation {
        InstallationCheck::Missing(missing) if missing.contains(item) => {
            Some("The App does not hold this on GitHub: untick it to approve the rest.")
        }
        _ => None,
    }
}

/// A choice that was not used, and `why`: nothing was approved. `again` is the way to
/// another one, if there is one.
pub(in crate::approval) fn refused(why: &str, token: &str, again: Option<&str>) -> Html {
    let parts = end_state_parts(
        &Chip {
            icon: warning_icon(),
            text: "Nothing approved",
        },
        "This choice cannot be used",
        &html! { "Nothing was approved: " bdi { (why) } "." },
        None,
    );
    // The actions are one element, as a short screen lays out four beside the mascot.
    let content = html! {
        main.done {
            (parts)
            div.actions {
                @if let Some(again) = again {
                    a.btn.ghost href=(again) { "Choose again" }
                }
                a.btn.ghost href=(whole(token)) { "Back to the request" }
            }
        }
    };
    layout("This choice cannot be used", None, false, &content)
}
