//! What the approval and grants pages say about the extra permissions of a GitHub
//! token request: how they are marked, and the windows offered with them.

use warden_broker_proto::github_permissions::{Permission, SENSITIVE, sensitive_meaning};
use warden_broker_proto::github_token::GithubTokenAccess;
use warden_broker_proto::github_token::GrantScope;

use super::github_fixtures::{
    REPO, extras_view, github_view, grant_with_extras, name, page, resolved, review_of, scope_of,
    scoped, sensitive_many_view, sensitive_ten_view,
};
use crate::approval::pages::grants;
use crate::requests::LinkHosts;

const READ_AND_WRITE: &str = "actions:read,checks:read,deployments:write,metadata:read";
const SENSITIVE_REQUEST: &str = "checks:read,metadata:read,secrets:read,workflows:write";

#[test]
fn page_marks_read_and_write_extras_apart() {
    let html = page(&extras_view(READ_AND_WRITE));
    for says in [
        r#"<code class="perm extra-read">actions: read</code>"#,
        r#"<code class="perm extra-read">checks: read</code>"#,
        r#"<code class="perm extra-write">deployments: write</code>"#,
        // The owner's default is not an extra.
        r#"<code class="perm">contents: write</code>"#,
        r#"<code class="perm">metadata: read</code>"#,
    ] {
        assert!(html.contains(says), "{says}: {html}");
    }
    assert!(!html.contains("sensitive"), "{html}");
}

#[test]
fn page_counts_extras_beyond_default() {
    let html = page(&extras_view(READ_AND_WRITE));
    assert!(html.contains("3 beyond the default"), "{html}");
    // Whose tokens get them, said only when there are some.
    assert!(html.contains("Every session of "), "{html}");
    let none = page(&github_view(
        GithubTokenAccess::new(vec![name(REPO)], None, None).unwrap(),
        Some(resolved(vec![scoped(1001, REPO, None)])),
    ));
    assert!(!none.contains("beyond the default"), "{none}");
    assert!(!none.contains("Every session of "), "{none}");
}

#[test]
fn page_marks_sensitive_permissions_with_their_meaning() {
    let html = page(&extras_view(SENSITIVE_REQUEST));
    // Red wins over the read and write styles.
    for says in [
        r#"<code class="perm sensitive">secrets: read</code>"#,
        r#"<code class="perm sensitive">workflows: write</code>"#,
        r#"<code class="perm extra-read">checks: read</code>"#,
    ] {
        assert!(html.contains(says), "{says}: {html}");
    }
    assert!(!html.contains("extra-write"), "{html}");
    assert!(html.contains("Sensitive permissions"), "{html}");
    // The text is the one for the level shown: names only for `secrets: read`.
    for text in ["secrets:read", "workflows:write"] {
        let meaning = sensitive_meaning(&text.parse::<Permission>().unwrap()).unwrap();
        assert!(html.contains(&format!(" can {meaning}.")), "{text}: {html}");
    }
    assert!(
        html.contains("can list the names of the repository&#39;s secrets")
            || html.contains("can list the names of the repository's secrets"),
        "{html}"
    );
    assert!(
        html.contains(
            "can create and change GitHub Actions workflow files, which run with the repository's secrets."
        ),
        "{html}"
    );
    // The permission that is not sensitive has no meaning line.
    assert_eq!(html.matches(" can ").count(), 2, "{html}");
}

/// The list of sensitive permissions can be longer than a phone's screen.
#[test]
fn whose_tokens_get_the_extras_is_said_before_what_the_sensitive_ones_allow() {
    let html = page(&extras_view(SENSITIVE_REQUEST));
    let at = |text: &str| html.find(text).unwrap_or_else(|| panic!("{text}: {html}"));
    assert!(at("3 beyond the default") < at("Every session of "));
    assert!(at("Every session of ") < at("Sensitive permissions"));
}

/// A line longer than a phone's screen hides its end: the weakest are there, and the number
/// says how many there are in all.
#[test]
fn the_red_line_counts_the_sensitive_names_and_puts_the_strongest_first() {
    let view = sensitive_ten_view();
    for html in [page(&view), review_of(&view).into_string()] {
        let line = html
            .split(r#"<p class="sensitive-line">"#)
            .nth(1)
            .and_then(|rest| rest.split("</p>").next())
            .unwrap_or_else(|| panic!("no red line: {html}"));
        assert!(line.contains("10 sensitive: "), "{line}");
        let names: Vec<&str> = line
            .split(r#"<code class="perm sensitive">"#)
            .skip(1)
            .filter_map(|rest| rest.split("</code>").next())
            .collect();
        assert_eq!(
            names,
            [
                "organization_projects: admin",
                "administration: write",
                "environments: write",
                "repository_hooks: write",
                "secrets: write",
                "workflows: write",
                "actions_variables: read",
                "dependabot_secrets: read",
                "organization_events: read",
                "organization_plan: read",
            ]
        );
    }
}

/// The agent chooses how many repositories, extras and replaced grants the page lists, so
/// none of them comes before the red line, on the approval page and the review of a rule.
#[test]
fn the_sensitive_names_come_before_all_that_the_agent_can_lengthen() {
    const LINE: &str = r#"<p class="sensitive-line">"#;
    const NAMED: &str = r#"Sensitive: <code class="perm sensitive">workflows: write</code></span>"#;
    let approval = page(&sensitive_many_view());
    let review = review_of(&sensitive_many_view()).into_string();
    for (html, order) in [
        (
            &approval,
            &[
                "</h1>",
                LINE,
                NAMED,
                "This request covers 10 repositories",
                "example-owner/service-0",
                "example-owner/service-9",
                "Can push and merge",
                "Approving also ends",
                "Permissions: <code class=\"perm sensitive\">workflows: write</code>",
                "actions: read",
                "5 beyond the default",
                "Every session of ",
                "Sensitive permissions",
            ][..],
        ),
        (
            &review,
            &[
                "</h1><p class=\"sensitive-line\">",
                NAMED,
                "example-owner/service-0",
                "Permissions: <code class=\"perm sensitive\">workflows: write</code>",
                "Sensitive permissions",
            ][..],
        ),
    ] {
        let mut from = 0;
        for text in order {
            let at = html[from..].find(text);
            from += at.unwrap_or_else(|| panic!("{text} is missing or too early: {html}"));
        }
        let before = html.split(LINE).next().unwrap();
        assert!(!before.contains("service-"), "{before}");
    }
    // Without a sensitive permission there is no line.
    let plain = page(&extras_view(READ_AND_WRITE));
    assert!(!plain.contains("Sensitive: "), "{plain}");
}

/// GitHub can offer a permission that this version does not know: the page guesses nothing.
#[test]
fn an_unknown_permission_is_said_to_be_unknown() {
    const UNKNOWN: &str = "is not known to this version of warden, which cannot say what it \
                           allows. Look it up on GitHub.";
    let view = extras_view("checks:read,new_repository_feature:write");
    let choose = crate::approval::pages::choose::page(&view, "fixture", None).into_string();
    for html in [page(&view), choose] {
        assert!(html.contains(UNKNOWN), "{html}");
        assert!(!html.contains("beyond the repository"), "{html}");
        assert!(
            html.contains(r#"<code class="perm sensitive">new_repository_feature: write</code>"#),
            "{html}"
        );
    }
}

#[test]
fn every_sensitive_permission_is_marked() {
    for name in SENSITIVE {
        // `workflows` has only a write level; the others have read.
        let level = if *name == "workflows" {
            "write"
        } else {
            "read"
        };
        let html = page(&extras_view(&format!("{name}:{level},metadata:read")));
        assert!(
            html.contains(&format!(
                r#"<code class="perm sensitive">{name}: {level}</code>"#
            )),
            "{name}: {html}"
        );
    }
}

#[test]
fn the_same_presets_and_input_are_available_with_sensitive_extras() {
    for (extras, asked) in [(SENSITIVE_REQUEST, "30m"), (READ_AND_WRITE, "30d")] {
        let html = page(&extras_view(extras));
        for preset in ["15m", "1d", "30d"] {
            assert!(
                html.contains(&format!(r#"data-window="{preset}""#)),
                "{html}"
            );
        }
        assert!(
            html.contains(&format!(r#"id="grant-window" type="text" value="{asked}""#)),
            "{html}"
        );
    }
}

#[test]
fn not_approvable_extra_is_in_the_notice_and_names_are_code() {
    let mut view = extras_view("checks:read,metadata:read");
    view.github.as_mut().unwrap().not_allowed = vec!["checks:read".parse().unwrap()];
    let html = page(&view);
    assert!(
        html.contains(r#"<p class="cannot" id="cannot-approve" role="alert">"#),
        "{html}"
    );
    assert!(html.contains("<code>checks:read</code>."), "{html}");
    assert!(!html.contains(r#"id="approve""#), "{html}");
}

#[test]
fn grants_page_shows_extras() {
    let list = vec![grant_with_extras(
        12,
        scope_of(&[(1001, REPO)]),
        Some("checks:read,deployments:write,metadata:read,workflows:write"),
    )];
    let html = grants(
        &list,
        &super::idle(&list),
        &LinkHosts::default(),
        super::NOW,
        0,
    )
    .into_string();
    for says in [
        r#"<code class="perm extra-read">checks: read</code>"#,
        r#"<code class="perm extra-write">deployments: write</code>"#,
        r#"<code class="perm sensitive">workflows: write</code>"#,
        "3 extra",
        "Sensitive permissions",
    ] {
        assert!(html.contains(says), "{says}: {html}");
    }
    // A grant without extras shows none.
    let plain = vec![grant_with_extras(13, GrantScope::Legacy, None)];
    let html = grants(
        &plain,
        &super::idle(&plain),
        &LinkHosts::default(),
        super::NOW,
        0,
    )
    .into_string();
    assert!(!html.contains("extra"), "{html}");
}
