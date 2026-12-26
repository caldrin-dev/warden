//! What the approval, pending, grants and history pages say about a release.

use super::super::{approve, grants};
use super::release_fixtures::{
    CHANGELOG, COMMIT, HALFWAY, KEY, release_facts, release_grants, release_pages, release_view,
    unmerged_grants, unmerged_view,
};
use super::{NOW, idle};
use crate::requests::{LinkHosts, ReleaseProgress};
use warden_broker_proto::Window;

fn page(facts: crate::requests::ReleaseFacts) -> String {
    approve(&release_view(facts), &LinkHosts::default(), NOW).into_string()
}

#[test]
fn approve_page_shows_release_facts() {
    let html = page(release_facts(Some(CHANGELOG)));
    for says in [
        "example-owner/example-repo",
        "v1.2.3",
        COMMIT,
        KEY,
        "Add the release workflow",
        "2026-11-07T10:30:00Z",
        "on the default branch",
        "- The release workflow.",
        "sign and create tag v1.2.3",
        "sign example-1.2.3-SHA256SUMS",
        "publish the draft",
        "Ends early when the last release step is done.",
        r#"href="https://github.com/example-owner/example-repo/compare/v1.2.2...0123456789abcdef0123456789abcdef01234567""#,
        r#"rel="noopener noreferrer""#,
    ] {
        assert!(html.contains(says), "{says}: {html}");
    }
    // One window, already chosen: there is nothing to pick.
    assert!(
        html.contains(r#"id="grant-window" type="text" value="1d""#),
        "{html}"
    );
    assert!(!html.contains("tag is already in place"), "{html}");
    assert!(!html.contains("Cut at 16 KiB"), "{html}");

    let mut first = release_facts(Some(CHANGELOG));
    first.previous_tag = None;
    let html = page(first);
    assert!(
        html.contains(&format!(
            r#"href="https://github.com/example-owner/example-repo/commit/{COMMIT}""#
        )),
        "{html}"
    );
    assert!(!html.contains("/compare/"), "{html}");

    let html = page(release_facts(None));
    assert!(
        html.contains("No changelog section for this version."),
        "{html}"
    );
    assert!(!html.contains("<pre"), "{html}");
}

/// The page says so in its own muted style when a commit's title shows nothing,
/// which no title can copy: a title is always shown as the commit's text.
#[test]
fn approve_page_marks_a_commit_without_a_title() {
    let own = r#"<span class="detail">(no title)</span>"#;
    for title in ["", "   "] {
        let mut facts = release_facts(None);
        facts.commit_title = title.to_owned();
        let html = page(facts);
        // Nothing of the commit's style in its field: the goal has that style too.
        let field = html
            .split_once("Commit · read from GitHub")
            .and_then(|(_, rest)| rest.split_once("on the default branch"))
            .unwrap()
            .0;
        assert!(field.contains(own), "{title:?}: {field}");
        assert!(!field.contains(r#"class="said""#), "{title:?}: {field}");
    }
    let mut facts = release_facts(None);
    facts.commit_title = "(no title)".to_owned();
    let html = page(facts);
    assert!(
        html.contains(r#"<bdi class="said">(no title)</bdi>"#),
        "{html}"
    );
    assert!(!html.contains(own), "{html}");
}

#[test]
fn approve_page_escapes_changelog() {
    let hostile = "<script>alert(1)</script>\n\u{1b}[31mred & \"quoted\"\u{7}\tkept\r\u{202e}\u{200b}\u{e0041}\u{2062}\u{ad}\u{2028}\u{2029}\u{180e}\u{206a}\u{fff9}\u{3164}\u{2800}\u{fe0d}";
    let mut facts = release_facts(Some(hostile));
    facts.commit_title = "<img src=x onerror=1> \u{1b}[2J".to_owned();
    let html = page(facts);
    assert!(
        html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"),
        "{html}"
    );
    assert!(
        html.contains(r"\u{1b}[31mred &amp; &quot;quoted&quot;"),
        "{html}"
    );
    assert!(html.contains("\\u{7}\tkept"), "{html}");
    assert!(html.contains(r"\u{d}"), "{html}");
    assert!(html.contains(r"\u{202e}\u{200b}"), "{html}");
    assert!(
        html.contains(r"\u{e0041}\u{2062}\u{ad}\u{2028}\u{2029}\u{180e}\u{206a}\u{fff9}\u{3164}\u{2800}\u{fe0d}"),
        "{html}"
    );
    assert!(
        html.contains("&lt;img src=x onerror=1&gt; \\u{1b}[2J"),
        "{html}"
    );
    assert!(!html.contains("<script>"), "{html}");
    assert!(!html.contains("<img"), "{html}");
    for raw in [
        '\u{1b}',
        '\u{7}',
        '\r',
        '\u{202e}',
        '\u{200b}',
        '\u{e0041}',
        '\u{2062}',
        '\u{ad}',
        '\u{2028}',
        '\u{2029}',
    ] {
        assert!(!html.contains(raw), "{raw:?} reached the page");
    }
}

#[test]
fn approve_page_cut_changelog_note() {
    let cut = format!("- {}\n\u{2026}(cut)", "x".repeat(100));
    let mut facts = release_facts(Some(&cut));
    facts.changelog_cut = true;
    let html = page(facts);
    assert!(html.contains("Cut at 16 KiB"), "{html}");
    assert!(html.contains("\u{2026}(cut)"), "{html}");
}

#[test]
fn approve_page_cut_note_follows_the_flag_not_the_text() {
    // A section that really ends in the marker was not cut.
    let text = format!("- {}\n\u{2026}(cut)", "x".repeat(100));
    let html = page(release_facts(Some(&text)));
    assert!(!html.contains("Cut at 16 KiB"), "{html}");
    // A cut section is announced whatever its last characters are.
    let mut facts = release_facts(Some("- a section that was cut"));
    facts.changelog_cut = true;
    let html = page(facts);
    assert!(html.contains("Cut at 16 KiB"), "{html}");
}

#[test]
fn approve_page_shows_the_requested_release_duration() {
    let mut view = release_view(release_facts(Some(CHANGELOG)));
    view.request.window = Window::D7;
    let html = approve(&view, &LinkHosts::default(), NOW).into_string();
    assert!(
        html.contains(r#"id="grant-window" type="text" value="7d""#),
        "{html}"
    );
    assert!(html.contains("Asked for 7 days."), "{html}");
}

#[test]
fn approve_page_tag_in_place() {
    let mut facts = release_facts(Some(CHANGELOG));
    facts.tag_in_place = true;
    let html = page(facts);
    assert!(
        html.contains("The tag is already in place on this commit."),
        "{html}"
    );
    assert!(!html.contains("sign and create tag"), "{html}");
    assert!(html.contains("sign example-1.2.3-SHA256SUMS"), "{html}");
    assert!(html.contains("publish the draft"), "{html}");
}

#[test]
fn grants_page_lists_steps() {
    let list = release_grants(HALFWAY);
    let html = grants(&list, &idle(&list), &LinkHosts::default(), NOW, 0).into_string();
    assert!(
        html.contains(
            "sign and create tag v1.2.3: <strong class=\"step-state complete\">used</strong>"
        ),
        "{html}"
    );
    assert!(
        html.contains("sign example-1.2.3-SHA256SUMS: <span class=\"step-state\">not yet</span>"),
        "{html}"
    );
    assert!(
        html.contains("publish the draft: <span class=\"step-state\">not yet</span>"),
        "{html}"
    );
    assert!(!html.contains(">done</strong>"), "{html}");
    assert!(
        html.contains("The result of each step is in the audit log."),
        "{html}"
    );
    assert!(html.contains("example-owner/example-repo"), "{html}");
    assert!(html.contains(r#"data-kind="release""#), "{html}");

    let all = ReleaseProgress {
        tag: true,
        manifest: true,
        publish: true,
    };
    let list = release_grants(all);
    let html = grants(&list, &idle(&list), &LinkHosts::default(), NOW, 0).into_string();
    assert_eq!(html.matches(">used</strong>").count(), 3, "{html}");
    assert!(!html.contains("not yet"), "{html}");
}

#[test]
fn release_grant_has_no_renew() {
    let list = release_grants(HALFWAY);
    let html = grants(&list, &idle(&list), &LinkHosts::default(), NOW, 0).into_string();
    assert!(html.contains(">Revoke grant</button>"), "{html}");
    assert!(!html.contains("Renew"), "{html}");
    assert!(!html.contains(r#"class="renew""#), "{html}");
}

#[test]
fn pending_and_history_name_the_release() {
    for (name, html) in release_pages() {
        if name == "pending-release" || name == "history-release" {
            assert!(html.into_string().contains("v1.2.3"), "{name}");
        }
    }
}

const UNMERGED: &str = "This code was not merged into the default branch";

/// The warning is on the page and the grant's card, and what the passkey signs tells
/// the two cases apart.
#[test]
fn an_unmerged_commit_is_warned_of_and_bound() {
    let merged = release_view(release_facts(Some(CHANGELOG)));
    let html = page(release_facts(Some(CHANGELOG)));
    assert!(!html.contains(UNMERGED), "{html}");
    let unmerged = unmerged_view("v1.2.3");
    let html = approve(&unmerged, &LinkHosts::default(), NOW).into_string();
    assert!(html.contains(UNMERGED), "{html}");
    assert!(html.contains("not on the default branch"), "{html}");
    assert!(html.contains(" to release unmerged code"), "{html}");
    assert_ne!(merged.destination_digest(), unmerged.destination_digest());

    for (list, warns) in [
        (release_grants(HALFWAY), false),
        (unmerged_grants("v1.2.3"), true),
    ] {
        let html = grants(&list, &idle(&list), &LinkHosts::default(), NOW, 0).into_string();
        assert_eq!(html.contains(UNMERGED), warns, "{html}");
    }
}

/// The agent chooses the tag and how long it is, so nothing it names comes before the
/// warning: neither on the request nor on the grant's card.
#[test]
fn the_unmerged_warning_comes_before_the_tag() {
    let tag = "hotfix/v1.2.4";
    let page = approve(&unmerged_view(tag), &LinkHosts::default(), NOW).into_string();
    let list = unmerged_grants(tag);
    let card = grants(&list, &idle(&list), &LinkHosts::default(), NOW, 0).into_string();
    for html in [&page, &card] {
        let at = |text: &str| html.find(text).unwrap_or_else(|| panic!("{text}: {html}"));
        assert!(at(UNMERGED) < at(tag), "{html}");
        assert!(at(UNMERGED) < at(COMMIT), "{html}");
        assert_eq!(html.matches(UNMERGED).count(), 1, "{html}");
    }
    let key = page.find("Signs with your release key").unwrap();
    assert!(page.find(UNMERGED).unwrap() < key, "{page}");
}

/// A tag is text in the page and one part of the link's path, whatever it holds.
#[test]
fn a_tag_with_odd_characters_stays_text() {
    let hostile = r#"x"><b>&'#%2F"#;
    let mut view = unmerged_view(hostile);
    if let Some(facts) = &mut view.release {
        facts.previous_tag = Some("@example/cli#1%2F&\"1.0".parse().unwrap());
    }
    let html = approve(&view, &LinkHosts::default(), NOW).into_string();
    assert!(!html.contains("<b>"), "{html}");
    assert!(
        html.contains(&format!(
            "/compare/%40example/cli%231%252F%26%221.0...{COMMIT}\""
        )),
        "{html}"
    );
    assert!(!html.contains("Some look"), "{html}");
}

/// Every page where the owner reads the tag to decide something says that its letters may
/// not be what they look like. The rule's page is checked with a real rule.
#[test]
fn a_tag_that_can_look_like_another_is_noted() {
    for (tag, noted) in [("\u{455}table", true), ("stable", false)] {
        let page = approve(&unmerged_view(tag), &LinkHosts::default(), NOW).into_string();
        let list = unmerged_grants(tag);
        let card = grants(&list, &idle(&list), &LinkHosts::default(), NOW, 0).into_string();
        for html in [page, card] {
            assert_eq!(html.contains("Some look like others"), noted, "{html}");
        }
    }
}
