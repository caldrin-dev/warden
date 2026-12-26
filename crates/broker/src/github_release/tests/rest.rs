//! The release client's REST calls, against the fake GitHub.

use serde_json::{Value, json};
use warden_broker_proto::release::{CommitId, ReleaseTag, RepoName};

use super::{NOW, app, github, repo};
use crate::github_app::GithubApi;
use crate::github_release::{ChangelogSection, GithubError, ReleaseClient};
use crate::testkit::upstream::{HttpsUpstream, Scripted};

pub(super) const TAGGED_AT: i64 = 1_794_139_200;

pub(super) fn sha(c: char) -> String {
    c.to_string().repeat(40)
}

pub(super) fn id(c: char) -> CommitId {
    sha(c).try_into().unwrap()
}

pub(super) fn tag(name: &str) -> ReleaseTag {
    name.to_owned().try_into().unwrap()
}

/// A fake with the release App installed, a client for it and its repository.
pub(super) async fn fixture() -> (HttpsUpstream, GithubApi, RepoName) {
    let (upstream, api) = github().await;
    (upstream, api, repo())
}

pub(super) async fn connect(api: &GithubApi) -> ReleaseClient<'_> {
    ReleaseClient::connect(api, &app(), &repo(), NOW)
        .await
        .unwrap()
}

/// The tag object the broker's own tags are: UTC, with a signature block at the
/// end of the message.
pub(super) fn signed_tag_object(commit: &str, name: &str, zone: &str) -> Vec<u8> {
    format!(
        "object {commit}\ntype commit\ntag {name}\ntagger Example Tagger <tagger@example.com> \
         {TAGGED_AT} {zone}\n\nexample-repo 1.2.3\n-----BEGIN SSH SIGNATURE-----\n\
         U1NIU0lHAAAAAQAAADMAAAALc3NoLWVkMjU1MTkAAAAg\nZXhhbXBsZXNpZ25hdHVyZQ==\n\
         -----END SSH SIGNATURE-----\n"
    )
    .into_bytes()
}

/// Commits `1` <- `2` <- `3` on `main`, `4` on top of `3` but not on `main`, and
/// `5` on a line of its own.
pub(super) fn history(upstream: &HttpsUpstream) {
    let fake = upstream.github_release();
    let repo = repo();
    let date = "2026-11-07T10:00:00Z";
    fake.add_commit(&repo, &sha('1'), "First", date, &[]);
    fake.add_commit(&repo, &sha('2'), "Second", date, &[&sha('1')]);
    fake.add_commit(&repo, &sha('3'), "Third", date, &[&sha('2')]);
    fake.add_commit(&repo, &sha('4'), "Fourth", date, &[&sha('3')]);
    fake.add_commit(&repo, &sha('5'), "Fifth", date, &[]);
    fake.set_default_branch(&repo, "main", &sha('3'));
}

pub(super) fn requests(upstream: &HttpsUpstream) -> Vec<String> {
    upstream
        .github_release()
        .record()
        .into_iter()
        .skip(2)
        .map(|call| format!("{} {}", call.method, call.path_and_query))
        .collect()
}

#[tokio::test]
async fn commit_gives_the_title_and_date() {
    let (upstream, api, repo) = fixture().await;
    upstream.github_release().add_commit(
        &repo,
        &sha('1'),
        "Add the thing\n\nA longer explanation.",
        "2026-11-07T10:00:00+02:00",
        &[],
    );
    let client = connect(&api).await;
    let info = client.commit(&id('1')).await.unwrap();
    assert_eq!(info.title, "Add the thing");
    assert_eq!(info.date, "2026-11-07T08:00:00Z");
    assert_eq!(
        requests(&upstream),
        [format!(
            "GET /repos/example-owner/example-repo/git/commits/{}",
            sha('1')
        )]
    );
}

#[tokio::test]
async fn commit_title_is_one_short_plain_line() {
    let (upstream, api, repo) = fixture().await;
    let long = "a".repeat(300);
    upstream
        .github_release()
        .add_commit(&repo, &sha('1'), &long, "2026-11-07T10:00:00Z", &[]);
    upstream.github_release().add_commit(
        &repo,
        &sha('2'),
        "\u{202e}evil\u{7}\u{200b} title\r",
        "2026-11-07T10:00:00Z",
        &[],
    );
    let client = connect(&api).await;
    assert_eq!(
        client.commit(&id('1')).await.unwrap().title,
        "a".repeat(200)
    );
    assert_eq!(client.commit(&id('2')).await.unwrap().title, "evil title");
}

/// The page collapses plain spaces only, so a title cannot be laid out like
/// several lines, nor draw over what is around it.
#[tokio::test]
async fn commit_title_keeps_its_place_on_the_page() {
    let (upstream, api, repo) = fixture().await;
    let four_marks = "\u{301}".repeat(4);
    let cases = [
        ("Fix\u{a0}the\u{3000}build", "Fix the build".to_owned()),
        (
            "Fix \u{fe0f} \u{fe0e} \u{fffc} it",
            format!("Fix{}it", " ".repeat(4)),
        ),
        (
            "Fix e\u{301}\u{301}\u{301}\u{301}\u{301}\u{301} it",
            format!("Fix e{four_marks} it"),
        ),
        (
            "\u{26a0}\u{fe0f}\u{fe0f} 1\u{fe0f}\u{20e3} Vie\u{302}\u{323}t",
            "\u{26a0}\u{fe0f} 1\u{fe0f}\u{20e3} Vie\u{302}\u{323}t".to_owned(),
        ),
    ];
    let client = connect(&api).await;
    for (digit, (message, shown)) in ('1'..='9').zip(cases) {
        upstream.github_release().add_commit(
            &repo,
            &sha(digit),
            message,
            "2026-11-07T10:00:00Z",
            &[],
        );
        assert_eq!(client.commit(&id(digit)).await.unwrap().title, shown);
    }
}

/// Words stay apart whatever divides them, leading blanks do not use up the
/// length, and a title that shows nothing is empty.
#[tokio::test]
async fn commit_title_keeps_words_apart_and_drops_outer_spaces() {
    let (upstream, api, repo) = fixture().await;
    let padded = format!("{}Fix", "\t".repeat(300));
    let cases = [
        ("do not\u{85}merge", "do not merge"),
        ("do not\tmerge", "do not merge"),
        ("do not\u{2028}merge\u{2029}yet", "do not merge yet"),
        (padded.as_str(), "Fix"),
        (" \t\u{200b}\u{e000}\u{3000} ", ""),
    ];
    let client = connect(&api).await;
    for (digit, (message, shown)) in ('1'..='9').zip(cases) {
        upstream.github_release().add_commit(
            &repo,
            &sha(digit),
            message,
            "2026-11-07T10:00:00Z",
            &[],
        );
        assert_eq!(client.commit(&id(digit)).await.unwrap().title, shown);
    }
}

#[tokio::test]
async fn commit_unknown_to_github_is_not_found() {
    let (_upstream, api, _repo) = fixture().await;
    let client = connect(&api).await;
    assert_eq!(
        client.commit(&id('1')).await.unwrap_err(),
        GithubError::NotFound
    );
}

#[tokio::test]
async fn commit_answer_for_another_commit_is_refused() {
    let (upstream, api, _repo) = fixture().await;
    let client = connect(&api).await;
    upstream
        .github_release()
        .answer_everything_with(Scripted::with_body(
            200,
            json!({"sha": sha('2'), "message": "m", "committer": {"date": "2026-11-07T10:00:00Z"}})
                .to_string(),
        ));
    assert_eq!(
        client.commit(&id('1')).await.unwrap_err(),
        GithubError::Unreadable
    );
}

#[tokio::test]
async fn on_default_branch_true_for_the_head_and_its_ancestors() {
    let (upstream, api, _repo) = fixture().await;
    history(&upstream);
    let client = connect(&api).await;
    assert!(client.on_default_branch(&id('3')).await.unwrap());
    assert!(client.on_default_branch(&id('1')).await.unwrap());
    // The branch is read as a ref and compared by commit id, never by name.
    assert_eq!(
        requests(&upstream)[..3],
        [
            "GET /repos/example-owner/example-repo".to_owned(),
            "GET /repos/example-owner/example-repo/git/ref/heads/main".to_owned(),
            format!(
                "GET /repos/example-owner/example-repo/compare/{}...{}?per_page=1&page=2",
                sha('3'),
                sha('3')
            ),
        ]
    );
}

#[tokio::test]
async fn a_tag_named_like_the_default_branch_does_not_stand_for_it() {
    let (upstream, api, repo) = fixture().await;
    history(&upstream);
    // `4` is not on `main`, but a compare by name would find the tag `main` first.
    upstream
        .github_release()
        .add_lightweight_tag(&repo, "main", &sha('4'));
    let client = connect(&api).await;
    assert!(!client.on_default_branch(&id('4')).await.unwrap());
    assert!(client.on_default_branch(&id('3')).await.unwrap());
}

#[tokio::test]
async fn on_default_branch_refuses_a_branch_ref_it_does_not_expect() {
    let (upstream, api, _repo) = fixture().await;
    history(&upstream);
    let client = connect(&api).await;
    for answer in [
        json!({"default_branch": "main", "ref": "refs/tags/main", "object": {"sha": sha('3'), "type": "commit"}}),
        json!({"default_branch": "main", "ref": "refs/heads/main", "object": {"sha": sha('3'), "type": "tag"}}),
        json!({"default_branch": "main", "ref": "refs/heads/main", "object": {"sha": "main", "type": "commit"}}),
    ] {
        upstream
            .github_release()
            .answer_everything_with(Scripted::with_body(200, answer.to_string()));
        assert_eq!(
            client.on_default_branch(&id('3')).await.unwrap_err(),
            GithubError::Unreadable,
            "{answer}"
        );
    }
}

#[tokio::test]
async fn on_default_branch_false_when_behind_diverged_or_unrelated() {
    let (upstream, api, repo) = fixture().await;
    history(&upstream);
    let fake = upstream.github_release();
    fake.add_commit(
        &repo,
        &sha('6'),
        "Sixth",
        "2026-11-07T10:00:00Z",
        &[&sha('2')],
    );
    let client = connect(&api).await;
    // `5` shares no history with the branch, for which GitHub answers `404`.
    for unmerged in ['4', '6', '5'] {
        assert!(
            !client.on_default_branch(&id(unmerged)).await.unwrap(),
            "{unmerged}"
        );
    }
}

/// Only the comparison's `404` says something about the commit.
#[tokio::test]
async fn on_default_branch_is_not_known_without_the_branch_or_the_repository() {
    let (upstream, api, _repo) = fixture().await;
    history(&upstream);
    let client = connect(&api).await;
    let fake = upstream.github_release();
    for (path, error) in [
        ("/git/ref/heads/main", GithubError::Unreadable),
        ("/example-repo", GithubError::NotFound),
    ] {
        fake.answer_path_with(path, Scripted::with_body(404, "{}".to_owned()));
        assert_eq!(
            client.on_default_branch(&id('3')).await.unwrap_err(),
            error,
            "{path}"
        );
        fake.answer_normally();
    }
}

#[tokio::test]
async fn a_branch_name_cannot_add_path_segments_or_dots() {
    let (upstream, api, repo) = fixture().await;
    history(&upstream);
    upstream
        .github_release()
        .set_default_branch(&repo, "release/1.x", &sha('3'));
    let client = connect(&api).await;
    assert!(client.on_default_branch(&id('3')).await.unwrap());
    assert!(requests(&upstream)[1].ends_with("/git/ref/heads/release/1.x"));
    assert!(requests(&upstream)[2].ends_with(&format!(
        "/compare/{}...{}?per_page=1&page=2",
        sha('3'),
        sha('3')
    )));
    for hostile in ["../../x", "a..b", "", "a b", "x\ny", "/x", "x@{y}", "a/.b"] {
        upstream
            .github_release()
            .set_default_branch(&repo, hostile, &sha('3'));
        assert_eq!(
            client.on_default_branch(&id('3')).await.unwrap_err(),
            GithubError::Unreadable,
            "{hostile:?}"
        );
    }
    // Only the repository was read for them: no ref or compare went out.
    assert_eq!(requests(&upstream).len(), 3 + 8);
}

#[tokio::test]
async fn on_default_branch_refuses_a_status_it_does_not_know() {
    let (upstream, api, _repo) = fixture().await;
    history(&upstream);
    let client = connect(&api).await;
    upstream
        .github_release()
        .answer_everything_with(Scripted::with_body(
            200,
            json!({"status": "teleported", "default_branch": "main"}).to_string(),
        ));
    assert_eq!(
        client.on_default_branch(&id('3')).await.unwrap_err(),
        GithubError::Unreadable
    );
}

const CHANGELOG: &str = "# Changelog\n\n## [Unreleased]\n\n- Next.\n\n## [1.2.3] - 2026-11-08\n\n\
                         ### Added\n\n- The thing.\n- Another.\n\n## [1.2.2] - 2026-10-01\n\n- Old.\n";

#[tokio::test]
async fn changelog_section_is_what_is_under_the_version_heading() {
    let (upstream, api, repo) = fixture().await;
    upstream
        .github_release()
        .add_file(&repo, &sha('1'), "CHANGELOG.md", CHANGELOG.as_bytes());
    let client = connect(&api).await;
    let section = client.changelog_section(&id('1'), "1.2.3").await.unwrap();
    assert_eq!(
        section,
        Some(ChangelogSection {
            text: "### Added\n\n- The thing.\n- Another.".to_owned(),
            cut: false,
        })
    );
    let calls = upstream.github_release().record();
    assert_eq!(calls[2].method, "GET");
    assert_eq!(
        calls[2].path_and_query,
        format!(
            "/repos/example-owner/example-repo/contents/CHANGELOG.md?ref={}",
            sha('1')
        )
    );
    assert_eq!(calls[2].headers["accept"], "application/vnd.github.raw");
}

#[tokio::test]
async fn changelog_section_none_for_missing_version() {
    let (upstream, api, repo) = fixture().await;
    upstream
        .github_release()
        .add_file(&repo, &sha('1'), "CHANGELOG.md", CHANGELOG.as_bytes());
    let client = connect(&api).await;
    assert_eq!(
        client.changelog_section(&id('1'), "9.9.9").await.unwrap(),
        None
    );
    // A prefix of a version is not the version.
    assert_eq!(
        client.changelog_section(&id('1'), "1.2").await.unwrap(),
        None
    );
    // No file at that commit.
    assert_eq!(
        client.changelog_section(&id('2'), "1.2.3").await.unwrap(),
        None
    );
}

#[tokio::test]
async fn changelog_section_none_for_an_empty_section_or_a_file_that_is_not_utf8() {
    let (upstream, api, repo) = fixture().await;
    let fake = upstream.github_release();
    fake.add_file(
        &repo,
        &sha('1'),
        "CHANGELOG.md",
        b"## [1.2.3]\n\n## [1.2.2]\n- Old.\n",
    );
    fake.add_file(&repo, &sha('2'), "CHANGELOG.md", b"## [1.2.3]\n\xff\xfe\n");
    let client = connect(&api).await;
    assert_eq!(
        client.changelog_section(&id('1'), "1.2.3").await.unwrap(),
        None
    );
    assert_eq!(
        client.changelog_section(&id('2'), "1.2.3").await.unwrap(),
        None
    );
}

#[tokio::test]
async fn changelog_section_cut_at_16k() {
    let (upstream, api, repo) = fixture().await;
    // One ASCII byte, then two-byte characters: byte 16384 falls inside one, so
    // the cut must move back to a character boundary (16383).
    let body = format!("a{}", "é".repeat(10_000));
    let file = format!("## [1.2.3]\n{body}\n## [1.2.2]\n- Old.\n");
    upstream
        .github_release()
        .add_file(&repo, &sha('1'), "CHANGELOG.md", file.as_bytes());
    let short = format!("## [1.2.3]\n{}\n", "x".repeat(16 * 1024));
    upstream
        .github_release()
        .add_file(&repo, &sha('2'), "CHANGELOG.md", short.as_bytes());
    let client = connect(&api).await;

    let cut = client
        .changelog_section(&id('1'), "1.2.3")
        .await
        .unwrap()
        .unwrap();
    assert!(cut.cut);
    assert_eq!(cut.text, format!("a{}\n…(cut)", "é".repeat(8191)));
    let body = cut.text.strip_suffix("\n…(cut)").expect("the cut marker");
    assert!(body.len() <= 16 * 1024);

    // Exactly 16 KiB is kept whole.
    let kept = client
        .changelog_section(&id('2'), "1.2.3")
        .await
        .unwrap()
        .unwrap();
    assert!(!kept.cut);
    assert_eq!(kept.text, "x".repeat(16 * 1024));
}

#[tokio::test]
async fn a_section_that_ends_in_the_cut_marker_was_not_cut() {
    let (upstream, api, repo) = fixture().await;
    upstream.github_release().add_file(
        &repo,
        &sha('1'),
        "CHANGELOG.md",
        "## [1.2.3]\n- Short.\n…(cut)\n".as_bytes(),
    );
    let client = connect(&api).await;
    let section = client
        .changelog_section(&id('1'), "1.2.3")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(section.text, "- Short.\n…(cut)");
    assert!(!section.cut);
}

#[tokio::test]
async fn changelog_of_more_than_a_mebibyte_is_unreadable() {
    let (upstream, api, repo) = fixture().await;
    let big = format!("## [1.2.3]\n{}\n", "x".repeat(1024 * 1024));
    upstream
        .github_release()
        .add_file(&repo, &sha('1'), "CHANGELOG.md", big.as_bytes());
    let client = connect(&api).await;
    assert_eq!(
        client
            .changelog_section(&id('1'), "1.2.3")
            .await
            .unwrap_err(),
        GithubError::Unreadable
    );
}

#[tokio::test]
async fn answers_that_repeat_a_large_commit_message_are_read_up_to_1_mib() {
    let (upstream, api, _repo) = fixture().await;
    history(&upstream);
    let client = connect(&api).await;
    let fake = upstream.github_release();
    let compare = format!("...{}", sha('3'));
    let with_message = |len: usize| {
        let commits = json!([{"commit": {"message": "x".repeat(len)}}]);
        Scripted::with_body(
            200,
            json!({"status": "ahead", "commits": commits}).to_string(),
        )
    };
    fake.answer_path_with(&compare, with_message(100 * 1024));
    let tags = json!([{"name": "v1.2.3", "note": "x".repeat(100 * 1024)}]).to_string();
    fake.answer_path_with("/tags", Scripted::with_body(200, tags));
    assert!(client.on_default_branch(&id('1')).await.unwrap());
    assert_eq!(client.release_tags().await.unwrap(), [tag("v1.2.3")]);

    fake.answer_normally();
    fake.answer_path_with(&compare, with_message(1024 * 1024));
    assert_eq!(
        client.on_default_branch(&id('1')).await.unwrap_err(),
        GithubError::Unreadable
    );
}

#[tokio::test]
async fn release_list_may_be_large_but_must_be_a_list_of_releases() {
    let (upstream, api, _repo) = fixture().await;
    let client = connect(&api).await;
    let releases: Vec<Value> = (0..100)
        .map(|n| {
            json!({"id": n, "tag_name": format!("v1.0.{n}"), "draft": false,
                        "assets": [], "body": "x".repeat(2000)})
        })
        .collect();
    let list = Value::Array(releases).to_string();
    assert!(list.len() > 64 * 1024 && list.len() < 1024 * 1024);
    upstream
        .github_release()
        .answer_everything_with(Scripted::with_body(200, list.clone()));
    assert!(
        client
            .release_for_tag(&tag("v1.0.5"))
            .await
            .unwrap()
            .is_some()
    );
    // The same answer is not a commit.
    upstream
        .github_release()
        .answer_everything_with(Scripted::with_body(200, list));
    assert_eq!(
        client.commit(&id('1')).await.unwrap_err(),
        GithubError::Unreadable
    );
}

#[tokio::test]
async fn every_call_carries_the_release_token_not_the_app_jwt() {
    let (upstream, api, _repo) = fixture().await;
    history(&upstream);
    let client = connect(&api).await;
    client.commit(&id('1')).await.unwrap();
    let calls = upstream.github_release().record();
    let jwt = calls[0].headers["authorization"].to_str().unwrap();
    assert!(jwt.contains("eyJ"));
    let call = &calls[2];
    assert_eq!(
        call.headers["authorization"].to_str().unwrap(),
        format!("Bearer {}", crate::testkit::github_release::TOKEN)
    );
    assert_eq!(call.headers["accept-encoding"], "identity");
}
