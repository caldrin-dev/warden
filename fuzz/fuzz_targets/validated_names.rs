//! The validated types agents send: names, identifiers, goals and the
//! `CreateRequest` JSON body. Each must accept exactly what its documentation
//! says, and deserializing must not get past the check.
//!
//! Input: the text to validate, also read as a JSON body.

#![no_main]

use std::iter;

use libfuzzer_sys::fuzz_target;
use warden_broker_proto::github_permissions::Permission;
use warden_broker_proto::github_token::MAX_REPOSITORIES;
use warden_broker_proto::release::{CommitId, ReleaseTag, RepoName};
use warden_broker_proto::signing::{Audience, Nonce};
use warden_broker_proto::{
    Access, AgentName, CreateRequest, Fingerprint, Goal, Id, SecretName, TargetName, UnixUser,
    Window, fingerprint, is_read_only, modifying_methods, plain_line,
};

/// `^[a-z0-9][a-z0-9-]{0,31}$`
fn is_resource_name(s: &str) -> bool {
    let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    (1..=32).contains(&s.len())
        && s.bytes().next().is_some_and(alnum)
        && s.bytes().all(|b| alnum(b) || b == b'-')
}

/// `^[a-z_][a-z0-9_-]{0,31}$`
fn is_unix_user(s: &str) -> bool {
    let head = |b: u8| b.is_ascii_lowercase() || b == b'_';
    (1..=32).contains(&s.len())
        && s.bytes().next().is_some_and(head)
        && s.bytes()
            .all(|b| head(b) || b.is_ascii_digit() || b == b'-')
}

/// `^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$`, the name not `.` or `..`
fn is_repo_name(s: &str) -> bool {
    let Some((owner, name)) = s.split_once('/') else {
        return false;
    };
    let alnum = |b: u8| b.is_ascii_alphanumeric();
    (1..=39).contains(&owner.len())
        && owner.bytes().next().is_some_and(alnum)
        && owner.bytes().all(|b| alnum(b) || b == b'-')
        && (1..=100).contains(&name.len())
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| alnum(b) || matches!(b, b'.' | b'_' | b'-'))
}

/// `^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$`, at most 64 characters: all that versions
/// up to 0.36.0 accepted, some of which git refuses.
fn is_earlier_release_tag(s: &str) -> bool {
    let Some(rest) = s.strip_prefix('v') else {
        return false;
    };
    let (core, pre) = rest
        .split_once('-')
        .map_or((rest, None), |(c, p)| (c, Some(p)));
    let parts: Vec<&str> = core.split('.').collect();
    s.len() <= 64
        && parts.len() == 3
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
        && pre.is_none_or(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-'))
        })
}

/// An ASCII name that git takes under `refs/tags/`, that `git tag` makes and that GitHub
/// stores, of at most 245 bytes: 255 with `refs/tags/`.
fn is_ascii_git_tag(s: &str) -> bool {
    (1..=245).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_graphic() && !b"~^:?*[\\".contains(&b))
        && !s.contains("..")
        && !s.contains("@{")
        && !s.ends_with('.')
        && !s.split('/').any(|part| {
            part.is_empty() || part.starts_with('.') || part.strip_suffix(".lock").is_some()
        })
        && !s.starts_with('-')
        && s != "HEAD"
        && !s.starts_with("refs/")
        && !is_hex40(&s.to_ascii_lowercase())
}

fn is_hex40(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_hex32(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `xxxx-xxxx-xxxx`
fn is_fingerprint(s: &str) -> bool {
    s.len() == 14
        && s.bytes().enumerate().all(|(i, b)| {
            if i == 4 || i == 9 {
                b == b'-'
            } else {
                matches!(b, b'0'..=b'9' | b'a'..=b'f')
            }
        })
}

/// A JSON string decodes to the same result as `TryFrom`.
macro_rules! check_json {
    ($ty:ty, $text:expr, $parsed:expr) => {{
        if let Ok(json) = serde_json::to_string($text) {
            let decoded = serde_json::from_str::<$ty>(&json);
            assert_eq!(decoded.ok(), $parsed.ok());
        }
    }};
}

/// The check, through both ways in: `TryFrom` and deserialization. What is
/// accepted is kept as it was sent.
macro_rules! check_exact {
    ($ty:ty, $spec:expr, $text:expr) => {{
        let text: &str = $text;
        let parsed = <$ty>::try_from(text.to_owned());
        assert_eq!(parsed.is_ok(), $spec(text), "{}: {text:?}", stringify!($ty));
        if let Ok(parsed) = &parsed {
            assert_eq!(parsed.as_str(), text);
        }
        check_json!($ty, text, parsed);
    }};
}

/// Invisible format characters a goal may never hold: a subset of category Cf,
/// listed here so the check does not use the code's Unicode tables.
fn is_invisible(c: char) -> bool {
    matches!(c,
        '\u{ad}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}' | '\u{70f}' | '\u{180e}'
        | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2064}'
        | '\u{2066}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}'
        | '\u{e0001}' | '\u{e0020}'..='\u{e007f}')
}

/// Spaces other than U+0020, listed here like [`is_invisible`].
fn is_wide_space(c: char) -> bool {
    matches!(
        c,
        '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{202f}' | '\u{205f}' | '\u{3000}'
    )
}

/// Characters that draw nothing, or that fonts draw blank as no character is
/// assigned to them: a subset, listed here like [`is_invisible`].
fn is_blank(c: char) -> bool {
    matches!(
        c,
        '\u{34f}'
            | '\u{115f}'..='\u{1160}'
            | '\u{181a}'..='\u{181f}'
            | '\u{2800}'
            | '\u{3164}'
            | '\u{ffa0}'
            | '\u{fff0}'..='\u{fff8}'
            | '\u{fffc}'
            | '\u{fffe}'..='\u{ffff}'
            | '\u{13441}'..='\u{13442}'
            | '\u{1d159}'
    )
}

/// Private-use characters, which only some fonts draw.
fn is_private_use(c: char) -> bool {
    matches!(c,
        '\u{e000}'..='\u{f8ff}' | '\u{f0000}'..='\u{ffffd}' | '\u{100000}'..='\u{10fffd}')
}

fn is_presentation_selector(c: char) -> bool {
    matches!(c, '\u{fe0e}' | '\u{fe0f}')
}

/// Combining marks: a subset of categories Mn and Me.
fn is_combining_mark(c: char) -> bool {
    matches!(c,
        '\u{300}'..='\u{36f}' | '\u{483}'..='\u{489}' | '\u{591}'..='\u{5bd}'
        | '\u{1ab0}'..='\u{1abe}' | '\u{1dc0}'..='\u{1dff}' | '\u{20d0}'..='\u{20f0}'
        | '\u{fe00}'..='\u{fe0f}' | '\u{fe20}'..='\u{fe2f}')
}

/// A tag that can be asked for now shows as itself: no character of it is hidden or blank.
fn check_shown_tag(tag: &ReleaseTag) {
    let text = tag.as_str();
    assert!(
        !text
            .chars()
            .any(|c| is_wide_space(c) || is_blank(c) || is_private_use(c)),
        "{text:?}"
    );
}

/// A tag that was read, also from what is stored, keeps the line it is on, and its version
/// is safe in a file name.
fn check_read_tag(tag: &ReleaseTag) {
    let text = tag.as_str();
    assert!((1..=245).contains(&text.len()), "{text:?}");
    assert!(
        !text
            .chars()
            .any(|c| c == ' ' || c.is_control() || is_invisible(c)),
        "{text:?}"
    );
    assert!(text.ends_with(tag.version()), "{text:?}");
    let name = tag.file_version();
    assert!(
        !name.is_empty() && !name.starts_with(['-', '.']),
        "{text:?}"
    );
    assert!(
        name.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-')),
        "{text:?}"
    );
}

/// An ASCII tag is accepted in a new release request exactly when git and GitHub take it,
/// and is read from what is stored when an earlier version accepted it too.
fn check_new_release_tag(text: &str) {
    let body = serde_json::json!({
        "goal": "release",
        "access": {
            "kind": "release",
            "repository": "example-owner/example-repo",
            "tag": text,
            "commit": "0123456789abcdef0123456789abcdef01234567",
        },
        "window": "1d",
    });
    let Ok(request) = serde_json::from_value::<CreateRequest>(body) else {
        assert!(
            !is_ascii_git_tag(text) && !is_earlier_release_tag(text),
            "{text:?}"
        );
        return;
    };
    if let Access::Release { tag, .. } = &request.access {
        check_read_tag(tag);
        assert_eq!(
            request.check_new().is_ok(),
            ReleaseTag::try_from(text.to_owned()).is_ok(),
            "{text:?}"
        );
        if request.check_new().is_ok() {
            check_shown_tag(tag);
        }
    }
    if text.is_ascii() {
        assert_eq!(
            request.check_new().is_ok(),
            is_ascii_git_tag(text),
            "{text:?}"
        );
        assert!(
            is_ascii_git_tag(text) || is_earlier_release_tag(text),
            "{text:?}"
        );
    }
}

fn check_goal(text: &str) {
    let parsed = Goal::try_from(text.to_owned());
    let trimmed = text.trim();
    if let Ok(goal) = &parsed {
        let stored = goal.as_str();
        assert_eq!(stored, trimmed);
        assert!((1..=500).contains(&stored.chars().count()));
        assert!(!stored.chars().any(|c| c.is_control() || is_invisible(c)));
        assert!(!stored.chars().any(is_wide_space), "{text:?}");
        let marks: Vec<bool> = stored.chars().map(is_combining_mark).collect();
        assert!(
            !marks.windows(5).any(|run| run.iter().all(|&mark| mark)),
            "{text:?}"
        );
        // Something shows, and nothing blank stands between two spaces: a mark or
        // a selector is on a character, a selector right after it.
        assert!(!stored.chars().any(is_blank), "{text:?}");
        assert!(!stored.chars().any(is_private_use), "{text:?}");
        for (before, c) in iter::once(' ').chain(stored.chars()).zip(stored.chars()) {
            assert!(!(before == ' ' && is_combining_mark(c)), "{text:?}");
            assert!(
                !(is_presentation_selector(c) && is_combining_mark(before)),
                "{text:?}"
            );
        }
    } else {
        // Plain text of an allowed length is never refused.
        assert!(
            trimmed.is_empty()
                || trimmed.chars().count() > 500
                || !trimmed.chars().all(|c| c.is_ascii_graphic() || c == ' '),
            "{text:?}"
        );
    }
    // Deserializing reads stored goals with the rules of earlier versions: it
    // accepts every goal `TryFrom` does, as it is, and nothing those rules refuse.
    if let Ok(json) = serde_json::to_string(text) {
        match serde_json::from_str::<Goal>(&json) {
            Ok(decoded) => {
                assert_eq!(decoded.as_str(), trimmed);
                assert!(!trimmed.chars().any(|c| c.is_control() || is_invisible(c)));
            }
            Err(_) => assert!(parsed.is_err(), "{text:?}"),
        }
    }
}

/// Text made plain follows the rules for a new goal, and text that follows them
/// is left as it is.
fn check_plain_line(text: &str) {
    let plain: String = plain_line(text).collect();
    assert!(
        !plain.chars().any(|c| c != ' ' && c.is_whitespace()),
        "{text:?}"
    );
    assert!(!plain.chars().any(is_private_use), "{text:?}");
    let trimmed = plain.trim();
    if (1..=500).contains(&trimmed.chars().count()) {
        assert!(Goal::try_from(plain.clone()).is_ok(), "{text:?}");
    }
    if let Ok(goal) = Goal::try_from(text.to_owned()) {
        assert_eq!(plain_line(goal.as_str()).collect::<String>(), goal.as_str());
    }
}

/// Whole minutes from one minute to 365 days, with each optional unit in
/// descending order. Split by the unit delimiters to check the wire grammar.
fn window_minutes(text: &str) -> Option<u64> {
    let mut total = 0_u64;
    let mut units = "dhm";
    for part in text.split_inclusive(['d', 'h', 'm']) {
        let unit = part.chars().last()?;
        let (_, remaining) = units.split_once(unit)?;
        units = remaining;
        let digits = part.strip_suffix(unit)?;
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        let scale = match unit {
            'd' => 1440,
            'h' => 60,
            'm' => 1,
            _ => return None,
        };
        total = total.checked_add(digits.parse::<u64>().ok()?.checked_mul(scale)?)?;
    }
    (1..=365 * 1440).contains(&total).then_some(total)
}

fn check_window(text: &str) {
    let parsed = text.parse::<Window>();
    assert_eq!(
        parsed.as_ref().ok().map(|window| window.secs() / 60),
        window_minutes(text),
        "duration differs from the window grammar"
    );
    if let Ok(window) = &parsed {
        assert_eq!(window.to_string().parse::<Window>().ok(), Some(*window));
    }
    check_json!(Window, text, parsed);
}

/// A body that parses survives a round trip, can be fingerprinted and has
/// consistent method warnings.
fn check_request(data: &[u8]) {
    let Ok(request) = serde_json::from_slice::<CreateRequest>(data) else {
        return;
    };
    let Ok(json) = serde_json::to_vec(&request) else {
        panic!("wire types always serialize");
    };
    let Ok(again) = serde_json::from_slice::<CreateRequest>(&json) else {
        panic!("a serialized request parses");
    };
    assert_eq!(again, request);
    let Ok(agent) = AgentName::try_from("build-agent".to_owned()) else {
        panic!("the fixed agent name is valid");
    };
    let digest = fingerprint(&agent, &request);
    assert!(is_fingerprint(digest.as_str()));
    assert_eq!(fingerprint(&agent, &again), digest);
    if let Access::Release {
        repository,
        tag,
        commit,
    } = &request.access
    {
        assert!(is_repo_name(repository.as_str()));
        check_read_tag(tag);
        assert!(is_hex40(commit.as_str()));
    }
    if let Access::GithubToken(github) = &request.access {
        let repositories = &github.repositories;
        assert!(repositories.len() <= MAX_REPOSITORIES);
        for (i, a) in repositories.iter().enumerate() {
            assert!(is_repo_name(a.as_str()));
            assert!(
                repositories[..i]
                    .iter()
                    .all(|b| !a.as_str().eq_ignore_ascii_case(b.as_str()))
            );
        }
        if let Some(automatic) = &github.automatic {
            assert_eq!(repositories.len(), 1);
            assert!(automatic.dir.as_ref().is_none_or(|dir| dir.len() <= 512));
        }
    }
    if let Access::Api {
        methods: Some(methods),
        ..
    } = &request.access
    {
        assert_eq!(is_read_only(methods), modifying_methods(methods).is_empty());
    }
}

/// Compare the accepted wire format with the GitHub permission grammar.
fn check_permission(text: &str) {
    let valid = text.split_once(':').is_some_and(|(name, level)| {
        (1..=64).contains(&name.len())
            && name.starts_with(|c: char| c.is_ascii_lowercase())
            && name
                .chars()
                .all(|c| matches!(c, 'a'..='z' | '0'..='9' | '_'))
            && matches!(level, "read" | "write" | "admin")
            && (name != "metadata" || level == "read")
    });
    match text.parse::<Permission>() {
        Ok(right) => {
            assert!(valid);
            assert_eq!(right.to_string(), text);
        }
        Err(_) => assert!(!valid),
    }
}

fuzz_target!(|data: &[u8]| {
    check_request(data);
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    check_exact!(AgentName, is_resource_name, text);
    check_exact!(TargetName, is_resource_name, text);
    check_exact!(SecretName, is_resource_name, text);
    check_exact!(UnixUser, is_unix_user, text);
    check_exact!(RepoName, is_repo_name, text);
    check_permission(text);
    check_exact!(CommitId, is_hex40, text);
    check_exact!(Id, is_hex32, text);
    check_exact!(Nonce, is_hex32, text);
    check_exact!(Audience, is_hex32, text);
    check_exact!(Fingerprint, is_fingerprint, text);
    check_new_release_tag(text);
    check_goal(text);
    check_plain_line(text);
    check_window(text);
});
