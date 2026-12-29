//! Which rows of an enrolment let a project ask for a call.

use warden_broker_proto::Id;
use warden_broker_proto::launch::call::CallAction;
use warden_broker_proto::release::RepoName;

use super::{Enrolled, Enrolment, MayAsk, NotEnrolled};

const SERVICE: &str = "example/service";
const WEBSITE: &str = "example/website";

fn repository(name: &str) -> RepoName {
    name.parse().unwrap()
}

/// An enrolment with a row for each of `rows`, whose revisions count up from 1.
fn enrolment(rows: Vec<(&str, MayAsk)>) -> Enrolment {
    let entries = (1..).zip(rows).map(|(revision, (name, may_ask))| Enrolled {
        revision,
        repository: repository(name),
        repository_id: may_ask.is_of_github().then_some(1001),
        may_ask,
    });
    Enrolment {
        project: Id::random(),
        entries: entries.collect(),
    }
}

fn github(right: &str) -> MayAsk {
    MayAsk::Github {
        right: right.to_owned(),
    }
}

/// The revision of the row that lets the project ask for a call that needs `right`.
fn covered(enrolment: &Enrolment, name: &str, right: &str) -> Result<i64, NotEnrolled> {
    let action = CallAction::Github {
        method: "GET".to_owned(),
        path: format!("/repos/{name}/issues"),
        right: right.to_owned(),
    };
    enrolment
        .covers(&repository(name), &action)
        .map(|row| row.revision)
}

#[test]
fn a_call_needs_a_row_of_its_right_and_level() {
    let enrolled = enrolment(vec![
        (SERVICE, MayAsk::Fetch {}),
        (SERVICE, github("issues:write")),
        (SERVICE, github("contents:read")),
    ]);
    assert_eq!(covered(&enrolled, SERVICE, "issues:write"), Ok(2));
    assert_eq!(covered(&enrolled, SERVICE, "contents:read"), Ok(3));
    // As for a delegate, a right is one level: to write is not to read, nor the reverse.
    for right in ["issues:read", "contents:write", "pull_requests:read"] {
        let answer = covered(&enrolled, SERVICE, right);
        assert_eq!(answer, Err(NotEnrolled::Permission), "{right}");
    }
}

/// The first row that has the branch stands for it, so another one that also has it does not change
/// what the owner was asked by.
#[test]
fn a_push_needs_a_row_whose_prefix_the_branch_has() {
    let prefix = |prefix: &str| MayAsk::Push {
        prefix: prefix.to_owned(),
    };
    let enrolled = enrolment(vec![
        (SERVICE, MayAsk::Fetch {}),
        (SERVICE, github("contents:write")),
        (SERVICE, prefix("fix/a/")),
        (SERVICE, prefix("topic/")),
        (SERVICE, prefix("topic/a/")),
    ]);
    let covered = |action: CallAction| {
        let row = enrolled.covers(&repository(SERVICE), &action);
        row.map(|row| row.revision)
    };
    for (branch, revision) in [
        ("topic/a", Ok(4)),
        ("topic/a/b", Ok(4)),
        ("fix/a/b", Ok(3)),
        ("fix/a", Err(NotEnrolled::Permission)),
        ("fix/ab", Err(NotEnrolled::Permission)),
        ("topicx/a", Err(NotEnrolled::Permission)),
        ("Topic/a", Err(NotEnrolled::Permission)),
        ("other/topic/a", Err(NotEnrolled::Permission)),
    ] {
        let push = CallAction::Push {
            branch: branch.to_owned(),
        };
        assert_eq!(covered(push), revision, "{branch}");
    }
    assert_eq!(covered(CallAction::PushRefs {}), Ok(3));
}

/// No branch that a launcher can push to has such a prefix, so it would let the project ask for
/// nothing. A row that was stored before this was refused takes nothing from the others of its app.
#[test]
fn a_prefix_that_no_pushed_branch_can_have_is_refused_when_it_is_given() {
    let project = "a".repeat(32);
    let given = |prefix: &str| {
        let list = serde_json::json!([{
            "project": project, "repository": SERVICE, "repository_id": 1001,
            "permission": {"kind": "push", "prefix": prefix},
        }]);
        super::parse(list.to_string().as_bytes())
    };
    let of_length = |bytes: usize| format!("{}/", "a".repeat(bytes - 1));
    for prefix in ["topic/", "HEAD/", "mainly/", "topic/main/", &of_length(119)] {
        assert!(given(prefix).is_ok(), "{prefix}");
    }
    for prefix in [
        "main/",
        "Main/",
        "release/",
        "stable/a/",
        "-topic/",
        &of_length(120),
        &of_length(160),
    ] {
        let why = given(prefix).err().unwrap().to_string();
        assert!(why.contains("at most 119 bytes"), "{prefix}: {why}");
        let permission = format!(r#"{{"kind":"push","prefix":"{prefix}"}}"#);
        let row = (project.clone(), SERVICE.to_owned(), Some(1001), permission);
        assert!(super::entries(vec![row]).is_ok(), "{prefix}");
    }
}

#[test]
fn a_row_is_of_one_repository() {
    let enrolled = enrolment(vec![
        (SERVICE, github("issues:write")),
        (WEBSITE, MayAsk::Commit {}),
    ]);
    let answer = covered(&enrolled, "example/other", "issues:write");
    assert_eq!(answer, Err(NotEnrolled::Repository));
    let answer = covered(&enrolled, WEBSITE, "issues:write");
    assert_eq!(answer, Err(NotEnrolled::Permission));
}

/// Whatever row of them is withdrawn and given again, the newest is another one then.
#[test]
fn a_call_that_needs_several_rights_needs_a_row_of_each() {
    let both = "issues:write,pull_requests:read";
    for rows in [
        ["pull_requests:read", "issues:write"],
        ["issues:write", "pull_requests:read"],
    ] {
        let mut enrolled = enrolment(rows.map(|right| (SERVICE, github(right))).into());
        assert_eq!(covered(&enrolled, SERVICE, both), Ok(2));
        enrolled.entries.pop();
        let answer = covered(&enrolled, SERVICE, both);
        assert_eq!(answer, Err(NotEnrolled::Permission), "only {}", rows[0]);
    }
}
