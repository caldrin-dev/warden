//! The check of a finished grant, called with grants that the way from the page should
//! never build.

use warden_broker_proto::Window;
use warden_broker_proto::github_permissions::GrantedPermissions;

use super::*;
use crate::approval::passkeys::Assertion;
use crate::requests::github_overlap::end_overlapping;
use crate::requests::{Clock as _, LinkHash, ScopedRepository, begin};
use crate::testkit::{TestBroker, github_app_key};

const NAMES: [&str; 2] = ["example-owner/repo-a", "example-owner/repo-b"];

fn repositories(ids: &[u64]) -> Vec<ScopedRepository> {
    [1, 2, 3]
        .into_iter()
        .zip(NAMES.into_iter().chain(["example-owner/repo-c"]))
        .filter(|(id, _)| ids.contains(id))
        .map(|(id, name)| ScopedRepository {
            id,
            name: name.to_owned().try_into().unwrap(),
            renamed_from: None,
        })
        .collect()
}

/// A pending request for both repositories and the legacy set, whose names are resolved,
/// and its approval token.
async fn pending(accepts_partial: bool) -> (TestBroker, Id, String) {
    let broker = TestBroker::new().await;
    broker.backend.set_github_app(Some(github_app_key().0));
    broker.add_agent("bot").await;
    let request = TestBroker::github_token_request("push the fix", Window::H1, &NAMES);
    let requests = &broker.state().requests;
    let created = requests
        .create_authenticated(&"bot".parse().unwrap(), request, None, accepts_partial)
        .await
        .unwrap();
    let bell = broker.capture.next().await;
    let token = crate::testkit::CapturingNotifier::token(&bell);
    requests
        .record_resolution(&created.id, Resolution::Resolved(repositories(&[1, 2])))
        .await
        .unwrap();
    (broker, created.id, token)
}

fn grant(broker: &TestBroker, ids: &[u64], permissions: &str) -> GrantView {
    let (app, _) = github_app_key();
    let now = broker.clock.now();
    GrantView {
        grant_id: Id::random(),
        not_before: now,
        not_after: now + 3600,
        withheld: None,
        access: GrantAccess::GithubToken(GithubTokenGrant {
            scheduled: None,
            app_id: app.app_id().to_owned(),
            installation_id: app.installation_id(),
            digest: app.policy().destination_digest(),
            repositories: Resolution::Resolved(repositories(ids)).scope().unwrap(),
            permissions: GrantedPermissions::from(PermissionSet::parse(permissions).unwrap()),
            extra_permissions: None,
        }),
    }
}

fn part(repositories: &[u64], permissions: &[&str]) -> Extent {
    Extent::Part(Choice {
        methods: Vec::new(),
        repositories: repositories.to_vec(),
        permissions: permissions.iter().map(|p| (*p).to_owned()).collect(),
    })
}

async fn assertion(broker: &TestBroker) -> Assertion {
    Assertion::by_test_passkey(&broker.state().pool, "passkey").await
}

#[tokio::test]
async fn a_grant_that_is_not_what_was_approved_is_never_stored() {
    const FULL: &str = "contents:write,issues:write,metadata:read,pull_requests:write";
    let (broker, id, token) = pending(true).await;
    let requests = &broker.state().requests;
    let contents = &["contents:write"][..];
    let audited = broker.audit_events("approved").await.len();
    for (what, ids, permissions, extent) in [
        ("all for a part", &[1, 2][..], FULL, part(&[1], contents)),
        (
            "a repository left out",
            &[1, 2],
            "contents:write",
            part(&[1], contents),
        ),
        (
            "a permission left out",
            &[1],
            "contents:write,issues:write",
            part(&[1], contents),
        ),
        (
            "the other repository",
            &[2],
            "contents:write",
            part(&[1], contents),
        ),
        (
            "less than was kept",
            &[1],
            "contents:write",
            part(&[1, 2], contents),
        ),
        ("less than the whole", &[1], FULL, Extent::Whole),
        (
            "fewer permissions than the whole",
            &[1, 2],
            "contents:write",
            Extent::Whole,
        ),
        (
            "a repository not asked for, chosen",
            &[1, 3],
            "contents:write",
            part(&[1, 3], contents),
        ),
        (
            "a level not asked for, chosen",
            &[1],
            "contents:read",
            part(&[1], &["contents:read"]),
        ),
        (
            "a permission not asked for, chosen",
            &[1],
            "checks:write,contents:write",
            part(&[1], &["contents:write", "checks:write"]),
        ),
    ] {
        let grant = grant(&broker, ids, permissions);
        let got = requests
            .mark_approved_to(
                &LinkHash::of_token(&token),
                Window::H1,
                grant,
                assertion(&broker).await,
                &[],
                extent,
            )
            .await;
        assert!(
            matches!(got, Err(RequestError::Corrupt(_))),
            "{what}: {got:?}"
        );
    }
    let mut told = grant(&broker, &[1], "contents:write");
    told.withheld = Some(Box::default());
    let got = requests
        .check_extent(&id, &told, &part(&[1], contents))
        .await;
    assert!(matches!(got, Err(RequestError::Internal(_))));
    let grants: i64 = sqlx::query_scalar("SELECT count(*) FROM grants")
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    assert_eq!(grants, 0);
    assert_eq!(broker.audit_events("approved").await.len(), audited);

    // The same call goes through for what was kept.
    let grant = grant(&broker, &[1], "contents:write");
    requests
        .mark_approved_to(
            &LinkHash::of_token(&token),
            Window::H1,
            grant,
            assertion(&broker).await,
            &[],
            part(&[1], contents),
        )
        .await
        .unwrap();
}

/// The grants to end are read again in the approval's own transaction. One damaged since
/// the page and the audit entries were made refuses there too, as one the owner can revoke.
#[tokio::test]
async fn a_grant_damaged_before_the_approval_commits_is_not_ended() {
    let (broker, id, token) = pending(true).await;
    let requests = &broker.state().requests;
    let held = grant(&broker, &[1], "contents:write");
    let GrantAccess::GithubToken(access) = held.access.clone() else {
        panic!("not a GitHub grant");
    };
    let kept = part(&[1], &["contents:write"]);
    let expected = [held.grant_id.clone()];
    requests
        .mark_approved_to(
            &LinkHash::of_token(&token),
            Window::H1,
            held,
            assertion(&broker).await,
            &[],
            kept,
        )
        .await
        .unwrap();
    let agent = "bot".parse().unwrap();
    for damaged in [false, true] {
        let mut tx = begin(&requests.pool).await.unwrap();
        if damaged {
            sqlx::query("UPDATE github_permissions SET left_out = 'planted'")
                .execute(&mut *tx)
                .await
                .unwrap();
        }
        let ended = end_overlapping(
            &mut tx,
            &agent,
            &Id::random(),
            &access.repositories,
            None,
            &expected,
            broker.clock.now(),
        )
        .await;
        // Dropped, so rolled back.
        if damaged {
            assert!(
                matches!(&ended, Err(RequestError::UnreadableGrant(why)) if why.contains(expected[0].as_str())),
                "{ended:?}"
            );
        } else {
            assert_eq!(ended.unwrap(), std::slice::from_ref(&id));
        }
    }
}

#[tokio::test]
async fn a_repository_is_never_left_out_for_a_client_that_does_not_accept_it() {
    let (broker, _, token) = pending(false).await;
    let got = broker
        .state()
        .requests
        .mark_approved_to(
            &LinkHash::of_token(&token),
            Window::H1,
            grant(&broker, &[1], "contents:write"),
            assertion(&broker).await,
            &[],
            part(&[1], &["contents:write"]),
        )
        .await;
    assert!(
        matches!(&got, Err(RequestError::Rejected(why)) if why == ALL_REPOSITORIES),
        "{got:?}"
    );
}
