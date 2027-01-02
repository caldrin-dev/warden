//! Which repositories a rule for calls of GitHub reaches: by GitHub's ID, and in one account.

use warden_broker::policy::GithubAppKey;
use warden_broker::testkit::github_app::{INSTALLATION_ID, RSA2048_PKCS8};
use warden_broker::testkit::github_app_key;

use super::*;

/// Leave to fetch, and to write issues, in each of `repositories`, a name and GitHub's ID.
pub(super) fn in_each(repositories: &[(&str, u64)]) -> Value {
    let permissions = [
        json!({"kind": "fetch"}),
        json!({"kind": "github", "right": "issues:write"}),
    ];
    let entries = repositories.iter().flat_map(|(repository, id)| {
        permissions.iter().map(move |permission| {
            json!({"project": PROJECT, "repository": repository, "repository_id": id,
                   "permission": permission})
        })
    });
    entries.collect()
}

/// What asks for a fetch from `repository`.
pub(super) fn fetching_from(launch: &TestLaunch, repository: &str) -> CreateCall {
    let mut asked = json!(fetching(launch, ADVERTISE));
    asked["repository"] = json!(repository);
    serde_json::from_value(asked).unwrap()
}

/// Give the broker a GitHub App for `example`, and another one for `example-org`.
pub(super) fn two_accounts(broker: &TestBroker) {
    let of_other =
        GithubAppKey::new("987654".to_owned(), INSTALLATION_ID + 1, RSA2048_PKCS8).unwrap();
    let apps = vec![("example", github_app_key().0), ("example-org", of_other)];
    broker.backend.set_github_accounts(apps);
}

/// What asks to create an issue in `repository`.
pub(super) async fn writing_to(
    broker: &TestBroker,
    launch: &TestLaunch,
    repository: &str,
) -> CreateCall {
    let body = json!({"title": "First"}).to_string();
    let path = format!("/repos/{repository}/issues");
    let mut payload = github_payload("POST", &path, "", &body);
    payload["repository"] = json!(repository);
    launch.asking(broker, &payload).await
}

/// The name of a repository can come to mean another one, which GitHub gives another ID.
#[tokio::test]
async fn another_repository_with_the_same_name_has_a_rule_of_its_own() {
    let _few = warden_broker::testkit::few_sessions();
    let (broker, _upstream) = at_github(10).await;
    let app = TestLauncher::stored(&broker, APP, &in_each(&[(REPOSITORY, 1001)])).await;
    let launch = app.register(&Id::random()).await;
    let app = app.kept();
    let mut scenes = broker.into_scenes().await;
    for reach in ["session", "repository"] {
        let broker = scenes.next().await;
        let app = app.on(&broker);
        let asked = || fetching_from(&launch, REPOSITORY);
        always(&broker, &launch, &asked(), reach).await;
        let old = the_rule(&broker).await;
        assert_eq!(passed(&broker, &launch, &asked()).await.1, old);

        app.enrol(&in_each(&[(REPOSITORY, 1002)])).await;
        assert!(!passes(&broker, &launch, &asked()).await, "{reach}");
        always(&broker, &launch, &asked(), reach).await;
        let (_, new) = passed(&broker, &launch, &asked()).await;
        // Neither is a version of the other, so removing one leaves the other.
        assert_ne!(new, old, "{reach}");
        assert_eq!(state_of(&broker, &old).await, "enabled", "{reach}");
    }
}

/// Each account has a GitHub App of its own, and the rule names the one of its call.
#[tokio::test]
async fn a_rule_stays_in_the_account_of_its_call() {
    let _few = warden_broker::testkit::few_sessions();
    let (same, other) = ("example/other", "example-org/service");
    let (broker, _upstream) = at_github(10).await;
    two_accounts(&broker);
    let places = in_each(&[(REPOSITORY, 1001), (same, 1002), (other, 2001)]);
    let app = TestLauncher::stored(&broker, APP, &places).await;
    let launch = app.register(&Id::random()).await;
    for reach in ["project", "all_sessions"] {
        let writes = async |repository| writing_to(&broker, &launch, repository).await;

        always(&broker, &launch, &writes(REPOSITORY).await, reach).await;
        always(&broker, &launch, &fetching_from(&launch, REPOSITORY), reach).await;
        for asked in [writes(same).await, fetching_from(&launch, same)] {
            assert!(passes(&broker, &launch, &asked).await, "{reach}");
        }
        for asked in [writes(other).await, fetching_from(&launch, other)] {
            assert!(!passes(&broker, &launch, &asked).await, "{reach}");
        }
        // A rule for the other account takes the place of none, and none of them is stopped.
        always(&broker, &launch, &writes(other).await, reach).await;
        always(&broker, &launch, &fetching_from(&launch, other), reach).await;
        for repository in [REPOSITORY, other, same] {
            let asked = [writes(repository).await, fetching_from(&launch, repository)];
            for asked in asked {
                assert!(
                    passes(&broker, &launch, &asked).await,
                    "{reach} {repository}"
                );
            }
        }
        let states = "SELECT state FROM automatic_rules WHERE state <> 'deleted'";
        let states: Vec<String> = sqlx::query_scalar(states)
            .fetch_all(&broker.state().pool)
            .await
            .unwrap();
        assert_eq!(states, ["enabled"; 4], "{reach}");
        let page = broker.get("/automatic").await.body;
        for account in ["example", "example-org"] {
            let ends = if reach == "project" { " in" } else { "," };
            let said = format!("any repository of the GitHub account {account}{ends}");
            assert!(page.contains(&said), "{page}");
        }
        remove_all(&broker).await;
    }
}
