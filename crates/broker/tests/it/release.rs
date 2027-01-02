//! Phone-approved releases: requests, checked against a fake GitHub before the owner
//! is asked. Keys are generated for each test; time only moves through the broker's
//! manual clock.

use getrandom::{SysRng, rand_core::UnwrapErr};
use ssh_key::{Algorithm, PrivateKey};
use warden_broker::github_app::GithubApi;
use warden_broker::policy::{ReleaseAppKey, ReleaseSigningKey};
use warden_broker::testkit::github_app::RSA2048_PKCS8;
use warden_broker::testkit::{HttpsUpstream, TestBroker};
use warden_broker_proto::release::RepoName;

mod ahead;
mod approve;
mod audit_first;
mod automatic;
mod broken_off;
mod cut_publish;
mod manifest;
mod names;
mod pre_approval;
mod publish;
mod publish_changed;
mod publish_outcome;
mod refused_ref;
mod request;
mod steps;
mod tag;
mod unconfirmed_end;
mod untold;

const REPO: &str = "example-owner/example-repo";
/// The head of the default branch.
const HEAD: &str = "0123456789abcdef0123456789abcdef01234567";
/// The commit before it.
const PARENT: &str = "1111111111111111111111111111111111111111";
/// A commit that is not on the default branch.
const SIDE: &str = "2222222222222222222222222222222222222222";
/// 2026-11-08T12:00:00Z, when the fake GitHub's tokens are valid.
const NOW: i64 = 1_794_139_200;
const MANIFEST: (&str, &str) = ("warden-{version}-SHA256SUMS", "warden-release");

fn repo(name: &str) -> RepoName {
    name.to_owned().try_into().unwrap()
}

/// What a repository's release item asks the broker to do.
#[derive(Clone, Copy)]
enum Shape {
    /// Tag, sign a manifest and publish.
    Everything,
    /// Tag only.
    TagOnly,
    /// Publish the draft, with no manifest.
    PublishOnly,
    /// Tag and sign a manifest, without publishing.
    TagAndManifest,
}

/// A broker with the release App and a release key for [`REPO`], a fake GitHub
/// where the App is installed on it, an enrolled agent `build-agent`, and the
/// release key.
struct Harness {
    broker: TestBroker,
    upstream: HttpsUpstream,
    key: PrivateKey,
    /// The API key of agent `build-agent`.
    agent_key: String,
}

async fn harness(shape: Shape) -> Harness {
    harness_with(shape, |api| api).await
}

/// [`harness`], with the broker's access to GitHub changed by `adjust`.
async fn harness_with(shape: Shape, adjust: impl FnOnce(GithubApi) -> GithubApi) -> Harness {
    let upstream = HttpsUpstream::start().await;
    let origin: url::Url = upstream.origin().parse().unwrap();
    let api = GithubApi::pinned(
        origin.clone(),
        // The fake takes asset uploads on this path only, as GitHub's uploads host
        // is another host.
        origin.join("uploads").unwrap(),
        upstream.ca_pem().as_bytes().to_vec(),
    );
    let broker = TestBroker::with_github_api(adjust(api)).await;
    broker.clock.set(NOW);
    let key = PrivateKey::random(&mut UnwrapErr(SysRng), Algorithm::Ed25519).unwrap();
    broker.backend.add_release_key(release_key(shape, &key));
    broker.backend.set_release_app(Some(
        ReleaseAppKey::new(
            "987654".to_owned(),
            std::str::from_utf8(RSA2048_PKCS8).unwrap(),
        )
        .unwrap(),
    ));
    let agent_key = broker.add_agent("build-agent").await;

    let github = upstream.github_release();
    let repository = repo(REPO);
    github.install(&repository);
    github.add_commit(
        &repository,
        PARENT,
        "Start the project\n",
        "2026-11-01T09:00:00Z",
        &[],
    );
    github.add_commit(
        &repository,
        HEAD,
        "Add the release workflow\n\nMore detail.\n",
        "2026-11-07T10:30:00Z",
        &[PARENT],
    );
    github.add_commit(
        &repository,
        SIDE,
        "Work on another branch\n",
        "2026-11-06T10:30:00Z",
        &[PARENT],
    );
    github.set_default_branch(&repository, "main", HEAD);
    Harness {
        broker,
        upstream,
        key,
        agent_key,
    }
}

/// The release item of [`REPO`] that holds `key` and asks for `shape`.
fn release_key(shape: Shape, key: &PrivateKey) -> ReleaseSigningKey {
    let (manifest, publish) = match shape {
        Shape::Everything => (Some(MANIFEST), true),
        Shape::TagOnly => (None, false),
        Shape::PublishOnly => (None, true),
        Shape::TagAndManifest => (Some(MANIFEST), false),
    };
    ReleaseSigningKey::for_tests(REPO, key.clone(), manifest, publish)
}

impl Harness {
    /// Have the release item of [`REPO`] ask for `shape` from now on, with the same key.
    fn reshape(&self, shape: Shape) {
        let key = release_key(shape, &self.key);
        self.broker.backend.replace_release_keys(key);
    }

    /// Add the annotated tag `tag` whose object is `raw` to [`REPO`].
    fn annotate(&self, tag: &str, raw: &[u8]) {
        let _id = self
            .upstream
            .github_release()
            .add_annotated_tag(&repo(REPO), tag, raw);
    }
}

/// The tag the tests release.
const TAG: &str = "v1.2.3";

/// A broker that can release [`REPO`], the API key of its agent and its GitHub.
pub(crate) async fn ready() -> (TestBroker, String, Option<HttpsUpstream>) {
    let h = harness(Shape::Everything).await;
    (h.broker, h.agent_key, Some(h.upstream))
}

/// A request to release [`TAG`] in [`REPO`] at [`HEAD`].
pub(crate) fn asked(goal: &str) -> warden_broker_proto::CreateRequest {
    TestBroker::release_request(goal, REPO, TAG, HEAD, warden_broker_proto::Window::D1)
}

/// The request for the next `count` releases of `repository`, for `days` days.
fn asked_ahead(
    goal: &str,
    repository: &str,
    count: u8,
    days: i64,
) -> warden_broker_proto::CreateRequest {
    warden_broker_proto::CreateRequest {
        goal: goal.parse().unwrap(),
        access: warden_broker_proto::Access::ReleasePermission {
            repository: repo(repository),
            count: count.try_into().unwrap(),
        },
        window: warden_broker_proto::Window::from_secs(days * 86_400).unwrap(),
        session: None,
        link: None,
    }
}

/// A request for the next two releases of [`REPO`].
pub(crate) fn asked_for_two(goal: &str) -> warden_broker_proto::CreateRequest {
    asked_ahead(goal, REPO, 2, 7)
}

/// Request and approve a release of [`TAG`] in [`REPO`] at [`HEAD`] as
/// `build-agent`; its active grant.
async fn approved(h: &Harness) -> warden_broker::requests::ActiveRelease {
    approved_tag(h, TAG).await
}

/// [`approved`], for a release of `tag`.
async fn approved_tag(h: &Harness, tag: &str) -> warden_broker::requests::ActiveRelease {
    approved_at(h, tag, HEAD).await
}

/// [`approved`], for a release of `tag` at `commit`.
async fn approved_at(
    h: &Harness,
    tag: &str,
    commit: &str,
) -> warden_broker::requests::ActiveRelease {
    let request = warden_broker_proto::CreateRequest {
        goal: "Release 1.2.3".to_owned().try_into().unwrap(),
        access: warden_broker_proto::Access::Release {
            repository: repo(REPO),
            tag: tag.to_owned().try_into().unwrap(),
            commit: commit.to_owned().try_into().unwrap(),
        },
        window: warden_broker_proto::Window::D1,
        session: None,
        link: None,
    };
    let (_, token) = h.broker.create_request("build-agent", request).await;
    let done = h
        .broker
        .approve(&token, warden_broker_proto::Window::D1)
        .await;
    assert_eq!(done.status, http::StatusCode::OK, "{}", done.body);
    h.broker
        .state()
        .requests
        .active_release(
            &"build-agent".parse().unwrap(),
            &repo(REPO),
            &tag.to_owned().try_into().unwrap(),
        )
        .await
        .unwrap()
        .expect("the grant is active")
}
