//! A git fetch that the owner approved: what git answers reaches the app as it comes, once, and a
//! stream that was cut never looks like a whole one.

use axum::body::Body;
use axum::http::header;
use axum::response::Response;
use http_body_util::BodyExt as _;
use serde_json::{Value, json};
use sqlx::Row as _;

use warden_broker::testkit::upstream::{Gate, Rest, Scripted};
use warden_broker::testkit::wait::within_hang;
use warden_broker::testkit::{HttpsUpstream, TestBroker, TestLaunch, TestLauncher};
use warden_broker_proto::Id;
use warden_broker_proto::launch::call::CreateCall;
use warden_broker_proto::operation::Digest;

use super::StatusCode;
use super::github::held::owner_revokes;
use super::github::{
    REPOSITORY, approved_as, at_github, calls, handing_over, issue, may, mints, told, use_call,
};
use super::launches::{PROJECT, refused};
use crate::native::github::TOKEN as MINTED;

pub(super) mod cut;
pub(super) mod limits;
mod refusals;
mod wire;

/// Asks which branches and tags there are.
pub(super) const ADVERTISE: &[u8] = b"advertise";
const LIST: &[u8] = b"rpc\n0014command=ls-refs\n00010000";
const REFS: &str = "/example/service.git/info/refs?service=git-upload-pack";
const PACK: &str = "/example/service.git/git-upload-pack";
const REFS_MEDIA: &str = "application/x-git-upload-pack-advertisement";
const PACK_MEDIA: &str = "application/x-git-upload-pack-result";

/// More than the broker holds back of a stream, so that the app gets the start of it.
pub(super) const START: usize = 300 * 1024;

/// What a project is enrolled for that may fetch and create issues.
pub(super) fn may_fetch() -> Value {
    let mut entries = may(&["issues:write"]);
    entries.as_array_mut().unwrap().push(json!({
        "project": PROJECT, "repository": REPOSITORY, "repository_id": 1001,
        "permission": {"kind": "fetch"},
    }));
    entries
}

/// The launcher `name` whose project may fetch, and one launch of it.
pub(super) async fn fetcher<'a>(
    broker: &'a TestBroker,
    name: &str,
) -> (TestLauncher<'a>, TestLaunch) {
    let launcher = TestLauncher::stored(broker, name, &may_fetch()).await;
    let launch = launcher.register(&Id::random()).await;
    (launcher, launch)
}

/// What asks for a fetch by exactly `bytes`.
pub(super) fn fetching(launch: &TestLaunch, bytes: &[u8]) -> CreateCall {
    let asked = json!({
        "generation": launch.generation,
        "nonce": Id::random(),
        "repository": REPOSITORY,
        "call": {"kind": "fetch"},
        "digest": Digest::of(bytes),
    });
    serde_json::from_value(asked).unwrap()
}

/// The operation of a fetch by `bytes`, which the owner approved.
async fn approved(broker: &TestBroker, launch: &TestLaunch, bytes: &[u8]) -> Id {
    approved_as(broker, launch, &fetching(launch, bytes)).await
}

/// Hand over `bytes` as those of `operation`. The body of the answer is not read yet.
pub(super) async fn fetch(
    broker: &TestBroker,
    launch: &TestLaunch,
    operation: &Id,
    bytes: &'static [u8],
) -> Response {
    let mut request = handing_over(launch, operation.as_str(), Body::from(bytes));
    let length = bytes.len().into();
    request.headers_mut().insert(header::CONTENT_LENGTH, length);
    broker.api_stream(request).await
}

/// Have git answer the next request for the branches with `answer`.
pub(super) fn answers(broker: &TestBroker, upstream: &HttpsUpstream, answer: Scripted) {
    mints(broker, upstream, &[("contents", "read")]);
    upstream.script_route(REFS, answer.header("content-type", REFS_MEDIA));
}

/// A stream that git holds back in its middle.
pub(super) struct Held {
    pub(super) gate: Gate,
    /// Opens once git is done with it, or its connection was closed.
    pub(super) done: Gate,
    /// Holds back the end after the rest. It is `gate`, unless git never ends.
    end: Gate,
}

impl Held {
    fn new() -> Self {
        let (gate, done) = (Gate::new(), Gate::new());
        let end = gate.clone();
        Self { gate, done, end }
    }

    /// One that git never ends, so that only a closed connection makes it `done`.
    pub(super) fn endless() -> Self {
        let end = Gate::new();
        Self { end, ..Self::new() }
    }

    /// `size` bytes, and `rest` once the gate opens.
    pub(super) fn answer(&self, size: usize, rest: impl Into<Vec<u8>>) -> Scripted {
        let rest = Rest {
            gate: self.gate.clone(),
            done: self.done.clone(),
            body: rest.into(),
            end: self.end.clone(),
        };
        Scripted::with_body(200, vec![b'a'; size]).then(rest)
    }
}

/// The start of the stream in `response`, which has its head.
pub(super) async fn started(response: Response) -> Body {
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body();
    let first = within_hang("the first bytes", body.frame()).await;
    let first = first.unwrap().unwrap().into_data().unwrap();
    assert!(!first.is_empty() && first.iter().all(|byte| *byte == b'a'));
    body
}

/// How the ledger has the one operation: its phase and the HTTP status of its answer.
pub(super) async fn ledger(broker: &TestBroker, operation: &Id) -> (String, Option<i64>) {
    let row = sqlx::query("SELECT phase, http_status FROM proxy_operations WHERE operation = $1")
        .bind(operation.as_str())
        .fetch_one(&broker.state().pool)
        .await
        .unwrap();
    (row.get("phase"), row.get("http_status"))
}

#[tokio::test]
async fn a_fetch_streams_and_completes() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = fetcher(&broker, "desk-app").await;
    let large = "abcdefgh".repeat(80_000);
    for (bytes, path, media, answer) in [
        (ADVERTISE, REFS, REFS_MEDIA, "000eversion 2\n0000"),
        (LIST, PACK, PACK_MEDIA, large.as_str()),
    ] {
        let operation = approved(&broker, &launch, bytes).await;
        mints(&broker, &upstream, &[("contents", "read")]);
        let scripted = Scripted::with_body(200, answer).header("content-type", media);
        upstream.script_route(path, scripted.header("set-cookie", "unwanted=1"));

        let response = fetch(&broker, &launch, &operation, bytes).await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["content-type"], media);
        assert_eq!(response.headers()["cache-control"], "no-store");
        assert!(!response.headers().contains_key("set-cookie"));
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert!(body == answer.as_bytes(), "{} bytes", body.len());

        let status = told(&broker, &launch, &operation).await;
        assert_eq!(status["status"], "completed");
        let done = ("completed".to_owned(), Some(200));
        assert_eq!(ledger(&broker, &operation).await, done);

        // One credential, to read that repository alone, and one request with it.
        let received = upstream.received();
        let [.., mint, sent] = received.as_slice() else {
            panic!("{} requests", received.len());
        };
        let asked: Value = serde_json::from_slice(&mint.body).unwrap();
        assert_eq!(asked["repository_ids"], json!([1001]));
        let reads = json!({"contents": "read", "metadata": "read"});
        assert_eq!(asked["permissions"], reads);
        assert_eq!(sent.path_and_query, path);
        assert_eq!(sent.headers["git-protocol"], "version=2");
        assert_eq!(sent.body, bytes.strip_prefix(b"rpc\n").unwrap_or_default());

        let again = fetch(&broker, &launch, &operation, bytes).await;
        assert_eq!(again.status(), StatusCode::CONFLICT);
    }
    assert_eq!(calls(&upstream).len(), 2);
    let history = broker.get("/history").await.body;
    assert_eq!(history.matches("<span>Completed</span>").count(), 2);
    assert!(history.contains("git fetch"), "{history}");
    let log = serde_json::to_string(&broker.audit_entries().await).unwrap();
    assert!(!log.contains(MINTED));
}

/// What the app did not take yet can still be cut off, also once git has sent all of it.
#[tokio::test]
async fn a_fetch_completes_only_once_its_last_byte_was_handed_over() {
    let (broker, upstream) = at_github(10).await;
    let (_, launch) = fetcher(&broker, "desk-app").await;
    let mut scenes = broker.into_scenes().await;
    for is_revoked in [false, true] {
        let broker = scenes.next().await;
        upstream.forget();
        let operation = approved(&broker, &launch, ADVERTISE).await;
        let held = Held::new();
        answers(&broker, &upstream, held.answer(1_000, "b"));
        let response = fetch(&broker, &launch, &operation, ADVERTISE).await;
        assert_eq!(response.status(), StatusCode::OK);
        held.gate.open();
        within_hang("the end of git's answer", held.done.opened()).await;
        let status = told(&broker, &launch, &operation).await;
        assert_eq!(status["status"], "uncertain");
        let body = response.into_body();
        let ends = if is_revoked {
            let said = owner_revokes(&broker, &launch, &operation).await;
            assert_eq!(
                said,
                "Revoked. The fetch is ended. The launcher keeps what it already got of the answer."
            );
            assert!(body.collect().await.is_err());
            "uncertain"
        } else {
            assert_eq!(body.collect().await.unwrap().to_bytes().len(), 1_001);
            "completed"
        };
        let status = told(&broker, &launch, &operation).await;
        assert_eq!(status["status"], ends);
    }
}
