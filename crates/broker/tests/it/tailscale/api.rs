//! The calls by which warden gets a token for one approved call.

use serde_json::json;
use warden_broker::issuer::Issuer;
use warden_broker::policy::TailscaleTarget;
use warden_broker::tailscale::{Api, Child, Refusal, Token};
use warden_broker::testkit::tailscale::{FakeTailscale, ISSUER_URL, TAILNET, TOKEN_PREFIX, issuer};
use warden_broker::testkit::{ManualClock, TEST_START};
use warden_broker_proto::Id;

use crate::common::logs::Logs;

const SCOPES: &[&str] = &["federated_keys", "devices:core", "auth_keys"];

struct Setup {
    fake: FakeTailscale,
    target: TailscaleTarget,
    issuer: Issuer,
    clock: ManualClock,
}

impl Setup {
    async fn new(scopes: &[&str]) -> Self {
        let issuer = issuer();
        let fake = FakeTailscale::start(&issuer.jwks(None).unwrap()).await;
        let parent = fake.add_parent(scopes, &["tag:ci"]);
        let target = fake.target(&parent);
        let clock = ManualClock::new(TEST_START);
        Self {
            fake,
            target,
            issuer,
            clock,
        }
    }

    fn api(&self) -> Api<'_> {
        Api::new(&self.target, &self.issuer, &self.clock)
    }
}

fn owned(texts: &[&str]) -> Vec<String> {
    texts.iter().map(|text| (*text).to_owned()).collect()
}

fn subject(request: &Id) -> String {
    format!("warden:tailscale:call:{request}")
}

/// Make a child for `request` with `scopes` and `tags`.
async fn create(
    api: &Api<'_>,
    parent: &Token,
    request: &Id,
    scopes: &[&str],
    tags: &[&str],
) -> Result<String, Refusal> {
    let (scopes, tags) = (owned(scopes), owned(tags));
    let child = Child {
        request,
        scopes: &scopes,
        tags: &tags,
    };
    api.create(parent, &child).await
}

#[tokio::test]
async fn a_parent_token_then_a_child_then_its_token() {
    let setup = Setup::new(SCOPES).await;
    let api = setup.api();
    let parent = api.parent().await.unwrap();
    let request = Id::random();
    let id = create(&api, &parent, &request, &["devices:core:read"], &["tag:ci"])
        .await
        .unwrap();

    let made = setup.fake.identities().pop().unwrap();
    assert_eq!(made.id, id);
    assert_eq!(made.issuer, ISSUER_URL);
    assert_eq!(made.subject, subject(&request));
    assert_eq!(made.description, format!("warden-{request}"));
    assert_eq!(made.scopes, ["devices:core:read"]);
    assert_eq!(made.tags, ["tag:ci"]);

    let token = api.token(&id, &made.subject).await.unwrap();
    // It holds what the child holds, and so cannot read identities.
    let refused = api.read(&token, &id).await.unwrap_err();
    assert_eq!(refused, Refusal(Some(403), None));

    let children = api.children(&parent).await.unwrap();
    let [child] = children.as_slice() else {
        panic!("the parent and the auth key are no children: {children:?}");
    };
    assert_eq!((&child.id, &child.subject), (&id, &made.subject));
    assert_eq!(child.created, TEST_START);
}

#[tokio::test]
async fn the_parents_own_entry_is_its_ceiling() {
    let setup = Setup::new(SCOPES).await;
    let api = setup.api();
    let parent = api.parent().await.unwrap();
    let ceiling = api.read(&parent, &setup.target.parent).await.unwrap();
    let scopes: Vec<_> = ceiling.scopes.iter().collect();
    assert_eq!(scopes, ["auth_keys", "devices:core", "federated_keys"]);
    let tags: Vec<_> = ceiling.tags.iter().collect();
    assert_eq!(tags, ["tag:ci"]);
    assert_eq!(ceiling.read_at, TEST_START);
}

#[tokio::test]
async fn the_child_cannot_have_a_scope_the_parent_lacks() {
    let setup = Setup::new(SCOPES).await;
    let api = setup.api();
    let parent = api.parent().await.unwrap();
    let request = Id::random();
    let ci = &["tag:ci"];
    let refused = create(&api, &parent, &request, &["devices:core", "dns"], ci).await;
    let named = |status, name: &str| Err(Refusal(Some(status), Some(name.to_owned())));
    assert_eq!(refused, named(403, "dns"));
    let refused = create(&api, &parent, &request, &["auth_keys"], &["tag:prod"]).await;
    assert_eq!(refused, named(400, "tag:prod"));
    // Nothing is named when Tailscale names nothing.
    for scope in ["auth_keys", "devices:core"] {
        let refused = create(&api, &parent, &request, &[scope], &[]).await;
        assert_eq!(refused, Err(Refusal(Some(400), None)), "{scope}");
    }
    assert_eq!(setup.fake.identities().len(), 1);
}

#[tokio::test]
async fn deleting_the_child_ends_its_token() {
    let setup = Setup::new(&["federated_keys"]).await;
    let api = setup.api();
    let parent = api.parent().await.unwrap();
    let request = Id::random();
    // With this scope, the child's own token can show that it works.
    let id = create(&api, &parent, &request, &["federated_keys:read"], &[])
        .await
        .unwrap();
    let token = api.token(&id, &subject(&request)).await.unwrap();
    api.read(&token, &id).await.unwrap();
    api.delete(&parent, &id).await.unwrap();
    let ended = Refusal(Some(401), None);
    assert_eq!(api.read(&token, &id).await.unwrap_err(), ended);
    let again = api.token(&id, &subject(&request)).await;
    assert_eq!(again.unwrap_err(), ended);
}

#[tokio::test]
async fn deleting_twice_is_ok() {
    let setup = Setup::new(SCOPES).await;
    let api = setup.api();
    let parent = api.parent().await.unwrap();
    let id = create(&api, &parent, &Id::random(), &["devices:core:read"], &[])
        .await
        .unwrap();
    api.delete(&parent, &id).await.unwrap();
    api.delete(&parent, &id).await.unwrap();
    setup.fake.fail_next(&id, 500);
    let failed = api.delete(&parent, &id).await;
    assert_eq!(failed, Err(Refusal(Some(500), None)));
}

#[tokio::test]
async fn a_pass_for_one_child_does_not_work_for_another() {
    let setup = Setup::new(SCOPES).await;
    let api = setup.api();
    let parent = api.parent().await.unwrap();
    let (one, two) = (Id::random(), Id::random());
    let read = &["devices:core:read"];
    let first = create(&api, &parent, &one, read, &[]).await.unwrap();
    let second = create(&api, &parent, &two, read, &[]).await.unwrap();
    for (id, request) in [(&first, &two), (&second, &one)] {
        let refused = api.token(id, &subject(request)).await.unwrap_err();
        assert_eq!(refused, Refusal(Some(401), None));
    }
    api.token(&first, &subject(&one)).await.unwrap();
    // The subject of the parent does not do for a child either.
    let parents = api.token(&first, "warden:tailscale:parent").await;
    assert_eq!(parents.unwrap_err(), Refusal(Some(401), None));
}

#[tokio::test]
async fn a_429_is_a_refusal_with_its_status() {
    let setup = Setup::new(SCOPES).await;
    let api = setup.api();
    let limited = Refusal(Some(429), None);
    setup.fake.fail_next("/token-exchange", 429);
    assert_eq!(api.parent().await.unwrap_err(), limited);
    let parent = api.parent().await.unwrap();
    setup.fake.fail_next("/keys", 429);
    let made = create(&api, &parent, &Id::random(), &["devices:core:read"], &[]).await;
    assert_eq!(made, Err(limited.clone()));
    setup.fake.fail_next("/keys", 429);
    assert_eq!(api.children(&parent).await.unwrap_err(), limited);
    // It is not tried again by itself.
    assert_eq!(setup.fake.calls().len(), 4);
}

#[tokio::test]
async fn no_answer_is_a_refusal_without_a_status() {
    let setup = Setup::new(SCOPES).await;
    // A redirect is an answer, and is not followed.
    setup.fake.fail_next("/token-exchange", 302);
    let refused = setup.api().parent().await.unwrap_err();
    assert_eq!(refused, Refusal(Some(302), None));
    // Without the fake's CA, there is no connection to it.
    let (parent, origin) = (&setup.target.parent, setup.fake.origin());
    let untrusted =
        TailscaleTarget::new("tailnet-01", "item", TAILNET, parent, origin, None).unwrap();
    let refused = Api::new(&untrusted, &setup.issuer, &setup.clock)
        .parent()
        .await;
    assert_eq!(refused.unwrap_err(), Refusal(None, None));
    assert_eq!(setup.fake.calls().len(), 1);
}

/// Neither what Tailscale would not say, nor a token that it repeats, is taken for an answer.
#[tokio::test]
async fn an_answer_that_warden_cannot_use_is_a_refusal_without_a_status() {
    let setup = Setup::new(SCOPES).await;
    let (api, fake) = (setup.api(), &setup.fake);
    let parent = api.parent().await.unwrap();
    let id = setup.target.parent.as_str();
    let unusable = Refusal(None, None);
    for entry in [
        json!({"scopes": ["dns"], "tags": ["<token>"]}),
        json!({"scopes": ["dns\u{202e}"]}),
        json!({"scopes": "dns"}),
        json!({"scopes": ["dns"], "more": "a".repeat(256 * 1024)}),
    ] {
        fake.answer_next(id, &entry);
        assert_eq!(api.read(&parent, id).await.unwrap_err(), unusable);
    }
    let subject = "warden:tailscale:call:0";
    let time = "2026-12-27T10:00:00Z";
    // A child that cannot be deleted, or an identity that may be one, is not left out.
    for key in [
        json!({"id": "k1", "keyType": "federated", "created": time}),
        json!({"id": "k1", "created": time}),
        json!({"id": "k1", "keyType": "federated", "subject": subject}),
        json!({"id": "../k1", "keyType": "federated", "subject": subject, "created": time}),
    ] {
        fake.answer_next("/keys", &json!({"keys": [key]}));
        let refused = api.children(&parent).await.unwrap_err();
        assert_eq!(refused, unusable, "{key}");
    }
    fake.answer_next("/keys", &json!({"id": "<token>/../k1"}));
    let made = create(&api, &parent, &Id::random(), &["devices:core:read"], &[]).await;
    assert_eq!(made, Err(unusable.clone()));
    fake.answer_next("/token-exchange", &json!({"access_token": "a\nb"}));
    assert_eq!(api.parent().await.unwrap_err(), unusable);
}

/// The fake repeats the token and the body in each failure.
#[tokio::test]
async fn no_token_or_pass_is_in_the_debug_form_or_the_logs() {
    let logs = Logs::capture_all();
    let setup = Setup::new(SCOPES).await;
    let api = setup.api();
    let parent = api.parent().await.unwrap();
    let request = Id::random();
    let id = create(&api, &parent, &request, &["devices:core:read"], &[])
        .await
        .unwrap();
    let token = api.token(&id, &subject(&request)).await.unwrap();
    for path in ["/token-exchange", "/keys", "/keys/"] {
        setup.fake.fail_next(path, 403);
    }
    let refusals = (
        api.parent().await,
        api.children(&parent).await,
        api.delete(&parent, &id).await,
    );
    let seen = format!(
        "{refusals:?} {parent:?} {token:?} {api:?} {:?}",
        setup.target
    );
    assert!(seen.contains("403"), "{seen}");
    assert_eq!(logs.count("Tailscale refused a call"), 3);
    for secret in [TOKEN_PREFIX, "eyJ"] {
        assert!(!seen.contains(secret), "{seen}");
        assert_eq!(logs.line_with(secret), None);
    }
}
