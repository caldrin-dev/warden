//! The calls by which warden gets a token for one approved call.

use serde_json::{Value, json};
use warden_broker::issuer::Issuer;
use warden_broker::policy::TailscaleTarget;
use warden_broker::tailscale::{Api, Child, Listed, Listing, Refusal, Token};
use warden_broker::testkit::tailscale::{FakeTailscale, ISSUER_URL, TOKEN_PREFIX, issuer};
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
    assert_eq!(refused, Refusal::of(403));

    // The parent and the auth key are no children.
    let listed = Listed {
        id,
        request,
        created: TEST_START,
    };
    assert_eq!(api.children(&parent).await, Ok(only(listed)));
}

/// A list of `child` alone.
fn only(child: Listed) -> Listing {
    Listing {
        children: vec![child],
        skipped: 0,
    }
}

/// Another warden, or the owner, can have identities that look like a child of this one.
#[tokio::test]
async fn only_what_this_warden_made_is_its_child() {
    let setup = Setup::new(SCOPES).await;
    let api = setup.api();
    let parent = api.parent().await.unwrap();
    let request = Id::random();
    let id = create(&api, &parent, &request, &["devices:core:read"], &[])
        .await
        .unwrap();
    let time = "2026-12-27T10:00:00Z";
    let mine = json!({"id": id, "keyType": "federated", "created": time,
        "issuer": ISSUER_URL, "subject": subject(&request)});
    let with = |member: &str, value: Value| {
        let mut key = mine.clone();
        key[member] = value;
        key
    };
    let listed = async |other: Value| {
        // The other one comes first, and does not hide this one.
        let keys = json!({"keys": [other, mine]});
        setup.fake.answer_next("/keys", &keys);
        let listing = api.children(&parent).await.unwrap();
        assert_eq!(listing.children.len(), 1, "{other}: {listing:?}");
        assert_eq!(listing.children[0].request, request);
        listing.skipped
    };
    for other in [
        with("issuer", json!("https://other.example.org")),
        with("subject", json!("warden:tailscale:parent")),
        with("subject", json!("warden:tailscale:calls")),
        // Deleted already.
        with("invalid", json!(true)),
        with("revoked", json!(time)),
        json!({"id": "k1", "keyType": "auth", "created": time}),
        json!({"id": "k1", "keyType": "client", "created": time}),
    ] {
        assert_eq!(listed(other.clone()).await, 0, "{other}");
    }
    // Each of these can be a child, of which warden cannot say enough.
    for other in [
        with("subject", json!("warden:tailscale:call:*")),
        with("subject", json!(format!("{}0", subject(&request)))),
        with("subject", json!("")),
        with("subject", Value::Null),
        with("subject", json!(1)),
        with("issuer", Value::Null),
        with("created", Value::Null),
        with("created", json!("yesterday")),
        with("id", json!("../k1")),
        with("id", Value::Null),
        json!({"id": "k1", "created": time}),
        json!("k1"),
    ] {
        assert_eq!(listed(other.clone()).await, 1, "{other}");
    }
    // What is no list at all is refused.
    for nothing in [json!({}), json!({"keys": null}), json!({"keys": {}})] {
        setup.fake.answer_next("/keys", &nothing);
        let refused = api.children(&parent).await;
        assert_eq!(refused, Err(Refusal::default()), "{nothing}");
    }
}

/// Tailscale still answers a read of a deleted identity.
#[tokio::test]
async fn a_deleted_identity_is_neither_read_nor_listed() {
    let setup = Setup::new(SCOPES).await;
    let api = setup.api();
    let parent = api.parent().await.unwrap();
    let id = create(&api, &parent, &Id::random(), &["devices:core:read"], &[])
        .await
        .unwrap();
    api.read(&parent, &id).await.unwrap();
    api.delete(&parent, &id).await.unwrap();
    let unusable = Err(Refusal::default());
    assert_eq!(api.read(&parent, &id).await, unusable);
    let gone = api.children(&parent).await.unwrap();
    assert_eq!((gone.children.len(), gone.skipped), (0, 0));
    let revoked = json!({"scopes": ["dns"], "revoked": "2026-12-27T10:00:00Z"});
    setup.fake.answer_next(&setup.target.parent, &revoked);
    assert_eq!(api.read(&parent, &setup.target.parent).await, unusable);
}

/// A child that Tailscale made otherwise than asked could do more than was approved.
#[tokio::test]
async fn a_child_made_otherwise_than_asked_is_deleted_and_refused() {
    let setup = Setup::new(SCOPES).await;
    let api = setup.api();
    let parent = api.parent().await.unwrap();
    let request = Id::random();
    let right = json!({"id": "<id>", "scopes": ["devices:core:read"], "tags": ["tag:ci"],
        "subject": subject(&request)});
    let make = || create(&api, &parent, &request, &["devices:core:read"], &["tag:ci"]);
    for (member, value) in [
        ("scopes", json!(["devices:core"])),
        ("scopes", json!(["devices:core:read", "dns"])),
        ("scopes", json!([])),
        ("scopes", Value::Null),
        ("scopes", json!("devices:core:read")),
        ("tags", json!(["tag:ci", "tag:prod"])),
        ("tags", Value::Null),
        ("subject", json!("warden:tailscale:call:*")),
    ] {
        let mut wrong = right.clone();
        wrong[member] = value;
        setup.fake.answer_next("/keys", &wrong);
        assert_eq!(make().await, Err(Refusal::default()), "{wrong}");
        assert_eq!(setup.fake.identities().len(), 1, "{wrong}");
    }
    // It is refused also if it cannot be deleted.
    let mut wrong = right.clone();
    wrong["scopes"] = json!(["devices:core"]);
    setup.fake.answer_next("/keys", &wrong);
    setup.fake.fail_next("/keys/", 503);
    assert_eq!(make().await, Err(Refusal::default()));
    assert_eq!(setup.fake.identities().len(), 2);

    // Tailscale documents the subject, but was not seen to answer it.
    let mut unsaid = right;
    unsaid.as_object_mut().unwrap().remove("subject");
    setup.fake.answer_next("/keys", &unsaid);
    make().await.unwrap();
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
    let named = |status, name: &str| {
        let missing = Some(name.to_owned());
        Err(Refusal {
            missing,
            ..Refusal::of(status)
        })
    };
    assert_eq!(refused, named(403, "dns"));
    let refused = create(&api, &parent, &request, &["auth_keys"], &["tag:prod"]).await;
    assert_eq!(refused, named(400, "tag:prod"));
    // Nothing is named when Tailscale names nothing.
    for scope in ["auth_keys", "devices:core"] {
        let refused = create(&api, &parent, &request, &[scope], &[]).await;
        assert_eq!(refused, Err(Refusal::of(400)), "{scope}");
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
    let ended = Refusal::of(401);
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
    assert_eq!(failed, Err(Refusal::of(500)));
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
        assert_eq!(refused, Refusal::of(401));
    }
    api.token(&first, &subject(&one)).await.unwrap();
    // The subject of the parent does not do for a child either.
    let parents = api.token(&first, "warden:tailscale:parent").await;
    assert_eq!(parents.unwrap_err(), Refusal::of(401));
}

#[tokio::test]
async fn a_429_is_a_refusal_with_its_status() {
    let setup = Setup::new(SCOPES).await;
    let api = setup.api();
    let limited = Refusal::of(429);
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

    // How long to wait is passed on, as a number of seconds or from a date.
    let date = jiff::Timestamp::from_second(TEST_START + 90).unwrap();
    let date = date.strftime("%a, %d %b %Y %H:%M:%S GMT").to_string();
    for (said, seconds) in [("120", Some(120)), (&date, Some(90)), ("soon", None)] {
        let headers = [("retry-after", said)];
        let fake = &setup.fake;
        fake.fail_next_with_headers("/token-exchange", 429, &headers);
        let refused = api.parent().await.unwrap_err();
        assert_eq!(refused.retry_after, seconds, "{said}");
        assert_eq!(refused.status, Some(429));
    }
}

#[tokio::test]
async fn no_answer_is_a_refusal_without_a_status() {
    let setup = Setup::new(SCOPES).await;
    // A redirect is an answer, and is not followed.
    setup.fake.fail_next("/token-exchange", 302);
    let refused = setup.api().parent().await.unwrap_err();
    assert_eq!(refused, Refusal::of(302));
    // A client that trusts another CA has no connection to it.
    let other = FakeTailscale::start(&setup.issuer.jwks(None).unwrap()).await;
    let untrusted = TailscaleTarget {
        client: other.target(&setup.target.parent).client,
        ..setup.target.clone()
    };
    let refused = Api::new(&untrusted, &setup.issuer, &setup.clock)
        .parent()
        .await;
    assert_eq!(refused.unwrap_err(), Refusal::default());
    assert_eq!(setup.fake.calls().len(), 1);
}

/// Neither what Tailscale would not say, nor a token that it repeats, is taken for an answer.
#[tokio::test]
async fn an_answer_that_warden_cannot_use_is_a_refusal_without_a_status() {
    let setup = Setup::new(SCOPES).await;
    let (api, fake) = (setup.api(), &setup.fake);
    let parent = api.parent().await.unwrap();
    let id = setup.target.parent.as_str();
    let unusable = Refusal::default();
    for entry in [
        json!({"scopes": ["dns"], "tags": ["<token>"]}),
        json!({"scopes": ["dns\u{202e}"]}),
        json!({"scopes": "dns"}),
        // A parent always has a scope: this is another kind of answer.
        json!({}),
        json!({"scopes": null, "tags": []}),
        json!({"scopes": [], "tags": ["tag:ci"]}),
        json!({"scopes": ["dns"], "more": "a".repeat(256 * 1024)}),
    ] {
        fake.answer_next(id, &entry);
        assert_eq!(api.read(&parent, id).await.unwrap_err(), unusable);
    }
    // It need not have a tag.
    for entry in [
        json!({"scopes": ["dns"]}),
        json!({"scopes": ["dns"], "tags": null}),
        json!({"scopes": ["dns"], "tags": []}),
    ] {
        fake.answer_next(id, &entry);
        let ceiling = api.read(&parent, id).await.unwrap();
        assert_eq!((ceiling.scopes.len(), ceiling.tags.len()), (1, 0));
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
