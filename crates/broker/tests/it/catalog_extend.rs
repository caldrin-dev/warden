//! `stage-catalog --extend`, the real binary, on a deployment with approvals that are in force.

use std::collections::BTreeMap;
use std::process::Output;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use warden_broker::issuer::Issuer;
use warden_broker::testkit::another_rsa_key as rsa;
use wiremock::matchers::path;
use wiremock::{Mock, Request, ResponseTemplate};

use crate::common::pinned_deployment::{Deployment, entry, item, nomad, revision, said};

const URL: &str = "https://issuer.example.org";

/// What the owner approved, all of it in force: a grant, a rule, a request that waits, a
/// launcher, a request of a native controller and what a device may read.
const APPROVED: &str = "
    INSERT INTO agents(name,key_hash,created_at) VALUES('agent','h',1);
    INSERT INTO automatic_rules(id,agent,repository,extras,revision,state,generation)
        VALUES('rule','agent','Org/Repo','[]',1,'enabled',1);
    INSERT INTO automatic_rule_versions(rule_id,revision,scope,passkey_id,created_at)
        VALUES('rule',1,'{}','key',1);
    INSERT INTO requests(id,agent,fingerprint,dedupe_key,body,approval_token_hash,status,created_at,
        expires_at) VALUES('used','agent','f','d1','{}','t1','approved',1,4102444800),
        ('waiting','agent','f','d2','{}','t2','pending',1,4102444800);
    INSERT INTO grants(id,request_id,agent,window_secs,not_before,not_after,view)
        VALUES('grant','used','agent',3600,1,4102444800,'{}');
    INSERT INTO proxy_launcher_policy(agent,fingerprint,project,repository,target,origin)
        VALUES('agent','f','p','org/repo','manager','https://cluster.example:4646');
    INSERT INTO delegates(name,digest,created) VALUES('controller','d',1);
    INSERT INTO native_requests(delegate,nonce,generation,revision,envelope,fingerprint,destination,
        created,expires,state,changed)
        VALUES('controller','n','g',1,'{}','f','manager',1,4102444800,'approved',1);
    INSERT INTO device_reads(agent,secret,url) VALUES('agent','home-api','https://api.example.com/');
";

/// The ID of `key`, as the issuer's published files give it.
fn key_id(key: &str) -> String {
    let field = |label: &str| {
        let value = if label == "issuer" { URL } else { key };
        Ok(value.to_owned().into())
    };
    Issuer::parse("issuer", field).unwrap().published().key.kid
}

#[track_caller]
fn assert_refused(output: &Output, why: &str) {
    let text = said(output);
    assert!(!output.status.success() && text.contains(why), "{text}");
    let nothing = "catalog extension refused, nothing was changed";
    assert!(text.contains(nothing), "{text}");
}

/// A [`Deployment`] with [`APPROVED`].
async fn approved_deployment() -> Deployment {
    let (deployment, []) = approved_and_keys().await;
    deployment
}

/// The same, and `N` RSA keys that it does not have.
async fn approved_and_keys<const N: usize>() -> (Deployment, [String; N]) {
    let (deployment, keys) = Deployment::and_keys().await;
    deployment.database.change(APPROVED).await;
    (deployment, keys)
}

/// Every row that says what is approved.
async fn approved(deployment: &Deployment) -> Vec<(String, Value)> {
    let tables = [
        "agents",
        "requests",
        "grants",
        "automatic_rules",
        "automatic_rule_versions",
        "proxy_launcher_policy",
        "native_requests",
        "device_reads",
    ];
    let rows: Vec<(String, Value)> = deployment.database.rows(&tables).await;
    for table in tables {
        assert!(rows.iter().any(|(from, _)| from == table), "{table}");
    }
    rows
}

fn issuer(key: &str) -> Value {
    let fields = [("url", "issuer", URL), ("signer", "jwt_key", key)];
    item("issuer1", "warden:issuer", "issuer", &fields)
}

fn tailnet(id: &str, name: &str) -> Value {
    let fields = [
        ("one", "tailnet", "example.ts.net"),
        ("two", "parent", "TexampleCNTRL-k1CNTRL"),
    ];
    item(id, "warden:tailscale", name, &fields)
}

/// An AWS target with `more` fields.
fn role(id: &str, name: &str, more: &[(&str, &str, &str)]) -> Value {
    let fields = [
        (
            "a",
            "role_arn",
            "arn:aws:iam::123456789012:role/warden-build",
        ),
        ("b", "max_window", "1h"),
        ("c", "regions", "eu-west-1"),
    ];
    item(id, "warden:aws-target", name, &[&fields, more].concat())
}

#[tokio::test(flavor = "multi_thread")]
async fn what_is_approved_survives_a_new_issuer_tailnet_role_and_cluster() {
    let (mut deployment, [key, cluster_key]) = approved_and_keys().await;
    let approved = approved(&deployment).await;
    let (issuer, tailnet_1) = (issuer(&key), tailnet("tailnet1", "tailnet-01"));
    let role_1 = role("aws1", "build", &[]);
    let cluster = nomad("nomad2", "second", &cluster_key);
    let all = [&issuer, &tailnet_1, &role_1, &cluster];
    for item in all {
        deployment.hold(item).await;
    }

    // The other way to change the catalog refuses, because of what is approved.
    let replaced = deployment.stage(&all, &["--replace", &deployment.pin]);
    assert!(!replaced.status.success(), "{}", said(&replaced));

    // The preview says what would be added, and changes nothing.
    let preview = deployment.extend(&all, &[]);
    let next = revision(&preview);
    let text = said(&preview);
    let key_line = format!("does not cover: {}\n", key_id(&key));
    let parts = [
        "1Password item: issuer1, in vault vault1",
        URL,
        &key_line,
        "can pose as warden to every service that trusts it",
        "Tailscale target \"tailnet-01\"\n  1Password item: tailnet1, in vault vault1",
        "parent: TexampleCNTRL-k1CNTRL",
        "tailnet: example.ts.net",
        "AWS target \"build\"\n  1Password item: aws1, in vault vault1",
        "role warden-build in the account 123456789012",
        "most that a signed call can do",
        "neither the role nor warden limits",
        "`max_window` and `sensitive` change nothing",
        "Nomad management target \"second\"\n  1Password item: nomad2, in vault vault1",
        "origin: https://cluster.example:4646",
        "rolled back 8 catalog entries",
    ];
    for (index, part) in parts.into_iter().enumerate() {
        assert!(text.contains(part), "part {index}");
    }
    assert!(!text.contains("`whole_role`"), "no operation is listed");
    assert_eq!(deployment.pinned().await, deployment.pin);

    assert_eq!(revision(&deployment.extend(&all, &["--commit"])), next);
    assert_eq!(deployment.pinned().await, next);
    assert_eq!(self::approved(&deployment).await, approved);
    let changes: (String, String, Vec<String>) = sqlx::query_as(
        "SELECT previous, revision, changed FROM warden_catalog.changes ORDER BY id DESC LIMIT 1",
    )
    .fetch_one(&deployment.database.pool)
    .await
    .unwrap();
    let ids = ["aws1", "issuer1", "nomad2", "tailnet1"].map(str::to_owned);
    assert_eq!(
        changes,
        (deployment.pin.clone(), next.clone(), ids.to_vec())
    );
    let verified = deployment.run(&["stage-catalog", "--verify", &next]);
    assert!(verified.status.success(), "{}", said(&verified));

    // Another tailnet and another role can follow, now that there is an issuer.
    deployment.pin.clone_from(&next);
    for item in all {
        deployment.document["entries"][item["id"].as_str().unwrap()] = entry(item);
    }
    let another = tailnet("tailnet2", "tailnet-02");
    // AWS looks at no credential of the first operation, so it does not get the whole role.
    let listed = "sts:AssumeRoleWithWebIdentity ec2:RunInstances";
    let role_2 = role("aws2", "deploy", &[("d", "whole_role", listed)]);
    let added = deployment.extend(&[&another, &role_2], &["--commit"]);
    let text = said(&added);
    for (index, part) in [
        "with the whole role: ec2:RunInstances.",
        "without a credential whatever `whole_role` says: sts:AssumeRoleWithWebIdentity.",
    ]
    .into_iter()
    .enumerate()
    {
        assert!(text.contains(part), "part {index}");
    }
    assert_eq!(deployment.pinned().await, revision(&added));
    assert_eq!(self::approved(&deployment).await, approved);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_refused_extension_says_why_and_changes_nothing() {
    let (mut deployment, [own_key]) = approved_and_keys().await;
    let approved = approved(&deployment).await;
    let shared = issuer(&deployment.cluster_key);
    deployment.hold(&shared).await;
    let mut slash = tailnet("tailnet1", "tailnet-01");
    slash["fields"][0]["value"] = json!("../keys");
    let mut origin = tailnet("tailnet1", "tailnet-01");
    origin["fields"][1]["label"] = json!("origin");
    let clash = tailnet("tailnet1", "Manager");
    let alone = tailnet("tailnet1", "tailnet-01");
    let native = [("d", "custom", "allow"), ("e", "service", "ec2")];
    let native = role("aws1", "build", &native);
    let role_alone = role("aws1", "build", &[]);
    for (added, whys) in [
        (vec![&native], &["which is for native controllers"][..]),
        (vec![&role_alone], &["needs an issuer"]),
        // Two items with one key: what signs for one could be made to sign for the other.
        (vec![&shared], &["a Nomad item has this key too"]),
        (vec![&shared, &clash], &["has the name of \"manager\""]),
        (vec![&alone], &["needs an issuer"]),
        (
            vec![&origin],
            &[
                "the entry \"tailnet-01\" (item tailnet1)",
                "invalid policy field \"origin\"",
            ],
        ),
        // An ID that was mistyped. Nothing gets as far as the key.
        (
            vec![&nomad("nomad2", "second", &own_key)],
            &["\"second\" (warden:nomad, item nomad2) is not in 1Password"],
        ),
    ] {
        let refused = deployment.extend(&added, &["--commit"]);
        for why in whys {
            assert_refused(&refused, why);
        }
    }
    // With an issuer that has a key of its own, which nothing refuses.
    let own = issuer(&own_key);
    Mock::given(path("/v1/vaults/vault1/items/issuer1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&own))
        .with_priority(1)
        .mount(&deployment.server)
        .await;
    revision(&deployment.extend(&[&own], &[]));
    let refused = deployment.extend(&[&own, &slash], &["--commit"]);
    assert_refused(&refused, "must be the name or ID of a tailnet");

    // Another process holds the deployment, as a broker does.
    let schema = deployment.setting.split_once(':').unwrap().0.to_owned();
    let mut broker = deployment.database.pool.begin().await.unwrap();
    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1,1))")
        .bind(schema)
        .execute(&mut *broker)
        .await
        .unwrap();
    assert_refused(&deployment.extend(&[&own], &["--commit"]), "stop it first");
    broker.rollback().await.unwrap();
    let pin = std::mem::replace(&mut deployment.pin, "0".repeat(64));
    assert_refused(
        &deployment.extend(&[&own], &["--commit"]),
        "another revision",
    );
    deployment.pin = pin;

    assert_eq!(deployment.pinned().await, deployment.pin);
    assert_eq!(self::approved(&deployment).await, approved);
}

/// An AWS target of 0.45.0 has no `regions`: whoever replaces the catalog reads what to add.
#[tokio::test(flavor = "multi_thread")]
async fn a_replacement_that_cannot_be_used_names_the_item_and_the_field() {
    let deployment = Deployment::with(&[]).await;
    let own = issuer(&rsa());
    deployment.hold(&own).await;
    let role = "arn:aws:iam::123456789012:role/warden-build";
    let target = |more: &[(&str, &str, &str)]| {
        let old = [("a", "role_arn", role), ("b", "max_window", "1h")];
        item("aws1", "warden:aws-target", "build", &[&old, more].concat())
    };
    let replace = |target: &Value| {
        let args = ["--replace", &deployment.pin, "--commit"];
        deployment.stage(&[&own, target], &args)
    };
    let refused = replace(&target(&[]));
    let text = said(&refused);
    assert!(!refused.status.success(), "{text}");
    assert!(text.contains("item \"build\": field \"regions\""), "{text}");
    assert!(!text.contains(role), "{text}");
    assert_eq!(deployment.pinned().await, deployment.pin);

    let next = revision(&replace(&target(&[("c", "regions", "eu-west-1")])));
    assert_eq!(deployment.pinned().await, next);
}

/// The digest of a catalog with `entries`, as the broker computes it: the fields in its order.
fn digest(entries: &Value) -> String {
    #[derive(Deserialize, Serialize)]
    struct Entry {
        vault: String,
        name: String,
        kind: String,
        policy: BTreeMap<String, String>,
        slots: BTreeMap<String, (String, String)>,
    }
    let entries: BTreeMap<String, Entry> = serde_json::from_value(entries.clone()).unwrap();
    hex::encode(Sha256::digest(serde_json::to_vec(&entries).unwrap()))
}

/// An approved catalog of 0.45.0 holds an AWS target without `regions`: the broker's start says
/// what is wrong with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_start_with_an_aws_target_without_regions_names_the_item_and_the_field() {
    let own = issuer(&rsa());
    let role = "arn:aws:iam::123456789012:role/warden-build";
    let fields = [
        ("a", "role_arn", role),
        ("b", "max_window", "1h"),
        ("c", "regions", "eu-west-1"),
    ];
    let target = item("aws1", "warden:aws-target", "build", &fields);
    let mut deployment = Deployment::with(&[own, target]).await;
    // No command of this release stages such a catalog, so take the field out of the approved one.
    let mut entries = deployment.document["entries"].clone();
    assert_eq!(digest(&entries), deployment.pin);
    let policy = entries["aws1"]["policy"].as_object_mut().unwrap();
    policy.remove("regions").unwrap();
    deployment.pin = digest(&entries);
    deployment
        .database
        .change("UPDATE warden_catalog.entries SET policy = policy - 'regions'")
        .await;
    sqlx::query("UPDATE broker_identity SET catalog = $1")
        .bind(&deployment.pin)
        .execute(&deployment.database.pool)
        .await
        .unwrap();

    let refused = deployment.serve();
    let text = said(&refused);
    assert!(!refused.status.success(), "{text}");
    assert!(text.contains("the catalog cannot be used"), "{text}");
    assert!(text.contains("item \"build\": field \"regions\""), "{text}");
    assert!(!text.contains(role), "{text}");
}

/// The broker pins the catalog at its first start. Until then no change can be bound to the
/// deployment, and both ways to change it say what to do.
#[tokio::test(flavor = "multi_thread")]
async fn a_deployment_whose_broker_never_started_is_refused_with_what_to_do() {
    let deployment = approved_deployment().await;
    deployment
        .database
        .change("UPDATE broker_identity SET catalog = NULL")
        .await;
    let own = issuer(&rsa());
    deployment.hold(&own).await;
    let why = "start it once with this WARDEN_CATALOG_REVISION";
    assert_refused(&deployment.extend(&[&own], &[]), why);
    assert_refused(&deployment.extend(&[&own], &["--commit"]), why);
    let replaced = deployment.stage(&[&own], &["--replace", &deployment.pin, "--commit"]);
    let text = said(&replaced);
    let refused = "catalog change refused, nothing was changed";
    assert!(!replaced.status.success(), "{text}");
    assert!(text.contains(refused) && text.contains(why), "{text}");
    let stored: Option<String> = sqlx::query_scalar("SELECT catalog FROM broker_identity")
        .fetch_one(&deployment.database.pool)
        .await
        .unwrap();
    assert_eq!(stored, None);
}

/// The keys were compared with one another, and one may be another key since.
#[tokio::test(flavor = "multi_thread")]
async fn an_item_with_a_key_that_is_edited_during_the_check_is_refused() {
    let (deployment, [own_key]) = approved_and_keys().await;
    let own = issuer(&own_key);
    deployment.hold(&own).await;
    // Without an edit it is accepted.
    revision(&deployment.extend(&[&own], &[]));
    for id in ["issuer1", "nomad1", "app1", "app2"] {
        let at = format!("/v1/vaults/vault1/items/{id}");
        let held = deployment.server.received_requests().await.unwrap();
        assert!(held.iter().any(|request| request.url.path() == at), "{id}");
        let edited = if id == "issuer1" {
            own.clone()
        } else {
            deployment.items[id].clone()
        };
        let version = AtomicU64::new(1);
        let edits = Mock::given(path(at))
            .respond_with(move |_: &Request| {
                let mut item = edited.clone();
                item["version"] = json!(version.fetch_add(1, Ordering::Relaxed));
                ResponseTemplate::new(200).set_body_json(item)
            })
            .with_priority(1)
            .mount_as_scoped(&deployment.server)
            .await;
        let refused = deployment.extend(&[&own], &["--commit"]);
        assert_refused(&refused, "was edited in 1Password during the check");
        drop(edits);
    }
    assert_eq!(deployment.pinned().await, deployment.pin);
}

/// The catalog names the item and the field of a key, not the key. So a key that is replaced
/// after the preview keeps the revision, and the key ID is what tells.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_replaced_after_the_preview_shows_in_its_id_and_not_in_the_revision() {
    let deployment = approved_deployment().await;
    let (first, second) = (rsa(), rsa());
    deployment.hold(&issuer(&first)).await;
    let own = issuer(&first);
    let preview = deployment.extend(&[&own], &[]);
    let replaced = Mock::given(path("/v1/vaults/vault1/items/issuer1"))
        .respond_with(ResponseTemplate::new(200).set_body_json(issuer(&second)))
        .with_priority(1);
    replaced.mount(&deployment.server).await;
    let committed = deployment.extend(&[&own], &["--commit"]);
    assert_eq!(revision(&preview), revision(&committed));
    let (first, second) = (key_id(&first), key_id(&second));
    let (preview, committed) = (said(&preview), said(&committed));
    assert!(preview.contains(&first), "{preview}");
    assert!(
        committed.contains(&second) && !committed.contains(&first),
        "{committed}"
    );
}

/// The catalog of 0.38.0 cannot hold an issuer: the migration is named.
#[tokio::test(flavor = "multi_thread")]
async fn without_0013_an_issuer_is_refused_with_its_name() {
    let deployment = approved_deployment().await;
    deployment
        .database
        .change(
            "ALTER TABLE warden_catalog.entries DROP CONSTRAINT entries_kind_check, \
             ADD CONSTRAINT entries_kind_check CHECK (kind IN ('warden:api-secret','warden:nomad', \
             'warden:github-app','warden:github-release-app'))",
        )
        .await;
    let own = issuer(&rsa());
    deployment.hold(&own).await;
    let refused = deployment.extend(&[&own], &["--commit"]);
    assert_refused(&refused, "0013_federation_kinds.sql");
    assert_eq!(deployment.pinned().await, deployment.pin);
}
