use super::{fixture, health_fixture};
use crate::policy::{single_item, with_api_item, with_items};
use serde_json::{Value, json};
use warden_broker::policy::SecretBackend as _;

async fn management() -> Value {
    let (_, mut item) = fixture().await;
    item["fields"][4]["value"] = json!("management");
    item["fields"].as_array_mut().unwrap().truncate(7);
    item
}

#[tokio::test]
async fn management_is_neither_an_agent_offer_nor_a_controller_target() {
    let mut item = management().await;
    let (_server, backend) = single_item(&item).await;
    let name = "scheduler".parse().unwrap();
    let api = "scheduler".parse().unwrap();
    let target = backend.nomad_management(&name).await.unwrap();
    assert!(backend.nomad_target(&name).await.is_err());
    assert!(backend.api_transport(&api).await.is_err());
    assert!(backend.list_api_secrets().await.unwrap().is_empty());

    item["fields"][5]["value"] = json!("rotated");
    let (_server, rotated) = single_item(&item).await;
    assert_ne!(
        target.destination(),
        rotated.nomad_management(&name).await.unwrap().destination()
    );
    item["title"] = json!("github");
    let (_server, ambiguous) = with_api_item(&item).await;
    assert!(
        ambiguous
            .nomad_management(&"github".parse().unwrap())
            .await
            .is_err()
    );
    assert!(
        ambiguous
            .api_transport(&"github".parse().unwrap())
            .await
            .is_err()
    );
    assert!(ambiguous.list_api_secrets().await.unwrap().is_empty());
}

#[tokio::test]
async fn management_requires_isolated_keys_audience_and_auth_method() {
    let item = management().await;
    let (_, mut health) = health_fixture().await;
    health["id"] = json!("other");
    health["title"] = json!("health");
    health["fields"][3]["value"] = json!("health");
    health["fields"][5]["value"] = json!("health");
    health["fields"][6]["value"] = json!(
        rcgen::KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256)
            .unwrap()
            .serialize_pem()
    );
    let name = "scheduler".parse().unwrap();
    let (_server, backend) = with_items(&[&item, &health]).await;
    backend.nomad_management(&name).await.unwrap();
    assert!(
        backend
            .nomad_management(&"health".parse().unwrap())
            .await
            .is_err()
    );
    for i in [2, 3, 5, 6] {
        let mut shared = health.clone();
        shared["fields"][i] = item["fields"][i].clone();
        let (_server, conflict) = with_items(&[&item, &shared]).await;
        assert!(conflict.nomad_management(&name).await.is_err());
        assert_eq!(conflict.probe_items().await.problems.len(), 1);
    }
    health["fields"][6]["value"] = json!("unreadable");
    let (_server, unreadable) = with_items(&[&item, &health]).await;
    assert!(unreadable.nomad_management(&name).await.is_err());
}

#[tokio::test]
async fn management_signer_cannot_double_as_its_tls_identity() {
    let mut item = management().await;
    let key = rcgen::KeyPair::from_pem(item["fields"][6]["value"].as_str().unwrap()).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["client.example".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    item["fields"][2]["value"] = json!(format!("{}{}", cert.pem(), key.serialize_pem()));
    let (_server, backend) = single_item(&item).await;
    assert!(matches!(
        backend.nomad_management(&"scheduler".parse().unwrap()).await,
        Err(warden_broker::policy::PolicyError::Invalid {field, ..}) if field == "management"
    ));
}

#[tokio::test]
async fn management_refuses_client_options() {
    let item = management().await;
    for (label, value) in [
        ("return_body", "yes"),
        ("return_body", "no"),
        ("job", "runner"),
        ("namespace", "build"),
        ("health_policy", "health"),
    ] {
        let mut changed = item.clone();
        changed["fields"]
            .as_array_mut()
            .unwrap()
            .push(json!({"label":label,"value":value}));
        let (_server, backend) = single_item(&changed).await;
        assert!(
            backend
                .nomad_management(&"scheduler".parse().unwrap())
                .await
                .is_err()
        );
    }
}
