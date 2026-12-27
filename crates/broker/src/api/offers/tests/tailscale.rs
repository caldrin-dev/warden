//! What the offers say of a tailnet, before and after its ceiling was read.

use serde_json::{Value, json};
use warden_broker_proto::offers::OfferPart;

use super::{BACKEND_DOWN, broker, offers};
use crate::testkit::TEST_START;
use crate::testkit::tailscale::{FakeTailscale, issuer};

#[tokio::test]
async fn a_tailnet_is_listed_with_its_ceiling() {
    let (broker, key) = broker().await;
    // Nothing is said of Tailscale without a tailnet, as by an older broker.
    let body: Value = serde_json::from_str(&broker.api_get(&key, "/v1/offers").await.body).unwrap();
    assert_eq!(body.get("tailscale"), None);

    let fake = FakeTailscale::start_at(&issuer().jwks(None).unwrap(), broker.clock.clone()).await;
    let parent = fake.add_parent(&["devices:core", "dns:read"], &["tag:ci"]);
    broker.backend.set_issuer(true);
    let target = fake.target(&parent);
    broker
        .backend
        .set_tailscale("tailnet-01", Some(target.clone()));
    let listed = offers(&broker, &key).await.tailscale;
    let unread = json!([{"name": "tailnet-01", "tailnet": "example.ts.net",
        "scopes": [], "tags": [], "read_at": null}]);
    assert_eq!(serde_json::to_value(listed).unwrap(), unread);

    let ceiling = crate::tailscale::Ceiling {
        scopes: ["dns:read", "devices:core"].map(str::to_owned).into(),
        tags: ["tag:ci".to_owned()].into(),
        read_at: TEST_START,
    };
    let name = "tailnet-01".parse().unwrap();
    let ceilings = &broker.state().ceilings;
    ceilings.set(&name, &target.destination, ceiling);
    let listed = offers(&broker, &key).await.tailscale;
    let read = json!([{"name": "tailnet-01", "tailnet": "example.ts.net",
        "scopes": ["devices:core", "dns:read"], "tags": ["tag:ci"], "read_at": TEST_START}]);
    assert_eq!(serde_json::to_value(listed).unwrap(), read);

    broker.backend.set_tailscale_outage(Some(BACKEND_DOWN));
    let partial = offers(&broker, &key).await;
    assert_eq!(partial.tailscale, []);
    assert_eq!(partial.unavailable, [OfferPart::Tailscale]);
}
