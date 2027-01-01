//! What the offers say of the AWS targets.

use serde_json::{Value, json};
use warden_broker_proto::offers::OfferPart;

use super::{BACKEND_DOWN, broker, offers};
use crate::policy::PolicyError;
use crate::testkit::{aws::FakeAws, tailscale::issuer};

#[tokio::test]
async fn an_aws_target_is_listed_with_its_role_and_regions() {
    let (broker, key) = broker().await;
    // Nothing is said of AWS without a target, as by an older broker.
    let body: Value = serde_json::from_str(&broker.api_get(&key, "/v1/offers").await.body).unwrap();
    assert_eq!(body.get("aws"), None);

    let fake = FakeAws::start_at(&issuer().jwks(None).unwrap(), broker.clock.clone()).await;
    broker.backend.set_issuer(true);
    let regions = ("regions", "eu-west-1 us-east-1");
    let listed = fake.target_with("build", &[regions]);
    broker.backend.set_aws("build", Some(listed));
    for (name, list) in [("quiet", "hidden"), ("reserved", "name")] {
        let target = fake.target_with(name, &[("list", list)]);
        broker.backend.set_aws(name, Some(target));
    }
    let listed = offers(&broker, &key).await;
    // Of a target listed as `name` nothing else is said.
    let of_build = json!({"account": "123456789012", "role": "warden-build",
        "regions": ["eu-west-1", "us-east-1"]});
    let shown = json!([{"name": "build", "destination": of_build},
        {"name": "reserved", "destination": null}]);
    assert_eq!(serde_json::to_value(listed.aws).unwrap(), shown);
    // This agent may launch at none of them.
    assert_eq!(listed.aws_launches, []);

    let fault = PolicyError::Unavailable(BACKEND_DOWN.to_owned());
    broker.backend.set_aws_fault(fault);
    let partial = offers(&broker, &key).await;
    assert_eq!(partial.aws, []);
    assert_eq!(partial.unavailable, [OfferPart::Aws]);
}
