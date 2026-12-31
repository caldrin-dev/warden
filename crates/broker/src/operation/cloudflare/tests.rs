use super::{Request, Target, Transport, classify};
use http::{HeaderName, HeaderValue, Method};
use zeroize::Zeroizing;

#[test]
fn wrangler_subdomain_post_is_a_write_and_cannot_override_the_method() {
    let account = "11111111111111111111111111111111";
    let target = Target::new(
        "cloud",
        "item",
        account,
        "",
        "",
        Zeroizing::new("cfat_example_issuer_for_local_test_only".to_owned()),
    )
    .unwrap();
    let path = format!("/client/v4/accounts/{account}/workers/scripts/example/subdomain")
        .parse()
        .unwrap();
    let request = Request {
        transport: Transport::Http,
        method: &Method::POST,
        host: None,
        path_and_query: &path,
        headers: &[(
            &HeaderName::from_static("cloudflare-workers-script-api-date"),
            &HeaderValue::from_static("2025-01-01"),
        )],
        body: br#"{"enabled":true}"#,
    };
    let approved = classify(request, &target).unwrap();
    assert_eq!(approved.group, "Workers Scripts Write");
    assert_eq!(
        approved.resources,
        serde_json::json!({"com.cloudflare.api.account.11111111111111111111111111111111":"*"})
    );
    let changed = Request {
        headers: &[(
            &HeaderName::from_static("x-http-method-override"),
            &HeaderValue::from_static("DELETE"),
        )],
        ..request
    };
    assert!(classify(changed, &target).is_err());
}
