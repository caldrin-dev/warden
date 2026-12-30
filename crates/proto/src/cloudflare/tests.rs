use super::lookup;
use proptest::prelude::*;

#[test]
fn literal_dns_routes_shadow_record_ids_for_every_verb() {
    let path = "/client/v4/zones/zone/dns_records/usage";
    let usage = lookup("GET", path).unwrap();
    assert_eq!(usage.template, "/zones/{zone_id}/dns_records/usage");
    assert!(usage.alternatives().any(|g| g == "Zone DNS Settings Read"));
    assert!(lookup("DELETE", path).is_none());
}

#[test]
fn unknown_permissions_are_distinct_from_unknown_operations() {
    assert_eq!(
        lookup("GET", "/client/v4/accounts")
            .unwrap()
            .alternatives()
            .next(),
        None
    );
    for path in [
        "/accounts",
        "/client/v4/accounts/",
        "/client/v4/accounts//workers",
        "/client/v4/accounts/..",
        "/client/v4/accounts/a%2Fb",
        "/client/v4/accounts/a?b",
        "/client/v4/accounts/a#x",
        "/client/v4/accounts/a\\b",
        "/client/v4/accounts/a\n",
    ] {
        assert!(lookup("GET", path).is_none(), "{path}");
    }
}

proptest! {
    #[test]
    fn dns_alternatives_depend_on_method(zone in "[a-f0-9]{32}") {
        let path = format!("/client/v4/zones/{zone}/dns_records");
        for (method, expected) in [("GET", &["DNS Read", "DNS Write"][..]), ("POST", &["DNS Write"][..])] {
            let route = lookup(method, &path).unwrap();
            prop_assert_eq!(route.alternatives().collect::<Vec<_>>(), expected);
        }
    }
}
