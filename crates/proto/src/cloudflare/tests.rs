use super::lookup;
use proptest::prelude::*;

#[test]
fn enrollment_checks_templates_and_defers_missing_metadata_to_the_account() {
    for (key, group, accepted) in [
        ("GET /zones/{zone_id}/dns_records", "DNS Read", true),
        ("GET /zones/{zone_id}/dns_records", "D1 Write", false),
        ("GET /zones/example/dns_records", "DNS Read", false),
        (
            "GET /accounts/{account_id}/addressing/prefixes/{prefix_id}/delegations",
            "IP Prefixes Read",
            true,
        ),
        ("GET /accounts", " ", false),
    ] {
        assert_eq!(
            super::enrollment(key).is_some_and(|r| r.accepts(group)),
            accepted,
            "{key}: {group}"
        );
    }
}

#[test]
fn wrangler_service_preflight_is_read_only() {
    let path = "/client/v4/accounts/account/workers/services/example";
    assert_eq!(
        lookup("GET", path)
            .unwrap()
            .alternatives()
            .collect::<Vec<_>>(),
        ["Workers Scripts Read"]
    );
    assert!(lookup("PUT", path).is_none());
}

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
