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

#[test]
fn r2_response_metadata_checks_framing_and_bounds() {
    for (method, status, value, body_len, accepted) in [
        ("HEAD", 200, "0", 0, true),
        ("HEAD", 206, "1", 0, true),
        ("HEAD", 200, "1", 1, false),
        ("HEAD", 200, "18446744073709551616", 0, false),
        ("HEAD", 200, "+1", 0, false),
        ("HEAD", 200, "1, 1", 0, false),
        ("HEAD", 404, "0", 0, false),
        ("GET", 200, "0", 0, false),
        ("GET", 206, "bytes 0-1/*", 2, true),
        ("GET", 206, "bytes 1-0/2", 0, false),
        ("GET", 206, "bytes 0-18446744073709551615/*", 0, false),
        ("GET", 206, "bytes 0-1/1", 2, false),
        ("GET", 206, "bytes */0", 0, false),
        ("GET", 416, "bytes */0", 1, true),
        ("GET", 416, "bytes */*", 1, false),
        ("GET", 416, "bytes 1-2/3", 2, false),
    ] {
        assert_eq!(
            super::r2::valid(method, status, value, body_len),
            accepted,
            "{method} {status} {value}"
        );
    }
}

proptest! {
    #[test]
    fn r2_range_must_cover_the_returned_bytes(start in 0u64..=5_497_558_138_880, size in 1usize..=1_048_576) {
        let end = start + size as u64;
        let value = format!("bytes {start}-{}/{end}", end - 1);
        prop_assert!(super::r2::valid("GET", 206, &value, size));
        prop_assert!(!super::r2::valid("GET", 206, &value, size - 1));
    }

    #[test]
    fn dns_alternatives_depend_on_method(zone in "[a-f0-9]{32}") {
        let path = format!("/client/v4/zones/{zone}/dns_records");
        for (method, expected) in [("GET", &["DNS Read", "DNS Write"][..]), ("POST", &["DNS Write"][..])] {
            let route = lookup(method, &path).unwrap();
            prop_assert_eq!(route.alternatives().collect::<Vec<_>>(), expected);
        }
    }
}
