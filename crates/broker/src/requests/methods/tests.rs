//! What a choice keeps of an API request, and which grants are refused as not being that.

use http::{HeaderName, Method};
use proptest::prelude::*;
use url::Url;

use super::*;
use crate::policy::{AllowedMethods, Listing, ValueFormat};

const ITEM: [Method; 5] = [
    Method::GET,
    Method::HEAD,
    Method::POST,
    Method::PUT,
    Method::DELETE,
];

fn policy() -> ApiSecretPolicy {
    ApiSecretPolicy {
        name: "home-api".parse().unwrap(),
        origin: Url::parse("https://api.example.com").unwrap().origin(),
        header: HeaderName::from_static("authorization"),
        format: ValueFormat::default(),
        methods: AllowedMethods::Listed(ITEM.to_vec()),
        path_prefix: "/v1/".to_owned(),
        ca_pem: None,
        provider_max: None,
        listing: Listing::Full,
    }
}

fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| (*s).to_owned()).collect()
}

fn access(methods: Option<&[&str]>) -> Access {
    Access::Api {
        secret: "home-api".parse().unwrap(),
        methods: methods.map(strings),
        path_prefix: None,
    }
}

fn choice(methods: &[&str]) -> Choice {
    Choice {
        methods: strings(methods),
        ..Choice::default()
    }
}

fn part(asked: Option<&[&str]>, kept: &[&str]) -> Result<Option<ApiPart>, RequestError> {
    keep(&access(asked), &Destination::Api(policy()), &choice(kept))
}

fn why<T: std::fmt::Debug>(got: Result<T, RequestError>) -> String {
    match got {
        Err(RequestError::Rejected(why)) => why,
        other => panic!("not refused: {other:?}"),
    }
}

fn grant(methods: &[&str]) -> ApiGrant {
    let policy = policy();
    let scope = policy.scope(Some(&strings(methods)), None).unwrap();
    policy.grant_for(&scope)
}

#[test]
fn a_choice_is_refused_unless_it_is_made_of_methods_asked_for() {
    let asked = Some(&["GET", "POST"][..]);
    assert_eq!(why(part(asked, &[])), LEAVE_A_METHOD);
    for kept in [
        &["PUT"][..],
        &["GET", "PUT"],
        &["GET", "GET"],
        &["get"],
        &["GET "],
        &["GET,POST"],
        &[""],
    ] {
        assert_eq!(why(part(asked, kept)), NOT_ASKED, "{kept:?}");
    }
    // The item allows it, and a request without methods does not ask for it.
    assert_eq!(why(part(None, &["GET", "POST"])), NOT_ASKED);
    for other in [
        Choice {
            repositories: vec![1],
            ..choice(&["GET"])
        },
        Choice {
            permissions: strings(&["contents:write"]),
            ..choice(&["GET"])
        },
    ] {
        let kept = keep(&access(asked), &Destination::Api(policy()), &other);
        assert_eq!(why(kept), NOT_ASKED);
    }
}

#[test]
fn what_is_left_is_what_the_badge_says() {
    let kept = part(Some(&["POST", "GET", "DELETE"]), &["GET"])
        .unwrap()
        .unwrap();
    assert_eq!(kept.left_out, ["DELETE", "POST"]);
    assert!(kept.kept.is_read_only());
    assert_eq!(kept.kept.path_prefix(), "/v1/");
    let head = part(None, &["GET"]).unwrap().unwrap();
    assert_eq!(head.left_out, ["HEAD"]);
    assert_eq!(part(None, &["HEAD", "GET"]).unwrap(), None);
}

#[test]
fn the_digest_is_of_what_is_kept_and_what_is_left_out() {
    let digest = |asked: &[&str], kept: &[&str]| {
        let part = part(Some(asked), kept).unwrap().unwrap();
        policy().part_digest(&part.kept, &part.left_out)
    };
    let mut digests = vec![
        policy().destination_digest(),
        digest(&["GET", "POST", "PUT"], &["GET"]),
        digest(&["GET", "POST", "PUT"], &["GET", "POST"]),
        digest(&["GET", "POST"], &["GET"]),
        digest(&["GET", "POST"], &["POST"]),
    ];
    digests.sort_unstable();
    digests.dedup();
    assert_eq!(digests.len(), 5);
}

#[test]
fn a_grant_that_is_not_what_was_approved_is_refused() {
    let asked = access(Some(&["GET", "POST", "PUT"]));
    let kept = |methods: &[&str]| {
        let all = Some(&["GET", "POST", "PUT"][..]);
        Extent::Methods(part(all, methods).unwrap().unwrap())
    };
    let done = check(&asked, &grant(&["GET"]), &kept(&["GET"])).unwrap();
    assert_eq!(done.granted, ["GET"]);
    assert_eq!(done.asked, ["GET", "POST", "PUT"]);
    assert_eq!(done.left_out, ["POST", "PUT"]);
    check(&asked, &grant(&["GET", "POST", "PUT"]), &Extent::Whole).unwrap();
    for (methods, extent) in [
        (&["GET", "POST"][..], kept(&["GET"])),
        (&["POST"], kept(&["GET"])),
        (&["GET"], kept(&["GET", "POST"])),
        (&["GET"], Extent::Whole),
        (&["GET", "POST", "PUT", "DELETE"], Extent::Whole),
        (&["GET"], Extent::Part(choice(&["GET"]))),
    ] {
        let checked = check(&asked, &grant(methods), &extent);
        assert!(
            matches!(checked, Err(RequestError::Corrupt(_))),
            "{methods:?}"
        );
    }
    // The part of another request.
    let other = check(&access(Some(&["GET"])), &grant(&["GET"]), &kept(&["GET"]));
    assert!(matches!(other, Err(RequestError::Corrupt(_))));
    let default = check(&access(None), &grant(&["GET", "POST"]), &Extent::Whole);
    assert!(matches!(default, Err(RequestError::Corrupt(_))));

    // The right methods under another path.
    let wider = ApiGrant {
        path_prefix: "/".to_owned(),
        ..grant(&["GET"])
    };
    let part = check(&asked, &wider, &kept(&["GET"]));
    assert!(matches!(part, Err(RequestError::Corrupt(_))));
    let named = Access::Api {
        secret: "home-api".parse().unwrap(),
        methods: Some(strings(&["GET"])),
        path_prefix: Some("/v1/items".to_owned()),
    };
    let whole = check(&named, &wider, &Extent::Whole);
    assert!(matches!(whole, Err(RequestError::Corrupt(_))));
}

#[test]
fn what_is_told_fits_the_grant_and_its_request() {
    let left = |methods: &[&str]| Withheld {
        methods: strings(methods),
        ..Withheld::default()
    };
    let asked = access(Some(&["GET", "POST"]));
    let get = grant(&["GET"]);
    check_told(Some(&asked), &get, Some(&left(&["POST"]))).unwrap();
    check_told(None, &get, Some(&left(&["POST"]))).unwrap();
    check_told(Some(&access(None)), &get, Some(&left(&["HEAD"]))).unwrap();
    for withheld in [
        None,
        Some(left(&[])),
        Some(left(&["GET"])),
        Some(left(&["GET", "POST"])),
        Some(left(&["PUT"])),
        Some(Withheld {
            permissions: Some("contents:write".to_owned()),
            ..left(&["POST"])
        }),
    ] {
        let told = check_told(Some(&asked), &get, withheld.as_ref());
        assert!(
            matches!(told, Err(RequestError::Corrupt(_))),
            "{withheld:?}"
        );
    }
}

proptest! {
    /// Whatever the choice, nothing is granted that was not asked for, and what is not
    /// granted is told.
    #[test]
    fn what_is_granted_is_always_part_of_what_was_asked(
        asked in proptest::sample::subsequence(ITEM.to_vec(), 1..=5),
        chosen in proptest::sample::subsequence(ITEM.to_vec(), 0..=5),
    ) {
        let names = |list: &[Method]| -> Vec<String> {
            list.iter().map(|m| m.as_str().to_owned()).collect()
        };
        let access = Access::Api {
            secret: "home-api".parse().unwrap(),
            methods: Some(names(&asked)),
            path_prefix: None,
        };
        let choice = Choice { methods: names(&chosen), ..Choice::default() };
        let kept = keep(&access, &Destination::Api(policy()), &choice);
        let good = !chosen.is_empty() && chosen.iter().all(|m| asked.contains(m));
        prop_assert_eq!(kept.is_ok(), good);
        if let Ok(Some(part)) = kept {
            let granted = policy().grant_for(&part.kept);
            prop_assert_eq!(&granted.methods, &sorted(names(&chosen)));
            let checked = check(&access, &granted, &Extent::Methods(part)).unwrap();
            prop_assert_eq!(checked.asked, sorted(names(&asked)));
        }
    }
}
