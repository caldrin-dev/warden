//! The GitHub App item.

use serde_json::{Value, json};
use warden_broker::policy::{GithubAppProbe, GithubPermissionPolicy, PolicyError, SecretBackend};
use warden_broker::testkit::github_app::{APP_ID, INSTALLATION_ID, RSA2048_PKCS1, RSA2048_PKCS8};
use warden_broker_proto::github_permissions::PermissionSet;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::policy::{TOKEN, VAULT_ID, backend, connect_mock, mount_item, mount_items};

/// What an installation holds that has some permissions, or some levels, that cannot be
/// requested.
const MORE_THAN_REQUESTABLE: [(&str, &str); 9] = [
    ("metadata", "read"),
    ("actions", "write"),
    ("workflows", "write"),
    ("pull_requests", "write"),
    ("administration", "write"),
    ("future_repository_permission", "write"),
    ("repository_projects", "admin"),
    ("organization_projects", "admin"),
    ("new_level", "unrecognized"),
];

fn summaries(ids: &[&str]) -> Value {
    Value::Array(
        ids.iter()
            .map(|id| {
                json!({
                    "id": id, "title": format!("github-app-{id}"), "category": "API_CREDENTIAL",
                    "vault": {"id": VAULT_ID}, "tags": ["warden:github-app"]
                })
            })
            .collect(),
    )
}

/// A field as the 1Password apps make it: a random id, and the label the owner typed.
pub(crate) fn field(label: &str, value: &str) -> Value {
    json!({"id": format!("x{}", label.len()), "type": "CONCEALED", "label": label, "value": value})
}

fn item(id: &str, fields: &[Value]) -> Value {
    json!({
        "id": id, "title": format!("github-app-{id}"), "vault": {"id": VAULT_ID},
        "tags": ["warden:github-app"], "fields": fields
    })
}

pub(crate) fn full(pem: &[u8]) -> Vec<Value> {
    vec![
        field("app_id", APP_ID),
        field("installation_id", &INSTALLATION_ID.to_string()),
        field("private_key", std::str::from_utf8(pem).unwrap()),
    ]
}

pub(crate) async fn with_item(fields: Vec<Value>) -> MockServer {
    let server = connect_mock().await;
    mount_items(&server, &summaries(&["ga1"])).await;
    mount_item(&server, "ga1", &item("ga1", &fields)).await;
    server
}

fn reason(err: &PolicyError) -> &str {
    match err {
        PolicyError::GithubApp(reason) => reason,
        other => panic!("not a GitHub App error: {other:?}"),
    }
}

#[tokio::test]
async fn github_app_loads_from_the_tagged_item() {
    let server = with_item(full(RSA2048_PKCS1)).await;
    let key = backend(&server).github_app("example-org").await.unwrap();
    assert!(format!("{key:?}").contains(APP_ID));
    assert!(backend(&server).has_github_app().await.unwrap());
}

#[tokio::test]
async fn github_app_absent_is_not_configured() {
    let server = connect_mock().await;
    mount_items(&server, &summaries(&[])).await;
    let err = backend(&server)
        .github_app("example-org")
        .await
        .unwrap_err();
    assert!(matches!(err, PolicyError::NoGithubApp), "{err:?}");
    assert!(!backend(&server).has_github_app().await.unwrap());
}

#[tokio::test]
async fn two_github_app_items_is_an_error() {
    let server = connect_mock().await;
    mount_items(&server, &summaries(&["ga1", "ga2"])).await;
    mount_item(&server, "ga1", &item("ga1", &full(RSA2048_PKCS1))).await;
    let err = backend(&server)
        .github_app("example-org")
        .await
        .unwrap_err();
    assert!(reason(&err).contains("exactly one"), "{err:?}");
    assert!(backend(&server).has_github_app().await.unwrap());
}

#[tokio::test]
async fn github_app_missing_field_is_invalid() {
    for missing in ["app_id", "installation_id", "private_key"] {
        let mut fields = full(RSA2048_PKCS8);
        fields.retain(|f| f["label"] != missing);
        let server = with_item(fields).await;
        let err = backend(&server)
            .github_app("example-org")
            .await
            .unwrap_err();
        assert!(reason(&err).contains(missing), "{missing}: {err:?}");

        let mut blank = full(RSA2048_PKCS8);
        for f in &mut blank {
            if f["label"] == missing {
                f["value"] = json!("  ");
            }
        }
        let server = with_item(blank).await;
        let err = backend(&server)
            .github_app("example-org")
            .await
            .unwrap_err();
        assert!(reason(&err).contains(missing), "{missing}: {err:?}");
    }
}

#[tokio::test]
async fn github_app_fields_are_matched_by_label_not_id() {
    // The id says app_id, the label says something else: not the field.
    let mut fields = full(RSA2048_PKCS8);
    fields[0] = json!({"id": "app_id", "type": "STRING", "label": "App", "value": APP_ID});
    let server = with_item(fields).await;
    let err = backend(&server)
        .github_app("example-org")
        .await
        .unwrap_err();
    assert!(reason(&err).contains("field \"app_id\""), "{err:?}");
}

#[tokio::test]
async fn github_app_repeated_label_is_refused() {
    let mut fields = full(RSA2048_PKCS8);
    fields.push(field("installation_id", "999"));
    let server = with_item(fields).await;
    let err = backend(&server)
        .github_app("example-org")
        .await
        .unwrap_err();
    assert!(
        reason(&err).contains("\"installation_id\" appears more than once"),
        "{err:?}"
    );
}

#[tokio::test]
async fn github_app_repeated_label_is_refused_even_without_a_value() {
    for empty in [
        json!({"id": "y1", "type": "STRING", "label": "private_key"}),
        json!({"id": "y2", "type": "STRING", "label": "private_key", "value": ""}),
    ] {
        for first in [true, false] {
            let mut fields = full(RSA2048_PKCS8);
            if first {
                fields.insert(0, empty.clone());
            } else {
                fields.push(empty.clone());
            }
            let server = with_item(fields).await;
            let err = backend(&server)
                .github_app("example-org")
                .await
                .unwrap_err();
            assert!(
                reason(&err).contains("\"private_key\" appears more than once"),
                "{empty} first={first}: {err:?}"
            );
        }
    }
}

#[tokio::test]
async fn github_app_non_numeric_installation_is_invalid() {
    for bad in ["abc", "-1", "0", "1.5", "99999999999999999999999"] {
        let mut fields = full(RSA2048_PKCS8);
        fields[1] = field("installation_id", bad);
        let server = with_item(fields).await;
        let err = backend(&server)
            .github_app("example-org")
            .await
            .unwrap_err();
        assert!(reason(&err).contains("installation_id"), "{bad}: {err:?}");
        assert!(!err.to_string().contains(bad), "echoed {bad}: {err}");
    }
}

#[tokio::test]
async fn github_app_bad_key_is_invalid_and_never_quoted() {
    let mut fields = full(RSA2048_PKCS8);
    fields[2] = field("private_key", "SECRET-NOT-A-KEY");
    let server = with_item(fields).await;
    let err = backend(&server)
        .github_app("example-org")
        .await
        .unwrap_err();
    assert!(reason(&err).contains("private_key"), "{err:?}");
    assert!(!err.to_string().contains("SECRET-NOT-A-KEY"), "{err}");
    assert!(!err.to_string().contains(TOKEN), "{err}");
}

#[tokio::test]
async fn github_app_read_once_per_call() {
    let server = with_item(full(RSA2048_PKCS8)).await;
    let connect = backend(&server);
    connect.github_app("example-org").await.unwrap();
    connect.github_app("example-org").await.unwrap();
    let item_path = format!("/v1/vaults/{VAULT_ID}/items/ga1");
    let reads = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == item_path)
        .count();
    assert_eq!(reads, 2);
    // Asking only whether there is one reads no item at all.
    connect.has_github_app().await.unwrap();
    let reads_after = server
        .received_requests()
        .await
        .unwrap()
        .iter()
        .filter(|r| r.url.path() == item_path)
        .count();
    assert_eq!(reads_after, 2);
}

#[tokio::test]
async fn github_app_unreadable_item_never_quotes_it() {
    let server = connect_mock().await;
    mount_items(&server, &summaries(&["ga1"])).await;
    Mock::given(method("GET"))
        .and(path(format!("/v1/vaults/{VAULT_ID}/items/ga1")))
        .respond_with(ResponseTemplate::new(200).set_body_string("{\"fields\": SECRET"))
        .mount(&server)
        .await;
    let err = backend(&server)
        .github_app("example-org")
        .await
        .unwrap_err();
    assert!(!err.to_string().contains("SECRET"), "{err}");
}

fn with_permissions(default: Option<&str>, extra: Option<&str>) -> Vec<Value> {
    let mut fields = full(RSA2048_PKCS8);
    if let Some(value) = default {
        fields.push(field("default_permissions", value));
    }
    if let Some(value) = extra {
        fields.push(field("extra_permissions", value));
    }
    fields
}

#[tokio::test]
async fn permission_fields_missing_mean_legacy_and_no_extras() {
    let server = with_item(full(RSA2048_PKCS8)).await;
    let policy = backend(&server)
        .github_permissions(Some("example-org"))
        .await
        .unwrap();
    assert_eq!(policy, GithubPermissionPolicy::legacy());
    assert_eq!(policy.default, PermissionSet::legacy());
    assert!(policy.allowed_extras.is_only_metadata());
    let key = backend(&server).github_app("example-org").await.unwrap();
    assert_eq!(key.permissions(), &policy);
}

#[tokio::test]
async fn request_all_expands_only_the_requestable_set_on_both_policy_paths() {
    use warden_broker::github_app::GithubApi;
    use warden_broker::testkit::upstream::{HttpsUpstream, Scripted, installation_json};
    let server = with_item(with_permissions(
        Some("metadata:read"),
        Some("actions:read,organization_projects:admin"),
    ))
    .await;
    let upstream = HttpsUpstream::start().await;
    let fresh_api = || {
        GithubApi::pinned(
            upstream.origin().parse().unwrap(),
            upstream.origin().parse().unwrap(),
            upstream.ca_pem().as_bytes().to_vec(),
        )
    };
    upstream.answer_github_installation(Some(Scripted::with_body(
        200,
        installation_json(&MORE_THAN_REQUESTABLE),
    )));
    // warden-47s. The installation has repository_projects:admin, but
    // only the public schema establishes the lower requestable rank.
    // After a temporary outage, a fresh reference fetch must recover
    // without promoting that permission to admin.
    upstream.script_route(
        "/repos/github/rest-api-description/contents/descriptions/api.github.com/api.github.com.json",
        Scripted::with_body(429, ""),
    );
    assert!(
        backend(&server)
            .with_requestable_permissions(Some(fresh_api()))
            .github_permissions(Some("example-org"))
            .await
            .is_err()
    );
    let source = backend(&server).with_requestable_permissions(Some(fresh_api()));
    // The cache lookup precedes the hourly mint allowance. It needs only
    // the configured default even when live request-all discovery is on.
    let before = upstream.received().len();
    assert!(
        source
            .github_default("example-org")
            .await
            .unwrap()
            .is_only_metadata()
    );
    assert_eq!(upstream.received().len(), before);
    let policy = source
        .github_permissions(Some("example-org"))
        .await
        .unwrap();
    assert!(policy.default.is_only_metadata());
    assert!(
        policy.allowed_extras.covers_all(
            &PermissionSet::parse(
                "actions:write,workflows:write,pull_requests:write,administration:write"
            )
            .unwrap()
        )
    );
    assert_eq!(
        policy.allowed_extras.to_string(),
        "actions:write,administration:write,future_repository_permission:write,metadata:read,organization_projects:admin,pull_requests:write,repository_projects:write,workflows:write"
    );
    assert_eq!(
        source
            .github_app("example-org")
            .await
            .unwrap()
            .permissions(),
        &policy
    );
    // The permissions a caller accepts an App by are the live ones too.
    let app = source
        .github_app_if("example-org", &|offered| *offered == policy)
        .await
        .unwrap()
        .expect("the live permissions are the ones shown");
    assert_eq!(app.permissions(), &policy);
    upstream.script_github_installation(Scripted::with_body(
        200,
        installation_json(&[
            ("metadata", "read"),
            ("future_repository_permission", "read"),
        ]),
    ));
    let refreshed = source
        .github_permissions(Some("example-org"))
        .await
        .unwrap();
    assert_eq!(
        refreshed.allowed_extras.to_string(),
        "future_repository_permission:read,metadata:read"
    );
    upstream.answer_github_installation(None);
    assert!(source.github_app("example-org").await.is_err());
    assert!(
        source
            .github_permissions(Some("example-org"))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn permission_fields_parse() {
    let server = with_item(with_permissions(
        Some("contents:write,pull_requests:write,issues:write,checks:read"),
        Some("actions:read,statuses:read"),
    ))
    .await;
    let policy = backend(&server)
        .github_permissions(Some("example-org"))
        .await
        .unwrap();
    assert_eq!(
        policy.default,
        PermissionSet::parse("checks:read,contents:write,issues:write,pull_requests:write")
            .unwrap()
    );
    assert_eq!(
        policy.allowed_extras,
        PermissionSet::parse("actions:read,statuses:read").unwrap()
    );
    assert_eq!(
        backend(&server)
            .github_app("example-org")
            .await
            .unwrap()
            .permissions(),
        &policy
    );
}

#[tokio::test]
async fn bad_permission_field_makes_the_app_unusable() {
    // Each value is a typo or a refusal the owner could plausibly make; none may be
    // quoted back, and the field's label must be named.
    let bad = [
        "contents:wirte",
        "cont-nets:read",
        "contents",
        "contents:read,,issues:read",
        "contents:read,contents:write",
        "metadata:write",
        "contents:owner",
        "  ",
        "",
    ];
    for label in ["default_permissions", "extra_permissions"] {
        for value in bad {
            let mut fields = full(RSA2048_PKCS8);
            fields.push(field(label, value));
            let server = with_item(fields).await;
            for err in [
                backend(&server)
                    .github_permissions(Some("example-org"))
                    .await
                    .unwrap_err(),
                backend(&server)
                    .github_app("example-org")
                    .await
                    .unwrap_err(),
            ] {
                let why = reason(&err);
                assert!(
                    why.contains(&format!("field \"{label}\"")),
                    "{label} {value:?}: {why}"
                );
                let quoted = value.trim();
                assert!(
                    quoted.is_empty() || !why.contains(quoted),
                    "{label} {value:?}: echoed in {why}"
                );
            }
        }
    }
}

const SENSITIVE_SAMPLE: [&str; 4] = [
    "workflows:write",
    "administration:read",
    "secrets:read",
    "organization_plan:read",
];

#[tokio::test]
async fn sensitive_in_allowlist_is_usable() {
    for sensitive in SENSITIVE_SAMPLE {
        let server = with_item(with_permissions(None, Some(sensitive))).await;
        let policy = backend(&server)
            .github_permissions(Some("example-org"))
            .await
            .unwrap();
        assert_eq!(policy.default, PermissionSet::legacy());
        assert_eq!(
            policy.allowed_extras,
            PermissionSet::parse(sensitive).unwrap(),
            "{sensitive}"
        );
        backend(&server).github_app("example-org").await.unwrap();
    }
}

#[tokio::test]
async fn sensitive_in_default_makes_the_app_unusable() {
    for sensitive in SENSITIVE_SAMPLE {
        let server = with_item(with_permissions(Some(sensitive), None)).await;
        for err in [
            backend(&server)
                .github_permissions(Some("example-org"))
                .await
                .unwrap_err(),
            backend(&server)
                .github_app("example-org")
                .await
                .unwrap_err(),
        ] {
            let why = reason(&err);
            assert!(why.contains("field \"default_permissions\""), "{why}");
            assert!(!why.contains(sensitive), "{why}");
            assert!(why.contains("never in the default"), "{why}");
        }
    }
}

#[tokio::test]
async fn repeated_permission_label_is_refused() {
    let mut fields = with_permissions(Some("contents:read"), None);
    fields.push(field("default_permissions", "issues:read"));
    let server = with_item(fields).await;
    let err = backend(&server)
        .github_permissions(Some("example-org"))
        .await
        .unwrap_err();
    assert!(
        reason(&err).contains("\"default_permissions\" appears more than once"),
        "{err:?}"
    );
}

#[tokio::test]
async fn github_permissions_does_not_need_the_key() {
    let mut fields = with_permissions(Some("contents:read"), Some("checks:read"));
    for existing in &mut fields {
        if existing["label"] == "private_key" {
            *existing = field("private_key", "SECRET-NOT-A-KEY");
        }
    }
    let server = with_item(fields).await;
    let policy = backend(&server)
        .github_permissions(Some("example-org"))
        .await
        .unwrap();
    assert_eq!(
        policy.default,
        PermissionSet::parse("contents:read").unwrap()
    );
    let err = backend(&server)
        .github_app("example-org")
        .await
        .unwrap_err();
    assert!(reason(&err).contains("private_key"), "{err:?}");
}

#[tokio::test]
async fn github_permissions_absent_app_is_not_configured() {
    let server = connect_mock().await;
    mount_items(&server, &summaries(&[])).await;
    let err = backend(&server)
        .github_permissions(Some("example-org"))
        .await
        .unwrap_err();
    assert!(matches!(err, PolicyError::NoGithubApp), "{err:?}");
}

#[tokio::test]
async fn doctor_probe_names_the_bad_permission_field() {
    let server = with_item(with_permissions(Some("contents:wirte"), None)).await;
    let GithubAppProbe::Invalid(why) = backend(&server).probe_github_app().await else {
        panic!("a bad permission field must make the probe fail");
    };
    assert!(why.contains("default_permissions"));
    assert!(!why.contains("wirte"));
    let server = with_item(with_permissions(Some("contents:read"), Some("checks:read"))).await;
    assert!(matches!(
        backend(&server).probe_github_app().await,
        GithubAppProbe::Loaded { .. }
    ));
}

async fn two_accounts(second: &str, installation: u64) -> MockServer {
    let server = connect_mock().await;
    mount_items(&server, &summaries(&["ga1", "ga2"])).await;
    let mut first = full(RSA2048_PKCS1);
    first.push(field("owner", "Example-Owner"));
    mount_item(&server, "ga1", &item("ga1", &first)).await;
    let mut other = full(RSA2048_PKCS8);
    other[0] = field("app_id", "987654");
    other[1] = field("installation_id", &installation.to_string());
    other.push(field("owner", second));
    other.push(field("default_permissions", "contents:read"));
    other.push(field("extra_permissions", "checks:write"));
    mount_item(&server, "ga2", &item("ga2", &other)).await;
    server
}

#[tokio::test]
async fn owner_selects_one_installation_and_its_permissions() {
    let server = two_accounts("example-org", INSTALLATION_ID + 1).await;
    let connect = backend(&server);
    let old = connect.github_app("example-owner").await.unwrap();
    assert_eq!(old.app_id(), APP_ID);
    assert_eq!(old.permissions(), &GithubPermissionPolicy::legacy());
    let org = connect.github_app("EXAMPLE-ORG").await.unwrap();
    assert_eq!(org.installation_id(), INSTALLATION_ID + 1);
    assert_eq!(org.app_id(), "987654");
    let permissions = connect
        .github_permissions(Some("example-org"))
        .await
        .unwrap();
    assert_eq!(org.permissions(), &permissions);
    assert_eq!(
        permissions.default,
        PermissionSet::parse("contents:read").unwrap()
    );
    assert_eq!(
        permissions.allowed_extras,
        PermissionSet::parse("checks:write").unwrap()
    );
    for owner in [None, Some("unknown")] {
        assert!(matches!(
            connect.github_permissions(owner).await,
            Err(PolicyError::NoGithubApp)
        ));
    }
    assert!(matches!(
        connect.github_app("unknown").await,
        Err(PolicyError::NoGithubApp)
    ));
    assert!(
        matches!(connect.probe_github_app().await, GithubAppProbe::Accounts(accounts) if accounts.len() == 2)
    );
}

#[tokio::test]
async fn ambiguous_or_invalid_account_disables_routing() {
    for (owner, id) in [
        ("example-OWNER", INSTALLATION_ID + 1),
        ("example-org", INSTALLATION_ID),
        ("", INSTALLATION_ID + 1),
        ("secret/invalid", INSTALLATION_ID + 1),
    ] {
        let server = two_accounts(owner, id).await;
        let connect = backend(&server);
        let error = connect.github_app("example-owner").await.unwrap_err();
        assert!(!reason(&error).contains("secret/invalid"));
        assert!(matches!(
            connect.github_permissions(Some("example-owner")).await,
            Err(PolicyError::GithubApp(_))
        ));
        assert!(matches!(
            connect.probe_github_app().await,
            GithubAppProbe::Invalid(_)
        ));
    }
}

#[tokio::test]
async fn explicit_singleton_has_no_fallback_and_repeated_owner_is_invalid() {
    let mut fields = full(RSA2048_PKCS1);
    fields.push(field("owner", "example-org"));
    let server = with_item(fields.clone()).await;
    assert!(matches!(
        backend(&server).github_app("other").await,
        Err(PolicyError::NoGithubApp)
    ));
    fields.push(field("owner", "other"));
    let server = with_item(fields).await;
    assert!(matches!(
        backend(&server).github_permissions(Some("other")).await,
        Err(PolicyError::GithubApp(_))
    ));
}
