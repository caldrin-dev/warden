use super::{replace_items, with_items};
use serde_json::{Value, json};
use warden_broker::policy::{OnePasswordConnect, PolicyError, SecretBackend};
use warden_broker::testkit::aws::{FakeAws, ROLE};
use warden_broker::testkit::github_app::RSA2048_PKCS8;
use warden_broker::testkit::tailscale::ISSUER_URL;
use warden_broker_proto::{TargetName, aws::RoleArn, aws_policy::PolicyDocument};

/// The item of the issuer that `testkit::tailscale::issuer` also is.
fn issuer() -> Value {
    json!({"id":"source","title":"issuer","tags":["warden:issuer"],"fields":[
        {"label":"issuer","value":ISSUER_URL},
        {"label":"jwt_key","value":String::from_utf8(RSA2048_PKCS8.to_vec()).unwrap()}
    ]})
}

fn target() -> Value {
    json!({"id":"target","title":"build","tags":["warden:aws-target"],"fields":[
        {"label":"role_arn","value":ROLE},
        {"label":"max_window","value":"1h"},
        {"label":"policy","value":r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":["newservice:NewAction","s3:GetObject"],"Resource":"*"}}"#},
        {"label":"regions","value":"eu-west-1 us-east-1"}
    ]})
}

/// The target of a native controller for `ec2`, which gets the answers if `body`.
fn native(body: bool) -> Value {
    let mut role = target();
    role["fields"][2] = json!({"label":"custom","value":"allow"});
    let fields = role["fields"].as_array_mut().unwrap();
    fields.push(json!({"label":"service","value":"ec2"}));
    fields.push(json!({"label":"sensitive","value":"yes"}));
    if body {
        fields.push(json!({"label":"return_body","value":"yes"}));
    }
    role
}

pub(crate) async fn regional(
    aws: &FakeAws,
    body: bool,
) -> (wiremock::MockServer, OnePasswordConnect) {
    let (server, connect) = with_items(&[&issuer(), &native(body)]).await;
    (server, connect.with_aws(aws))
}

/// [`regional`], with a target that has no `service`, and of the other fields for native
/// controllers only `custom`, if `custom`.
pub(crate) async fn without_service(
    aws: &FakeAws,
    custom: bool,
) -> (wiremock::MockServer, OnePasswordConnect) {
    let mut role = target();
    let fields = role["fields"].as_array_mut().unwrap();
    fields.remove(2);
    if custom {
        fields.push(json!({"label":"custom","value":"allow"}));
    }
    let (server, connect) = with_items(&[&issuer(), &role]).await;
    (server, connect.with_aws(aws))
}

/// Change the only region of the target of [`regional`] to `region`.
pub(crate) async fn move_to(server: &wiremock::MockServer, region: &str) {
    let mut role = native(true);
    role["fields"][3]["value"] = json!(region);
    replace_items(server, &[&issuer(), &role]).await;
}

fn build() -> TargetName {
    "build".parse().unwrap()
}

#[tokio::test]
async fn connect_checks_the_issuer_and_role_without_contacting_aws() {
    let (issuer, role) = (issuer(), target());
    let (_server, backend) = with_items(&[&issuer, &role]).await;
    let result = backend.probe_items().await;
    assert_eq!(result.aws_targets, 1);
    assert_eq!(result.problems, Vec::<String>::new());
    let configured = backend.aws_target(&build()).await.unwrap();
    assert_eq!(configured.role.as_str(), ROLE);
    assert_eq!(configured.regions, ["eu-west-1", "us-east-1"]);
    assert_eq!(configured.issuer.url(), ISSUER_URL);
    assert!(!configured.custom);
    assert!(configured.is_sensitive());
    let [(name, listed)] = &backend.list_aws().await.unwrap()[..] else {
        panic!("one target");
    };
    assert_eq!(name, &build());
    assert_eq!(listed.destination, configured.destination);
    for (action, expected) in [
        (None, true),
        (Some("sts:GetCallerIdentity"), false),
        (Some("ec2:Describe*"), true),
        (Some("*"), true),
    ] {
        let mut changed = role.clone();
        if let Some(action) = action {
            changed["fields"][2]["value"]=json!(json!({"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":action,"Resource":"*"}}).to_string());
        } else {
            changed["fields"].as_array_mut().unwrap().remove(2);
        }
        let (_server, connect) = with_items(&[&issuer, &changed]).await;
        assert_eq!(
            connect.aws_target(&build()).await.unwrap().is_sensitive(),
            expected
        );
    }
    assert!(
        configured
            .policy
            .unwrap()
            .canonical()
            .contains("newservice:NewAction")
    );
    for (field, value) in [
        ("label", "policy "),
        ("label", "polciy"),
        ("label", "Policy"),
        ("label", "role_arn"),
        ("value", ""),
    ] {
        let mut changed = role.clone();
        changed["fields"][2][field] = json!(value);
        let (_server, bad) = with_items(&[&issuer, &changed]).await;
        let refused = bad.aws_target(&build()).await.unwrap_err();
        assert!(matches!(refused, PolicyError::Invalid { .. }), "{refused}");
        assert!(bad.list_aws().await.unwrap().is_empty());
        assert_eq!(bad.probe_items().await.problems.len(), 1);
    }
}

#[tokio::test]
async fn a_target_needs_wardens_own_issuer() {
    let mut unusable = issuer();
    unusable["fields"][1]["value"] = json!("not-a-key-marker");
    let role = target();
    for items in [vec![&role], vec![&role, &unusable]] {
        let (_server, connect) = with_items(&items).await;
        assert!(connect.aws_target(&build()).await.is_err());
        assert!(connect.list_aws().await.is_err());
        let result = connect.probe_items().await;
        assert_eq!(result.problems.len(), 1, "{result:?}");
        assert!(!format!("{result:?}").contains("not-a-key-marker"));
    }
}

/// Nothing says which of the two roles a request means.
#[tokio::test]
async fn two_targets_with_one_title_are_both_refused() {
    let mut other = target();
    other["id"] = json!("target2");
    other["fields"][0]["value"] = json!("arn:aws:iam::123456789012:role/other");
    let (_server, connect) = with_items(&[&issuer(), &target(), &other]).await;
    let refused = connect.aws_target(&build()).await.unwrap_err();
    assert!(
        matches!(&refused, PolicyError::Invalid { item, field, .. }
            if item == "build" && field == "title"),
        "{refused}"
    );
    assert!(connect.list_aws().await.unwrap().is_empty());
    let result = connect.probe_items().await;
    assert_eq!((result.aws_targets, result.problems.len()), (0, 1));
}

#[tokio::test]
async fn a_key_item_is_an_error_that_says_to_delete_it() {
    let secret = "x".repeat(40);
    let key = json!({"id":"old","title":"old\nkey","tags":["warden:aws"],"fields":[
        {"label":"secret_access_key","value":secret}
    ]});
    let (server, connect) = with_items(&[&issuer(), &target(), &key]).await;
    let result = connect.probe_items().await;
    assert_eq!(
        result.problems,
        [
            "the item \"old\\nkey\" holds an AWS access key that warden no longer uses: delete \
             the item and its IAM user"
        ]
    );
    // The target works without it, and nothing ever reads the key.
    assert!(connect.aws_target(&build()).await.is_ok());
    let read = server.received_requests().await.unwrap();
    assert!(read.iter().all(|call| !call.url.path().ends_with("/old")));
}

#[test]
fn aws_role_is_an_exact_commercial_partition_iam_role() {
    for bad in [
        "arn:aws-cn:iam::111122223333:role/build",
        "arn:aws:iam::111122223333:user/build",
        "arn:aws:iam::11112222333:role/build",
        "arn:aws:iam::111122223333:role/",
        "arn:aws:iam::111122223333:role/role name",
        "arn:aws:iam::111122223333:role/*",
    ] {
        assert!(bad.parse::<RoleArn>().is_err());
    }
}

#[test]
fn policy_refuses_ambiguous_or_unsafe_documents_without_quoting_them() {
    for statement in [
        r#"{"Effect":"Allow","Effect":"Deny","Action":"x:Read","Resource":"*"}"#,
        r#"{"Effect":"Allow","Action":"x:Read","NotAction":"y:Write","Resource":"*"}"#,
        r#"{"Effect":"Allow","Action":"x:Read","Resource":"*","Condition":{"a":{"b":1,"b":2}}}"#,
        r#"{"Effect":"Allow","Action":"x:Read","Resource":"*","Condition":{"a":{"b":null}}}"#,
        r#"{"Effect":"Allow","Action":[],"Resource":"*"}"#,
        r#"{"Effect":"Allow","Action":"x:Read","Resource":"\u202e"}"#,
        r#"{"Effect":"Allow","Action":"x:Read","Resource":"*","Principal":"private-marker"}"#,
        r#"{"Effect":"Allow","Action":"bad","Resource":"*"}"#,
        r#"{"Effect":"Allow","NotAction":" ","Resource":"*"}"#,
        r#"[{"Sid":"X","Effect":"Deny","Action":"*","Resource":"*"},{"Sid":"X","Effect":"Allow","Action":"x:Read","Resource":"*"}]"#,
        "[]",
        "null",
    ] {
        let input = format!(r#"{{"Version":"2012-10-17","Statement":{statement}}}"#);
        let err = PolicyDocument::parse(&input).err().unwrap();
        assert!(!err.to_string().contains("private-marker"));
    }
    let doc = |len| {
        json!({"Version":"2012-10-17","Statement":[{"Effect":"Allow","Resource":["x".repeat(len)],"Action":["a:b"]}]}).to_string()
    };
    let size = 1800 - doc(0).len();
    assert!(PolicyDocument::parse(&doc(size)).is_ok());
    assert!(PolicyDocument::parse(&doc(size + 1)).is_err());
    assert!(PolicyDocument::parse(&format!("{}{}", " ".repeat(10241), doc(1))).is_err());
}

proptest::proptest! {
    #[test]
    fn equivalent_native_action_sets_have_the_same_canonical_policy(a in "[A-Za-z]{1,20}",b in "[A-Za-z]{1,20}") {
        let policy=|actions:Value| PolicyDocument::parse(&json!({"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":actions,"Resource":"*","Condition":{"Bool":{"aws:SecureTransport":true}}}}).to_string()).unwrap();
        let left=policy(json!([format!("new:{a}"),format!("new:{b}")]));
        let right=policy(json!([format!("new:{b}"),format!("new:{a}"),format!("new:{a}")]));
        proptest::prop_assert_eq!(left.digest(),right.digest());
        let again=PolicyDocument::parse(left.canonical()).unwrap();
        proptest::prop_assert_eq!(again.canonical(),left.canonical());
    }
}
