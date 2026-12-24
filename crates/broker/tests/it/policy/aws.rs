use super::{backend, connect_mock, mount_item, mount_items, single_item};
use serde_json::{Value, json};
use warden_broker::policy::SecretBackend;
use warden_broker_proto::{TargetName, aws::RoleArn, aws_policy::PolicyDocument};

fn issuer() -> Value {
    json!({"id":"source","title":"issuer","tags":["warden:aws"],"fields":[
        {"label":"access_key_id","value":format!("AKIA{}","X".repeat(16))},
        {"label":"secret_access_key","value":"x".repeat(40)},
        {"label":"region","value":"eu-west-1"}
    ]})
}

pub(crate) async fn regional(
    upstream: &warden_broker::testkit::HttpsUpstream,
    body: bool,
) -> (
    wiremock::MockServer,
    warden_broker::policy::OnePasswordConnect,
) {
    let server = connect_mock().await;
    let mut role = target();
    if body {
        role["fields"]
            .as_array_mut()
            .unwrap()
            .push(json!({"label":"return_body","value":"yes"}));
    }
    role["fields"][2] = json!({"label":"custom","value":"allow"});
    role["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"label":"service","value":"ec2"}));
    role["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"label":"sensitive","value":"yes"}));
    mount_items(&server,&json!([{"id":"source","title":"issuer","tags":["warden:aws"]},{"id":"target","title":"build","tags":["warden:aws-target"]}])).await;
    mount_item(&server, "source", &issuer()).await;
    mount_item(&server, "target", &role).await;
    let connect = backend(&server).with_aws_fixture(upstream);
    (server, connect)
}

fn target() -> Value {
    json!({"id":"target","title":"build","tags":["warden:aws-target"],"fields":[
        {"label":"role_arn","value":"arn:aws:iam::111122223333:role/ops/build"},
        {"label":"max_window","value":"1h"},
        {"label":"policy","value":r#"{"Version":"2012-10-17","Statement":{"Effect":"Allow","Action":["newservice:NewAction","s3:GetObject"],"Resource":"*"}}"#}
    ]})
}

#[tokio::test]
async fn connect_checks_the_issuer_and_role_separately_without_contacting_aws() {
    let server = connect_mock().await;
    let source = issuer();
    let role = target();
    mount_items(&server,&json!([{"id":"source","title":"issuer","tags":["warden:aws"]},{"id":"target","title":"build","tags":["warden:aws-target"]}])).await;
    mount_item(&server, "source", &source).await;
    mount_item(&server, "target", &role).await;
    let backend = backend(&server);
    let result = backend.probe_items().await;
    assert!(result.aws_issuer);
    assert_eq!(result.aws_targets, 1);
    assert_eq!(result.problems, Vec::<String>::new());
    let name = TargetName::try_from("build".to_owned()).unwrap();
    let configured = backend.aws_target(&name).await.unwrap();
    assert_eq!(
        configured.role.as_str(),
        "arn:aws:iam::111122223333:role/ops/build"
    );
    assert!(!configured.custom);
    assert!(configured.is_sensitive());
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
            changed["fields"].as_array_mut().unwrap().pop();
        }
        let (_server, connect) = single_item(&changed).await;
        assert_eq!(
            connect.aws_target(&name).await.unwrap().is_sensitive(),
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
    for label in ["policy ", "polciy", "Policy", "role_arn"] {
        let mut changed = role.clone();
        changed["fields"][2]["label"] = json!(label);
        let (_server, bad) = single_item(&changed).await;
        assert!(bad.aws_target(&name).await.is_err());
    }
    let mut changed = role;
    changed["fields"][2]["value"] = json!("");
    let (_server, bad) = single_item(&changed).await;
    assert!(bad.aws_target(&name).await.is_err());
}

#[tokio::test]
async fn invalid_source_keys_never_reach_diagnostics_and_duplicate_issuers_fail_closed() {
    for (idx, bad) in [
        (0, "ASIAEXAMPLEEXAMPLE12"),
        (1, "bad-sensitive-value"),
        (2, "cn-north-1"),
        (2, "us-gov-west-1"),
        (2, "us-east-1.example.net"),
    ] {
        let mut item = issuer();
        item["fields"][idx]["value"] = json!(bad);
        let (_server, connect) = single_item(&item).await;
        assert!(connect.aws_key().await.is_err());
        let result = connect.probe_items().await;
        assert!(!result.aws_issuer);
        assert_eq!(result.problems.len(), 1);
        assert!(!format!("{result:?}").contains(bad));
    }
    let mut source = issuer();
    source["title"] = json!("bad\nissuer");
    source["fields"][0]["value"] = Value::Null;
    let (_server, connect) = single_item(&source).await;
    assert!(
        !connect
            .aws_key()
            .await
            .err()
            .unwrap()
            .to_string()
            .contains("bad\nissuer")
    );
    let server = connect_mock().await;
    mount_items(&server,&json!([{"id":"one","title":"a","tags":["warden:aws"]},{"id":"two","title":"b","tags":["warden:aws"]}])).await;
    assert!(backend(&server).aws_key().await.is_err());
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
