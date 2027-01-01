use super::RoleArn;
use super::catalog::{
    Key, Operation, Protocol, Service, operations, routes, service, service_of_host,
};

/// The one entry of a name that all of a prefix's APIs agree on.
fn only(prefix: &str, name: &str) -> &'static Operation {
    let found = operations(service(prefix).unwrap(), name);
    let [operation] = found else {
        panic!("{prefix}:{name}: {found:?}")
    };
    operation
}

const CATALOG: &str = include_str!("catalog.tsv");

/// Each service of the file, with the names of its operations.
fn lines() -> Vec<(&'static str, Vec<&'static str>)> {
    let mut services: Vec<(&str, Vec<&str>)> = Vec::new();
    for line in CATALOG.lines() {
        let mut fields = line.split('\t');
        match fields.next().unwrap() {
            "" => {
                let (_, operations) = services.last_mut().unwrap();
                operations.push(fields.next().unwrap());
            }
            prefix => services.push((prefix, Vec::new())),
        }
    }
    services
}

#[test]
fn a_role_says_its_account_and_its_name() {
    for text in [
        "arn:aws:iam::123456789012:role/warden-build",
        "arn:aws:iam::123456789012:role/ops/ci/warden-build",
    ] {
        let role: RoleArn = text.parse().unwrap();
        assert_eq!(
            (role.account(), role.name()),
            ("123456789012", "warden-build")
        );
    }
}

#[test]
fn ec2_describe_instances_needs_one_action() {
    let found = only("ec2", "DescribeInstances");
    assert_eq!(found.routes, []);
    let [action] = found.actions else {
        panic!("{:?}", found.actions)
    };
    assert_eq!(action.name, "ec2:DescribeInstances");
    assert!(action.list && !action.write && !action.permissions && !action.tagging);
}

#[test]
fn ec2_run_instances_lists_pass_role() {
    let found = only("ec2", "RunInstances");
    let action = |name| found.actions.iter().find(|a| a.name == name).unwrap();
    // AWS does not count passing a role as managing permissions.
    assert!(action("iam:PassRole").write && !action("iam:PassRole").permissions);
    assert!(action("ec2:CreateTags").tagging);
    let put = only("iam", "PutRolePolicy");
    assert!(put.actions.iter().any(|a| a.permissions));
}

#[test]
fn iam_is_global() {
    let iam = service_of_host("iam.amazonaws.com").unwrap();
    assert_eq!(
        (iam.prefix, iam.signing_name, iam.iam),
        ("iam", "iam", "iam")
    );
    assert_eq!(iam.protocols, [Protocol::Query]);
    for host in [
        "ec2.eu-west-1.amazonaws.com",
        "iam.amazonaws.com.",
        "iam.amazonaws.com.example.org",
        "IAM.amazonaws.com",
        "-",
        "",
    ] {
        assert!(service_of_host(host).is_none(), "{host}");
    }
}

#[test]
fn a_service_with_regions_is_not_global_whatever_its_host() {
    let is_global = |host: &str| service_of_host(host).unwrap().global;
    for host in [
        "iam.amazonaws.com",
        "route53.amazonaws.com",
        "cloudfront.amazonaws.com",
        "organizations.us-east-1.amazonaws.com",
    ] {
        assert!(is_global(host), "{host}");
    }
    for host in [
        "s3.amazonaws.com",
        "sdb.amazonaws.com",
        "sts.amazonaws.com",
        // Its other endpoint is of us-east-2.
        "global.health.amazonaws.com",
    ] {
        assert!(!is_global(host), "{host}");
    }
}

#[test]
fn a_service_that_takes_a_token_says_so() {
    assert!(service("codecatalyst").unwrap().bearer);
    // It takes signatures too.
    assert!(!service("bedrock").unwrap().bearer);
}

#[test]
fn an_operation_of_a_query_and_a_rest_api_says_so() {
    assert!(only("email", "SendEmail").is_in_form());
    assert!(only("email", "VerifyEmailIdentity").is_in_form());
    assert!(!only("email", "CreateEmailIdentity").is_in_form());
}

#[test]
fn an_operation_with_something_sensitive_in_its_answer_says_so() {
    assert!(only("secretsmanager", "GetSecretValue").sensitive_output);
    assert!(!only("ec2", "DescribeRegions").sensitive_output);
}

#[test]
fn an_operation_that_needs_no_signature_says_so() {
    for (prefix, name, is_unsigned) in [
        ("sts", "AssumeRoleWithWebIdentity", true),
        ("cognito-idp", "SignUp", true),
        ("portal.sso", "GetRoleCredentials", true),
        ("sts", "AssumeRole", false),
        ("cognito-idp", "AdminCreateUser", false),
    ] {
        assert_eq!(only(prefix, name).unsigned, is_unsigned, "{prefix}:{name}");
    }
}

#[test]
fn dynamodb_has_its_target_prefix() {
    let dynamodb = service("dynamodb").unwrap();
    assert_eq!(dynamodb.protocols, [Protocol::Json]);
    assert_eq!(dynamodb.target_prefixes, ["DynamoDB_20120810"]);
    assert_eq!(dynamodb.cbor_name, None);
}

#[test]
fn a_service_can_speak_several_protocols() {
    let monitoring = service("monitoring").unwrap();
    assert_eq!(
        monitoring.protocols,
        [Protocol::Cbor, Protocol::Json, Protocol::Query]
    );
    assert_eq!(monitoring.cbor_name, Some("GraniteServiceVersion20100801"));
    assert_eq!(monitoring.iam, "cloudwatch");
}

#[test]
fn generations_that_share_a_host_keep_every_route_and_target() {
    let create = only("apigateway", "CreateDeployment");
    assert_eq!(
        create.routes,
        [
            ("POST", "/restapis/{restapi_id}/deployments"),
            ("POST", "/v2/apis/{apiId}/deployments")
        ]
    );
    assert_eq!(
        service("kinesisanalytics").unwrap().target_prefixes,
        ["KinesisAnalytics_20150814", "KinesisAnalytics_20180523"]
    );
}

#[test]
fn generations_that_need_different_actions_are_separate_entries() {
    let es = service("es").unwrap();
    let actions = |route: &str| -> Vec<&str> {
        let found = operations(es, "AssociatePackage")
            .iter()
            .find(|o| o.routes == [("POST", route)])
            .unwrap();
        found.actions.iter().map(|a| a.name).collect()
    };
    assert_eq!(operations(es, "AssociatePackage").len(), 2);
    assert_eq!(
        actions("/2021-01-01/packages/associate/{PackageID}/{DomainName}"),
        ["es:AssociatePackage"]
    );
    assert_eq!(
        actions("/2015-01-01/packages/associate/{PackageID}/{DomainName}"),
        ["es:AssociatePackage", "iam:PassRole"]
    );
}

#[test]
fn routes_are_the_operations_told_by_method_and_path() {
    assert_eq!(routes(service("ec2").unwrap()).count(), 0);
    let s3 = service("s3").unwrap();
    assert!(routes(s3).any(|o| o.name == "PutObject" && o.routes == [("PUT", "/{Bucket}/{Key+}")]));
    // SES has a query API and two REST APIs at one host.
    let email = service("email").unwrap();
    assert!(!operations(email, "VerifyEmailIdentity").is_empty());
    assert!(routes(email).all(|o| o.name != "VerifyEmailIdentity"));
}

#[test]
fn what_the_catalog_lacks_is_not_found() {
    assert!(service("foo").is_none());
    assert!(service("EC2").is_none());
    assert!(operations(service("ec2").unwrap(), "describeInstances").is_empty());
    let proton = only("proton", "GetEnvironment");
    assert_eq!(proton.actions, []);
}

#[test]
fn every_line_parses() {
    let mut names = std::collections::HashSet::new();
    let mut hosts = std::collections::HashSet::new();
    for (prefix, names_of_lines) in lines() {
        assert!(names.insert((prefix, "")), "{prefix} twice");
        let found: &Service = service(prefix).unwrap();
        assert_eq!(found.prefix, prefix);
        assert!(!found.protocols.is_empty(), "{prefix}");
        assert_eq!(
            found.protocols.contains(&Protocol::Json),
            !found.target_prefixes.is_empty(),
            "{prefix}"
        );
        assert_eq!(
            found.protocols.contains(&Protocol::Cbor),
            found.cbor_name.is_some(),
            "{prefix}"
        );
        if let Some(host) = found.global_host {
            assert!(hosts.insert(host), "{host} twice");
            assert_eq!(service_of_host(host).unwrap().prefix, prefix);
        }
        for name in names_of_lines {
            names.insert((prefix, name));
            assert!(operations(found, name).iter().all(|o| o.name == name));
            assert!(!operations(found, name).is_empty(), "{prefix}:{name}");
        }
    }
    assert!(names.len() > 20_000);
}

#[test]
fn the_file_is_sorted() {
    let services = lines();
    assert!(services.is_sorted_by(|a, b| a.0 < b.0));
    for (prefix, names) in services {
        assert!(names.is_sorted(), "{prefix}");
    }
}

/// A service line, and lines for its operations.
const SERVICE: &str = "x\tx\tx\tjson rest-json\tX_1 X_2\t-\t-\t-\n";

fn refused(text: String) {
    assert!(super::catalog::parse(text.leak()).is_none());
}

fn read(lines: &str) -> Option<usize> {
    let services = super::catalog::parse(format!("{SERVICE}{lines}").leak())?;
    Some(services.len())
}

#[test]
fn a_file_as_the_generator_writes_it_parses() {
    for good in [
        "\tGet\tGET /x|POST /x\tx:Get=wlpt x:List\n",
        "\tGet\t-\tx:Get\n\tGet\tGET /x\tx:List\n\tPut\t-\t-\n",
        "\tGet\t-\tx:Get\tX_1\n\tGet\t-\tx:List\tX_2\n",
        "\tGet\tGET /x\tx:Get\t-\tform\n",
        "\tGet\tGET /x\tx:Get\t-\tform sensitive\n",
        "\tGet\tGET /x\tx:Get\t-\tform sensitive unsigned\n",
        "\tGet\t-\tx:Get\t-\tsensitive\n",
        "\tGet\t-\tx:Get\t-\tunsigned\n",
        "\tGet\t-\tx:Get\tX_1\tsensitive\n\tGet\t-\tx:List\tX_2\n",
        "\tGet\tGET /x\tx:Get\t-\t-\t?id!\n",
        "\tGet\tGET /x\tx:Get\t-\tsensitive\t:x-a! :x-a-b =List ?id ?to! @other-host\n",
    ] {
        assert_eq!(read(good), Some(1), "{good:?}");
    }
}

#[test]
fn the_keys_of_a_line_must_be_as_the_generator_writes_them() {
    for bad in [
        "",
        "-",
        "id",
        "?",
        "?!",
        ":",
        "=",
        "= ",
        "?id ",
        "?id  ?to",
        "?to ?id",
        "?id ?id",
        "?id ?id!",
        ":a :a!",
        "?id :a",
        "=Get =List",
        "@host",
        "@other-host ?id",
    ] {
        let line = format!("\tGet\tGET /x\tx:Get\t-\t-\t{bad}\n");
        assert!(read(&line).is_none(), "{bad:?}");
    }
    for bad in [
        // Nothing but a route can need them.
        "\tGet\t-\tx:Get\t-\t-\t?id!\n",
        "\tGet\tGET /x\tx:Get\t-\t\t?id!\n",
        "\tGet\tGET /x\tx:Get\t-\tforms\t?id!\n",
    ] {
        assert!(read(bad).is_none(), "{bad:?}");
    }
}

#[test]
fn only_operations_of_s3_have_keys() {
    let mut prefix = "";
    for line in CATALOG.lines() {
        match line.split_once('\t') {
            Some(("", _)) => {
                let has_keys = line.split('\t').count() == 7;
                assert!(!has_keys || prefix == "s3", "{line}");
            }
            Some((service, _)) => prefix = service,
            None => panic!("{line}"),
        }
    }
    let keys = |name: &str| only("s3", name).keys;
    let id = Key {
        name: "id",
        required: true,
    };
    assert_eq!(keys("GetBucketMetricsConfiguration").query, [id]);
    let from = Key {
        name: "x-amz-copy-source",
        required: true,
    };
    assert_eq!(keys("CopyObject").headers.first(), Some(&from));
    assert_eq!(keys("PutObject").headers, []);
    let now = keys("GetBucketLifecycle").successor;
    assert_eq!(now, Some("GetBucketLifecycleConfiguration"));
    assert!(keys("ListDirectoryBuckets").other_host && !keys("ListBuckets").other_host);
}

#[test]
fn a_line_that_does_not_parse_leaves_no_catalog() {
    for bad in [
        "\tGet\tGET /x\n",
        "\tGet\tGET /x\tx:Get\tX_1\tX_2\n",
        "\tGet\tGET\tx:Get\n",
        "\tGet\t-\tx:Get=z\n",
        "\tGet\tGET /x\tx:Get\t-\tforms\n",
        "\tGet\t-\tx:Get\t-\tform\n",
        "\tGet\t-\tx:Get\t-\tform sensitive\n",
        "\tGet\tGET /x\tx:Get\t-\tsensitive form\n",
        "\tGet\tGET /x\tx:Get\t-\tsensitive sensitive\n",
        "\tGet\tGET /x\tx:Get\t-\tsensitive \n",
        "\tGet\tGET /x\tx:Get\t-\tunsigned sensitive\n",
        "\tGet\tGET /x\tx:Get\t-\tunsigned unsigned\n",
        "\tGet\tGET /x\tx:Get\t-\tUnsigned\n",
        "\tGet\tGET /x\tx:Get\tunsigned\n",
        "\tGet\tGET /x\tx:Get\t-\tsecret\n",
        "\tGet\tGET /x\tx:Get\t-\t-\n",
        "\tGet\tGET /x\tx:Get\t-\t\n",
        "\tGet\tGET /x\tx:Get\tsensitive\n",
        "\tGet\tGET /x\tx:Get\t-\tform\tsensitive\n",
    ] {
        assert!(read(bad).is_none(), "{bad:?}");
    }
    for bad in [
        "\tGet\tGET /x\tx:Get\n",
        "x\tx\tx\tmorse\t-\t-\t-\t-\n",
        "x\tx\tx\tquery\t-\t-\t-\n",
        "x\tx\tx\tquery\t-\t-\t-\t-\t-\n",
        "x\tx\tx\tquery\t-\t-\tx\tlocal\n",
        // For all regions, but without a host.
        "x\tx\tx\tquery\t-\t-\t-\tglobal\n",
    ] {
        refused(bad.to_owned());
    }
}

#[test]
fn services_must_be_strictly_ascending() {
    let line = |prefix: &str| format!("{prefix}\tx\tx\tquery\t-\t-\t-\t-\n");
    refused(line("x") + &line("x"));
    refused(line("y") + &line("x"));
}

#[test]
fn operations_must_be_ascending() {
    assert!(read("\tPut\t-\t-\n\tGet\t-\t-\n").is_none());
}

#[test]
fn a_name_has_two_lines_only_when_a_request_can_tell_them_apart() {
    for bad in [
        // The same actions.
        "\tGet\t-\tx:Get\n\tGet\tGET /x\tx:Get\n",
        // Neither shows which it is.
        "\tGet\t-\tx:Get\n\tGet\t-\tx:List\n",
        "\tGet\tGET /x\tx:Get\n\tGet\tGET /x\tx:List\n",
        "\tGet\t-\tx:Get\tX_1\n\tGet\t-\tx:List\tX_1\n",
        // A form shows neither.
        "\tGet\t-\tx:Get\n\tGet\tGET /x\tx:List\t-\tform\n",
        // Target prefixes where there is nothing to tell apart.
        "\tGet\t-\tx:Get\tX_1\n",
        // A target prefix that the service does not have.
        "\tGet\t-\tx:Get\tX_1\n\tGet\t-\tx:List\tX_3\n",
    ] {
        assert!(read(bad).is_none(), "{bad:?}");
    }
}

#[test]
fn an_empty_field_is_refused() {
    let service = ["x", "x", "x", "cbor", "-", "x", "x", "global"];
    let with = |index: usize, text: &'static str| {
        let fields = service.iter().enumerate();
        let fields: Vec<_> = fields
            .map(|(at, &field)| if at == index { text } else { field })
            .collect();
        fields.join("\t") + "\n"
    };
    for index in 0..service.len() {
        refused(with(index, ""));
    }
    // A prefix, signing name or IAM service cannot be left out.
    for index in 0..3 {
        refused(with(index, "-"));
    }
    for bad in [
        "\t\t-\t-\n",
        "\t-\t-\t-\n",
        "\tGet\t\t-\n",
        "\tGet\t-\t\n",
        "\tGet\t-\tx:Get\t\n",
        "\tGet\t-\tx:Get\t-\n",
        "\tGet\t-\tx:Get  x:List\n",
        "\tGet\tGET /x|\t-\n",
        "\tGet\tGET \t-\n",
    ] {
        assert!(read(bad).is_none(), "{bad:?}");
    }
}

#[test]
fn an_action_has_exactly_one_colon() {
    for bad in ["Get", "x:y:Get", ":Get", "x:", "=w"] {
        assert!(read(&format!("\tGet\t-\t{bad}\n")).is_none(), "{bad:?}");
    }
}

#[test]
fn a_method_is_an_upper_case_token_before_a_path() {
    for bad in ["get /x", "G3T /x", " /x", "GET x", "GET /a b"] {
        assert!(read(&format!("\tGet\t{bad}\t-\n")).is_none(), "{bad:?}");
    }
}

#[test]
fn lists_are_in_order_without_repeats() {
    for bad in [
        "\tGet\tPOST /x|GET /x\t-\n",
        "\tGet\tGET /x|GET /x\t-\n",
        "\tGet\t-\tx:List x:Get\n",
        "\tGet\t-\tx:Get x:Get=l\n",
        "\tGet\t-\tx:Get=lw\n",
        "\tGet\t-\tx:Get=ll\n",
        "\tGet\t-\tx:Get=\n",
    ] {
        assert!(read(bad).is_none(), "{bad:?}");
    }
    refused("x\tx\tx\tquery json\tX\t-\t-\t-\n".to_owned());
    refused("x\tx\tx\tjson\tX_2 X_1\t-\t-\t-\n".to_owned());
}
