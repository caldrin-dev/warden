use super::catalog::{Protocol, Service, operation, routes, service, service_of_host};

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
fn ec2_describe_instances_needs_one_action() {
    let found = operation(service("ec2").unwrap(), "DescribeInstances").unwrap();
    assert_eq!(found.routes, []);
    let [action] = found.actions else {
        panic!("{:?}", found.actions)
    };
    assert_eq!(action.name, "ec2:DescribeInstances");
    assert!(action.list && !action.write && !action.permissions && !action.tagging);
}

#[test]
fn ec2_run_instances_lists_pass_role() {
    let found = operation(service("ec2").unwrap(), "RunInstances").unwrap();
    let action = |name| found.actions.iter().find(|a| a.name == name).unwrap();
    // AWS does not count passing a role as managing permissions.
    assert!(action("iam:PassRole").write && !action("iam:PassRole").permissions);
    assert!(action("ec2:CreateTags").tagging);
    let put = operation(service("iam").unwrap(), "PutRolePolicy").unwrap();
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
    for host in ["ec2.eu-west-1.amazonaws.com", "iam.amazonaws.com.", "-", ""] {
        assert!(service_of_host(host).is_none(), "{host}");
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
    let create = operation(service("apigateway").unwrap(), "CreateDeployment").unwrap();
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
fn routes_are_the_operations_told_by_method_and_path() {
    assert_eq!(routes(service("ec2").unwrap()).count(), 0);
    let s3 = service("s3").unwrap();
    assert!(routes(s3).any(|o| o.name == "PutObject" && o.routes == [("PUT", "/{Bucket}/{Key+}")]));
    // SES has a query API and two REST APIs at one host.
    let email = service("email").unwrap();
    assert!(operation(email, "VerifyEmailIdentity").is_some());
    assert!(routes(email).all(|o| o.name != "VerifyEmailIdentity"));
}

#[test]
fn what_the_catalog_lacks_is_not_found() {
    assert!(service("foo").is_none());
    assert!(service("EC2").is_none());
    assert!(operation(service("ec2").unwrap(), "describeInstances").is_none());
    let proton = operation(service("proton").unwrap(), "GetEnvironment").unwrap();
    assert_eq!(proton.actions, []);
}

#[test]
fn every_line_parses() {
    let mut names = std::collections::HashSet::new();
    let mut hosts = std::collections::HashSet::new();
    for (prefix, operations) in lines() {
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
        for name in operations {
            assert!(names.insert((prefix, name)), "{prefix}:{name} twice");
            assert_eq!(operation(found, name).unwrap().name, name);
        }
    }
    assert!(names.len() > 20_000);
}

#[test]
fn the_file_is_sorted() {
    let services = lines();
    assert!(services.is_sorted_by(|a, b| a.0 < b.0));
    for (prefix, operations) in services {
        assert!(operations.is_sorted_by(|a, b| a < b), "{prefix}");
    }
}

#[test]
fn a_line_that_does_not_parse_leaves_no_catalog() {
    let good = "x\tx\tx\trest-json\t-\t-\t-\n\tGet\tGET /x\tx:Get=l\n";
    assert_eq!(super::catalog::parse(good).unwrap().len(), 1);
    for bad in [
        "\tGet\tGET /x\tx:Get=l\n",
        "x\tx\tx\tmorse\t-\t-\t-\n",
        "x\tx\tx\tquery\t-\t-\n",
        "x\tx\tx\tquery\t-\t-\t-\t-\n",
        "x\tx\tx\tquery\t-\t-\t-\n\tGet\t-\n",
        "x\tx\tx\tquery\t-\t-\t-\n\tGet\tGET\t-\n",
        "x\tx\tx\tquery\t-\t-\t-\n\tGet\t-\tx:Get=z\n",
    ] {
        assert!(super::catalog::parse(bad).is_none(), "{bad:?}");
    }
}
