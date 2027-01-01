//! Every operation of the generated file, in each way that a tool can call it.

use std::collections::HashMap;

use warden_broker_proto::aws::catalog::{self, Service};

use super::super::Whole;
use super::{Call, FORM, JSON, actions, call, operation, target_in};

pub(super) const CATALOG: &str = include_str!("../../../../../proto/src/aws/catalog.tsv");

/// The calls of the operation `name` of `service`, which has these `routes`. Each comes with its
/// route, if it has one.
pub(super) fn calls<'a>(
    service: &Service,
    name: &str,
    routes: &'a str,
) -> Vec<(Option<&'a str>, Call)> {
    // A tool calls a global service nowhere else.
    let (host, region) = match service.global_host.filter(|_| service.global) {
        Some(host) => (host.to_owned(), "us-east-1"),
        None => (
            format!("{}.eu-west-1.amazonaws.com", service.prefix),
            "eu-west-1",
        ),
    };
    let scope = (service.signing_name, region);
    let mut calls = Vec::new();
    for route in routes.split('|').filter(|route| *route != "-") {
        let (method, template) = route.split_once(' ').unwrap();
        let (path, query) = template.split_once('?').unwrap_or((template, ""));
        let label = |part: &'a str| {
            let Some(label) = part.strip_prefix('{') else {
                return part;
            };
            // Most ARNs have a slash, which tools escape.
            let name = label.trim_end_matches(['}', '+']).to_ascii_lowercase();
            if name.ends_with("arn") {
                "arn%3Aaws%3Ax%3Aeu-west-1%3A123456789012%3Atype%2Fname"
            } else {
                "x-1"
            }
        };
        let path: Vec<_> = path.split('/').map(label).collect();
        let uri = format!("{}?{query}", path.join("/"));
        calls.push((Some(route), call(method, &host, &uri, scope)));
    }
    if routes != "-" {
        return calls;
    }
    let bare = call("POST", &host, "/", scope);
    if let Some(target) = service.target_prefixes.first() {
        let call = bare.clone().with("content-type", JSON);
        calls.push((None, call.with("x-amz-target", &format!("{target}.{name}"))));
    }
    if let Some(cbor) = service.cbor_name {
        let uri = format!("/service/{cbor}/operation/{name}");
        let call = bare.clone().at(&uri).with("smithy-protocol", "rpc-v2-cbor");
        calls.push((None, call));
    }
    if calls.is_empty() {
        let form = bare.with("content-type", FORM);
        calls.push((None, form.body(&format!("Action={name}"))));
    }
    calls
}

#[test]
fn every_operation_of_the_catalog_is_found_as_itself() {
    let target = target_in("eu-west-1", "");
    let mut lines = Vec::new();
    // How many operations of a service have each route.
    let mut shared = HashMap::new();
    let mut service = None;
    for line in CATALOG.lines() {
        let fields: Vec<_> = line.split('\t').collect();
        if !fields[0].is_empty() {
            service = catalog::service(fields[0]);
            continue;
        }
        let service = service.unwrap();
        for route in fields[2].split('|') {
            *shared.entry((service.prefix, route)).or_insert(0) += 1;
        }
        lines.push((service, fields[1], fields[2]));
    }
    let (mut known, mut ambiguous) = (0, 0);
    for (service, name, routes) in lines {
        for (route, call) in calls(service, name, routes) {
            let found = call.at_target(&target);
            let prefix = service.prefix;
            if service.bearer {
                assert!(found.err().unwrap().contains("bearer token"), "{prefix}");
                continue;
            }
            // Some operations of S3 differ by more than their routes.
            if prefix == "s3" && route.is_some_and(|route| shared[&(prefix, route)] > 1) {
                let why = found.err().unwrap();
                assert!(why.contains("cannot tell whether this call is"), "{why}");
                ambiguous += 1;
                continue;
            }
            let found = found.unwrap_or_else(|why| panic!("{prefix}:{name}: {why}"));
            assert_eq!(
                operation(&found),
                format!("{prefix}:{name}"),
                "{}",
                call.uri
            );
            assert_ne!(actions(&found.narrowing), Err(Whole::Unknown), "{name}");
            known += 1;
        }
    }
    assert!(known > 19_000, "{known}");
    assert_eq!(ambiguous, 28);
}
