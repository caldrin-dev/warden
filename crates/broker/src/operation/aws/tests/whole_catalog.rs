//! Every operation of the generated file, in each way that a tool can call it.

use std::iter::{Skip, StepBy};
use std::{slice, thread};

use warden_broker_proto::aws::catalog::{self, Service};

use super::super::{Narrowing, Whole};
use super::{Call, FORM, JSON, call, target_in};
use crate::operation::permission::Action;
use crate::policy::AwsTarget;

pub(super) const CATALOG: &str = include_str!("../../../../../proto/src/aws/catalog.tsv");

/// The calls of the operation `name` of `service`, which has these `routes`. Those of S3 need more
/// than their routes: see the tests of S3.
pub(super) fn calls<'a>(service: &Service, name: &str, routes: &'a str) -> Vec<Call> {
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
        calls.push(call(method, &host, &uri, scope));
    }
    if routes != "-" {
        return calls;
    }
    let bare = call("POST", &host, "/", scope);
    if let Some(target) = service.target_prefixes.first() {
        let call = bare.clone().with("content-type", JSON);
        calls.push(call.with("x-amz-target", &format!("{target}.{name}")));
    }
    if let Some(cbor) = service.cbor_name {
        let uri = format!("/service/{cbor}/operation/{name}");
        let call = bare.clone().at(&uri).with("smithy-protocol", "rpc-v2-cbor");
        calls.push(call);
    }
    if calls.is_empty() {
        let form = bare.with("content-type", FORM);
        calls.push(form.body(&format!("Action={name}")));
    }
    calls
}

/// What `check` returns for each part of `all`, one part for each CPU and all at once. Checking a
/// call takes much of a CPU in a test build, and the catalog has thousands.
pub(super) fn in_parts<T: Sync, R: Send>(
    all: &[T],
    check: impl Fn(StepBy<Skip<slice::Iter<'_, T>>>) -> R + Sync,
) -> Vec<R> {
    let threads = thread::available_parallelism().map_or(1, usize::from);
    let check = &check;
    thread::scope(|scope| {
        let parts = (0..threads).map(|first| {
            let part = all.iter().skip(first).step_by(threads);
            scope.spawn(move || check(part))
        });
        let parts: Vec<_> = parts.collect();
        let joined = parts.into_iter().map(|part| part.join().unwrap());
        joined.collect()
    })
}

/// Each operation of the catalog but those of S3, with its service and its routes.
pub(super) fn all_operations() -> Vec<(&'static Service, &'static str, &'static str)> {
    let mut operations = Vec::new();
    let mut service = None;
    for line in CATALOG.lines() {
        let fields: Vec<_> = line.split('\t').collect();
        if !fields[0].is_empty() {
            service = catalog::service(fields[0]);
            continue;
        }
        let service: &Service = service.unwrap();
        if service.prefix != "s3" {
            operations.push((service, fields[1], fields[2]));
        }
    }
    operations
}

#[test]
fn every_operation_of_the_catalog_is_found_as_itself() {
    let operations = all_operations();
    let target = &target_in("eu-west-1", "");
    let known: usize = in_parts(&operations, |part| {
        part.map(|(service, name, routes)| known_calls(service, name, routes, target))
            .sum::<usize>()
    })
    .into_iter()
    .sum();
    assert!(known > 19_000, "{known}");
}

/// Check each call of the operation `name` of `service`, which has these `routes`. Returns how many
/// are found as it: the others are refused for a reason.
fn known_calls(service: &Service, name: &str, routes: &str, target: &AwsTarget) -> usize {
    let prefix = service.prefix;
    let mut known = 0;
    for call in calls(service, name, routes) {
        let found = call.at_target(target);
        if service.bearer {
            assert!(found.err().unwrap().contains("bearer token"), "{prefix}");
            continue;
        }
        // Tools call it at a host with the number of an account, and warden at none.
        if prefix == "s3-control" {
            let why = found.err().unwrap();
            assert!(why.contains("not S3 Control"), "{why}");
            continue;
        }
        let found = found.unwrap_or_else(|why| panic!("{prefix}:{name}: {why}"));
        let Action::Aws(meant) = &found.permission.action else {
            panic!("{prefix}:{name}: {:?}", found.permission);
        };
        let meant = (meant.service.as_str(), meant.operation.as_str());
        assert_eq!(meant, (prefix, name), "{}", call.uri);
        let is_unknown = matches!(found.narrowing, Narrowing::WholeRole(Whole::Unknown));
        assert!(!is_unknown, "{name}");
        known += 1;
    }
    known
}
