//! The calls to AWS that an agent asks for ahead, by the service and the name of their operation.
//! A rule covers a call only if it holds exactly what [`within`] finds for it, so this makes a call
//! of each form that a tool can give the operation, and has [`within`] say what they are. Nothing
//! that the agent says of their credential or their danger is read.

use http::uri::PathAndQuery;
use http::{HeaderName, HeaderValue, Method, header};
use serde::Deserialize;
use warden_broker_proto::aws::catalog::{self, Keys, Operation, Protocol, Service};
use warden_broker_proto::aws::{AskedCalls, DOMAIN, RoleArn};
use warden_broker_proto::operation::{Provider, Request, Transport};
use warden_broker_proto::permissions::OperationPermission;

use super::{
    Classification, GLOBAL_REGION, Limits, SCOPE_REGION, SCOPE_SERVICE, s3, shown, within,
};
use crate::operation::permission::{Action, Permission, Place};
use crate::policy::AwsTarget;

/// The action of an [`OperationPermission`] for AWS.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Named {
    Aws(AskedCalls),
}

/// What calls that need `wanted` are, and where, at a target that sends nothing with the whole role
/// by its own choice. It tells whether the calls have a name and which request is like another. What
/// a rule holds comes from [`asked_at`].
///
/// # Errors
/// Why no such call can be asked for ahead, for the agent.
pub(crate) fn asked(wanted: &OperationPermission) -> Result<(Permission, Place), String> {
    let Provider::Aws {
        account,
        role,
        region,
    } = &wanted.provider
    else {
        return Err(not_of_aws());
    };
    let role: RoleArn = format!("arn:aws:iam::{account}:role/{role}")
        .parse()
        .map_err(|_| not_of_aws())?;
    let limits = Limits {
        name: &wanted.target,
        role: &role,
        regions: std::slice::from_ref(region),
        whole_role: &[],
    };
    derived(wanted, region, limits)
}

/// What calls that need `wanted` are at `target`, as it is now, and where: what the classifier finds
/// for each of them when it is made.
///
/// # Errors
/// As [`asked`], and if `target` is another role or may not call the region.
pub(crate) fn asked_at(
    wanted: &OperationPermission,
    target: &AwsTarget,
) -> Result<(Permission, Place), String> {
    let Provider::Aws {
        account,
        role,
        region,
    } = &wanted.provider
    else {
        return Err(not_of_aws());
    };
    if (account.as_str(), role.as_str()) != (target.role.account(), target.role.name()) {
        return Err(format!(
            "the target {} is not this role of this account: see `warden list`",
            target.name
        ));
    }
    derived(wanted, region, Limits::of(target))
}

fn not_of_aws() -> String {
    "this is no permission for calls to AWS".to_owned()
}

fn derived(
    wanted: &OperationPermission,
    region: &str,
    target: Limits<'_>,
) -> Result<(Permission, Place), String> {
    let Named::Aws(asked) = Named::deserialize(&wanted.action).map_err(|_| {
        "name the calls by their service and their operation, such as ec2:DescribeInstances"
            .to_owned()
    })?;
    if wanted.resource.is_some() || wanted.logs {
        return Err(
            "a permission for calls to AWS names their operation, and no resource or log"
                .to_owned(),
        );
    }
    let service = service(&asked)?;
    let name = asked.operation.as_str();
    // Another spelling is another operation, which no call would ever be.
    let entries = catalog::operations(service, name);
    if entries.is_empty() && catalog::like(service, name).is_some() {
        return Err(unknown(service, name));
    }
    // With nothing of its own, a call of one can be that of another operation here.
    if let Some(entry) = entries.iter().find(|entry| entry.keys.other_host) {
        return Err(s3::not_called(entry));
    }
    let mut found: Vec<(Permission, Place)> = Vec::new();
    let mut refused = None;
    for call in Sample::each(service, name)? {
        match call.classified(service, region, target) {
            Ok(call) => {
                let place = call.permission.action.place(&call.provider);
                let one = (call.permission, place);
                if !found.contains(&one) {
                    found.push(one);
                }
            }
            Err(why) => refused = Some(why),
        }
    }
    let mut found = found.into_iter();
    let one = match (found.next(), found.next()) {
        (Some(one), None) => one,
        (Some(_), Some(_)) => {
            return Err(format!(
                "several APIs of {} have {}, and need other permissions for it, so this name does \
                 not say which calls you mean. Make the call when you need it: the owner is then \
                 asked, and can save a rule for more of them",
                service.prefix,
                shown(name)
            ));
        }
        (None, _) => return Err(refused.unwrap_or_else(|| unknown(service, name))),
    };
    check(name, &one.0)?;
    Ok(one)
}

/// What an agent does about calls that it cannot ask for ahead.
const LATER: &str = "Make the call when you need it: the owner is then asked for each one";

fn unknown(service: &Service, name: &str) -> String {
    let next = catalog::like(service, name).map_or_else(
        || LATER.to_owned(),
        |known| {
            let prefix = service.prefix;
            format!("Did you mean {prefix}:{known}? That is its name at AWS")
        },
    );
    format!(
        "warden does not know the operation {} of {}. {next}",
        shown(name),
        service.prefix
    )
}

/// Refuse the `found` permission if it is not for calls of exactly the operation `name`, or if
/// nothing of the target limits them.
fn check(name: &str, found: &Permission) -> Result<(), String> {
    let Action::Aws(call) = &found.action else {
        return Err(not_of_aws());
    };
    if call.operation != name {
        return Err(if call.is_known() {
            format!("this call is {0}: ask for {0}", call.name())
        } else {
            "give the path as the call has it, and after it only the names of the fields of its \
             query, in order: PUT /path?acl&versionId"
                .to_owned()
        });
    }
    if call.is_unsigned() {
        return Err(format!(
            "AWS takes {} without a credential, so nothing of the target limits it and no rule can \
             cover it. {LATER}",
            call.name()
        ));
    }
    Ok(())
}

/// The one service that `asked` means. Its name can be the endpoint prefix or the one that IAM has,
/// which several prefixes can share. Then the prefix that has the operation is meant.
fn service(asked: &AskedCalls) -> Result<&'static Service, String> {
    let name = asked.service.as_str();
    let named: Vec<_> = catalog::services()
        .iter()
        .filter(|service| service.prefix == name || service.iam == name)
        .collect();
    if named.is_empty() {
        return Err(format!(
            "warden does not know the AWS service {}",
            shown(name)
        ));
    }
    let list = |services: &[&Service]| {
        let prefixes: Vec<_> = services.iter().map(|service| service.prefix).collect();
        prefixes.join(", ")
    };
    if let Some(endpoint) = &asked.endpoint {
        let chosen = named.iter().find(|service| service.prefix == endpoint);
        return chosen.copied().ok_or_else(|| {
            format!(
                "{} is no endpoint of {}. Its endpoints are: {}",
                shown(endpoint),
                shown(name),
                list(&named)
            )
        });
    }
    let has_it =
        |service: &&&'static Service| !catalog::operations(service, &asked.operation).is_empty();
    let has_like = |service: &&&'static Service| catalog::like(service, &asked.operation).is_some();
    // S3 Control shares the name of S3, and warden calls none of its hosts.
    let is_called = |service: &&&'static Service| {
        !s3::is_other_host(&format!("{}.{GLOBAL_REGION}", service.prefix))
    };
    let called: Vec<_> = named.iter().filter(is_called).copied().collect();
    let with_it = |of: &[&'static Service]| of.iter().filter(has_it).copied().collect();
    let with_like = |of: &[&'static Service]| of.iter().filter(has_like).copied().collect();
    // Each looks through the operations of its services, so only until one finds something.
    let choices: [&dyn Fn() -> Vec<&'static Service>; 4] = [
        &|| with_it(&called),
        &|| with_like(&called),
        &|| with_it(&named),
        &|| with_like(&named),
    ];
    let found = choices
        .iter()
        .map(|find| find())
        .find(|one| !one.is_empty());
    let meant = found
        .as_ref()
        .unwrap_or(if called.is_empty() { &named } else { &called });
    if let [one] = meant.as_slice() {
        return Ok(one);
    }
    Err(format!(
        "{} is the name of several services at AWS. Say which one with --endpoint: {}",
        shown(name),
        list(meant)
    ))
}

/// What a [`Sample`] has wherever a call has a value of its own. It can be the name of a bucket.
const VALUE: &str = "x-1";
/// The same for a header that says what a call to S3 is: it can be the source of a copy.
const OBJECT: &str = "x-1/x-1";

/// A call of an operation with nothing in it but what says which one it is.
struct Sample {
    method: Method,
    uri: PathAndQuery,
    headers: Vec<(HeaderName, HeaderValue)>,
    body: String,
}

impl Sample {
    fn post(uri: &str) -> Result<Self, String> {
        Self::at("POST", uri)
    }

    fn at(method: &str, uri: &str) -> Result<Self, String> {
        let invalid = || "this is no method and path of a call".to_owned();
        Ok(Self {
            method: method.parse().map_err(|_| invalid())?,
            uri: uri.parse().map_err(|_| invalid())?,
            headers: Vec::new(),
            body: String::new(),
        })
    }

    fn with(mut self, name: HeaderName, value: &str) -> Result<Self, String> {
        let value = HeaderValue::from_str(value).map_err(|_| "this is no name at AWS")?;
        self.headers.push((name, value));
        Ok(self)
    }

    /// A call of a route with a value in the place of each label, and for each of the `keys` that
    /// every call of its operation has.
    fn of_route(method: &str, template: &str, keys: Keys) -> Result<Self, String> {
        let (path, query) = template.split_once('?').unwrap_or((template, ""));
        let parts: Vec<_> = path
            .split('/')
            .map(|part| if part.starts_with('{') { VALUE } else { part })
            .collect();
        let needed = s3::required(keys.query).map(|key| format!("{}={VALUE}", key.name));
        let literal = Some(query.to_owned()).filter(|query| !query.is_empty());
        let fields: Vec<_> = literal.into_iter().chain(needed).collect();
        let mut call = Self::at(method, &format!("{}?{}", parts.join("/"), fields.join("&")))?;
        for key in s3::required(keys.headers) {
            let name = key
                .name
                .parse()
                .map_err(|_| "this is no header of a call")?;
            call = call.with(name, OBJECT)?;
        }
        Ok(call)
    }

    /// A call of the operation `name` of `service` in each form that it can have. None for one
    /// that the catalog lacks if `service` tells its operations only by their paths.
    fn each(service: &Service, name: &str) -> Result<Vec<Self>, String> {
        if let Some((method, uri)) = name.split_once(' ') {
            return Ok(vec![Self::at(method, uri)?]);
        }
        let entries = catalog::operations(service, name);
        let mut calls = Vec::new();
        for entry in entries {
            for (method, template) in entry.routes {
                calls.push(Self::of_route(method, template, entry.keys)?);
            }
        }
        let speaks = |protocol| service.protocols.contains(&protocol);
        // One that the catalog lacks can be a new one of any protocol that names it.
        let any = |is_so: fn(&Operation) -> bool| entries.is_empty() || entries.iter().any(is_so);
        if any(Operation::is_in_form) && (speaks(Protocol::Query) || speaks(Protocol::Ec2)) {
            let mut form =
                Self::post("/")?.with(header::CONTENT_TYPE, "application/x-www-form-urlencoded")?;
            form.body = url::form_urlencoded::Serializer::new(String::new())
                .append_pair("Action", name)
                .finish();
            calls.push(form);
        }
        if any(|entry| entry.routes.is_empty()) {
            if speaks(Protocol::Json) {
                for target in service.target_prefixes {
                    let call = Self::post("/")?
                        .with(header::CONTENT_TYPE, "application/x-amz-json-1.1")?
                        .with(
                            HeaderName::from_static("x-amz-target"),
                            &format!("{target}.{name}"),
                        )?;
                    calls.push(call);
                }
            }
            if let Some(cbor) = service.cbor_name.filter(|_| speaks(Protocol::Cbor)) {
                let call = Self::post(&format!("/service/{cbor}/operation/{name}"))?
                    .with(HeaderName::from_static("smithy-protocol"), "rpc-v2-cbor")?;
                calls.push(call);
            }
        }
        Ok(calls)
    }

    /// What this is at the host of `service` in `region`.
    fn classified(
        self,
        service: &Service,
        region: &str,
        target: Limits<'_>,
    ) -> Result<Classification, String> {
        let (host, region) = match service.global_host.filter(|_| service.global) {
            Some(host) => (host.to_owned(), GLOBAL_REGION),
            None => (format!("{}.{region}.{DOMAIN}", service.prefix), region),
        };
        let call = self
            .with(HeaderName::from_static(SCOPE_REGION), region)?
            .with(HeaderName::from_static(SCOPE_SERVICE), service.signing_name)?;
        let headers: Vec<_> = call.headers.iter().map(|(n, v)| (n, v)).collect();
        let request = Request {
            transport: Transport::Http,
            method: &call.method,
            host: Some(&host),
            path_and_query: &call.uri,
            headers: &headers,
            body: call.body.as_bytes(),
        };
        within(request, target)
    }
}
