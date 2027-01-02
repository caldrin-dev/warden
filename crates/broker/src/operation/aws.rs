//! What a call to AWS is, as the owner decides on it: which service, region and operation it
//! names, which IAM actions its credential is narrowed to, and how dangerous it is. All of it comes
//! from an untrusted request, so what cannot be told for sure is refused.

use std::sync::LazyLock;

use http::{HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use warden_broker_proto::aws::catalog::{self, Service};
use warden_broker_proto::aws::{DOMAIN, RoleArn};
use warden_broker_proto::aws_policy::PolicyDocument;
use warden_broker_proto::operation::{Digest, Provider, Request, Transport};
use warden_broker_proto::{TargetName, is_hidden_char, json};

use super::address;
use super::permission::{Action, Permission, Place};
use crate::policy::AwsTarget;
use crate::upstream::aws::only;

mod ahead;
mod danger;
mod routes;
mod s3;
mod send;
mod sent;
#[cfg(test)]
pub(crate) mod tests;
mod wire;
mod words;
pub(crate) use ahead::{asked, asked_at};
pub use danger::{Group, Warning};
pub(crate) use send::execute;
pub(crate) use sent::{Body, Excerpt, Sent};
pub use warden_broker_proto::aws::{SCOPE_REGION, SCOPE_SERVICE};
pub use words::{Call, Limit};

/// The region that the calls to a global host are signed for.
const GLOBAL_REGION: &str = "us-east-1";
/// Longest value that is read of a header that says what the call is, in bytes.
const MAX_HEADER: usize = 256;

/// What the session gets back.
const DISCLOSURE: &str =
    "The command receives the response, which may include private data or a new credential.";

/// Commits to [`DISCLOSURE`], which is the same for every call.
static OUTPUT: LazyLock<Digest> =
    LazyLock::new(|| Digest::of(format!("aws-response-v1/{DISCLOSURE}").as_bytes()));

/// What limits the credential of a call besides its role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Narrowing {
    /// It can do only the actions that AWS says the operation may need.
    Actions(Narrowed),
    /// Nothing does.
    WholeRole(Whole),
}

/// The actions of one operation and the session policy that allows them and nothing else. There
/// is none without the other, so a policy that cannot be made never becomes a missing one.
#[derive(Clone, PartialEq, Eq)]
pub struct Narrowed {
    actions: Vec<&'static str>,
    policy: PolicyDocument,
}

impl Narrowed {
    /// `None` if the actions do not fit in a policy.
    ///
    /// # Errors
    /// If they make no policy for any other reason.
    fn new(actions: Vec<&'static str>) -> Result<Option<Self>, String> {
        if let Ok(policy) = only(&actions, "*") {
            return Ok(Some(Self { actions, policy }));
        }
        // If each of them makes a policy, only the length of one for all can be wrong.
        if actions.iter().all(|action| only(&[action], "*").is_ok()) {
            return Ok(None);
        }
        Err("warden cannot make a session policy of the actions of this operation".to_owned())
    }

    /// The names of the actions, such as `ec2:DescribeInstances`, in order.
    #[must_use]
    pub fn actions(&self) -> &[&'static str] {
        &self.actions
    }
}

impl std::fmt::Debug for Narrowed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Narrowed").field(&self.actions).finish()
    }
}

/// Why a call is sent with the whole role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Whole {
    /// The catalog does not have the operation.
    Unknown,
    /// AWS does not say which actions it needs.
    NoActions,
    /// Its session policy would be longer than one can be.
    TooLarge,
    /// The target lists it in `whole_role`.
    Listed,
}

impl Whole {
    const fn reason(self) -> &'static str {
        match self {
            Self::Unknown => "warden does not know this operation",
            Self::NoActions => "AWS does not say which actions this operation needs",
            Self::TooLarge => "the actions of this operation do not fit in a session policy",
            Self::Listed => "the target lists this operation in whole_role",
        }
    }
}

/// What the owner reviews alongside the exact request, and what its credential is made from.
pub struct Classification {
    pub provider: Provider,
    /// The type of permission it needs, which a rule can cover.
    pub permission: Permission,
    /// Commits to all of this, so also to the narrowing: an approval of a narrowed call is never
    /// one for the whole role.
    pub authority: Digest,
    pub output: Digest,
    /// What the credential allows, in words. Empty for the whole role and for a call that needs no
    /// credential, which a warning says.
    pub effects: String,
    /// What the session gets back.
    pub disclosure: &'static str,
    pub service: &'static Service,
    /// The region that the call is signed for.
    pub region: String,
    pub narrowing: Narrowing,
    /// How dangerous it is, the worst first. Never empty.
    pub danger: Vec<Warning>,
}

/// All that an approval of a call is bound to, besides its bytes.
#[derive(Clone, Copy)]
#[cfg_attr(test, derive(Debug, Serialize))]
struct Approved<'a> {
    provider: &'a Provider,
    /// The whole ARN: the provider has only the name.
    role: &'a str,
    signed_for: &'a str,
    permission: &'a Permission,
    /// Why the call has the whole role, if it does.
    whole: Option<Whole>,
    actions: &'a [&'static str],
    effects: &'a str,
    danger: &'a [Warning],
    /// Of the API, if the call says one.
    version: Option<&'a str>,
}

impl Approved<'_> {
    /// The digest of these facts as JSON. Stored approvals hold it, so the text never
    /// changes: it is what `serde_json` writes for this struct, as a test checks. A derived
    /// serializer is generic code of this crate, which takes most of the time of [`classify`]
    /// where this crate is not optimized.
    ///
    /// `None` if the permission is not one for a call to AWS.
    fn authority(&self) -> Option<Digest> {
        let Self {
            provider,
            role,
            signed_for,
            permission,
            whole,
            actions,
            effects,
            danger,
            version,
        } = *self;
        let Permission {
            action: Action::Aws(call),
            resource: None,
        } = permission
        else {
            return None;
        };
        let warnings: Result<Vec<_>, _> = danger.iter().map(|warning| warning.to_json()).collect();
        let text = format!(
            r#"aws-v1/{{"provider":{},"role":{},"signed_for":{},"permission":{{"action":{{"aws":{}}}}},"whole":{},"actions":{},"effects":{},"danger":[{}],"version":{}}}"#,
            provider.to_json().ok()?,
            json::text(role).ok()?,
            json::text(signed_for).ok()?,
            call.to_json().ok()?,
            serde_json::to_string(&whole).ok()?,
            json::texts(actions).ok()?,
            json::text(effects).ok()?,
            warnings.ok()?.join(","),
            json::optional(version).ok()?,
        );
        Some(Digest::of(text.as_bytes()))
    }
}

/// What [`classify`] reads of a target.
#[derive(Clone, Copy)]
struct Limits<'a> {
    name: &'a TargetName,
    role: &'a RoleArn,
    regions: &'a [String],
    whole_role: &'a [String],
}

impl<'a> Limits<'a> {
    fn of(target: &'a AwsTarget) -> Self {
        Self {
            name: &target.name,
            role: &target.role,
            regions: &target.regions,
            whole_role: &target.whole_role,
        }
    }
}

/// Determine what `request` does at `target`.
///
/// # Errors
/// The words for a call that warden does not send, said to the agent.
pub fn classify(request: Request<'_>, target: &AwsTarget) -> Result<Classification, String> {
    within(request, Limits::of(target))
}

/// The session policy of `narrowing`, or `None` for the whole role.
#[must_use]
pub const fn policy(narrowing: &Narrowing) -> Option<&PolicyDocument> {
    match narrowing {
        Narrowing::Actions(narrowed) => Some(&narrowed.policy),
        Narrowing::WholeRole(_) => None,
    }
}

/// What a request is a call of, before anything commits to it.
struct Named {
    provider: Provider,
    permission: Permission,
    service: &'static Service,
    region: String,
    narrowing: Narrowing,
    danger: Vec<Warning>,
    /// Of the API, if the call says one.
    version: Option<String>,
}

fn invalid() -> String {
    "warden cannot send this request to AWS".to_owned()
}

fn named(request: Request<'_>, target: Limits<'_>) -> Result<Named, String> {
    let host = request
        .host
        .ok_or("a call to AWS must name the host that it goes to")?;
    request.validate().map_err(|_| invalid())?;
    if request.transport != Transport::Http {
        return Err("warden sends no WebSocket to AWS".to_owned());
    }
    address(&format!("https://{host}"), request.path_and_query.as_str())
        .map_err(|e| e.to_string())?;
    let (service, region) = place(host, target)?;
    if service.bearer {
        return Err(format!(
            "warden cannot sign calls to {}: the service takes a bearer token",
            service.prefix
        ));
    }
    check_headers(request)?;
    check_scope(request, host, service, region)?;
    let found = wire::find(service, request)?;

    let narrowing = match found.entry {
        None => Narrowing::WholeRole(Whole::Unknown),
        Some(_) if is_listed(target.whole_role, service, &found.operation) => {
            Narrowing::WholeRole(Whole::Listed)
        }
        Some(entry) => narrowed(entry.actions)?,
    };
    let whole = matches!(narrowing, Narrowing::WholeRole(_));
    let danger = danger::of(service.prefix, &found.operation, whole);
    let provider = Provider::Aws {
        account: target.role.account().to_owned(),
        role: target.role.name().to_owned(),
        region: region.to_owned(),
    };
    let limit = Limit::from(&narrowing);
    let permission = Permission {
        action: Action::Aws(Call::new(service.prefix, found.operation, limit, &danger)),
        resource: None,
    };
    Ok(Named {
        provider,
        permission,
        service,
        region: region.to_owned(),
        narrowing,
        danger,
        version: found.version,
    })
}

fn within(request: Request<'_>, target: Limits<'_>) -> Result<Classification, String> {
    let Named {
        provider,
        permission,
        service,
        region,
        narrowing,
        danger,
        version,
    } = named(request, target)?;
    let at = permission.action.place(&provider);
    let effects = permission.action.more(&at, None).unwrap_or_default();
    let (whole, actions) = match &narrowing {
        Narrowing::Actions(narrowed) => (None, narrowed.actions()),
        Narrowing::WholeRole(why) => (Some(*why), [].as_slice()),
    };
    let approved = Approved {
        provider: &provider,
        role: target.role.as_str(),
        signed_for: service.signing_name,
        permission: &permission,
        whole,
        actions,
        effects: &effects,
        danger: &danger,
        version: version.as_deref(),
    };
    Ok(Classification {
        authority: approved.authority().ok_or_else(invalid)?,
        output: OUTPUT.clone(),
        provider,
        permission,
        effects,
        disclosure: DISCLOSURE,
        service,
        region,
        narrowing,
        danger,
    })
}

/// The headers of `request` that go to AWS: all but the two that only [`classify`] reads.
pub(crate) fn sent_headers(
    request: Request<'_>,
) -> impl Iterator<Item = (&HeaderName, &HeaderValue)> {
    let headers = request.headers.iter().copied();
    headers.filter(|(name, _)| !matches!(name.as_str(), SCOPE_REGION | SCOPE_SERVICE))
}

/// Refuse a call that no target can have, so that nothing is read for it: one whose signature could
/// not cover its headers, that has a header which is not for AWS, or that does not say which region
/// and service it is for.
pub(crate) fn check(request: Request<'_>) -> Result<(), String> {
    let mut headers = request.headers.iter();
    if let Some((name, _)) = headers.find(|(_, value)| value.to_str().is_err()) {
        return Err(format!(
            "warden cannot sign the header {name}: its value is not printable ASCII"
        ));
    }
    check_headers(request)?;
    scope(request).map(drop)
}

/// Whether `target`, as it is now, can have a call that is `call` in `place`: as its role, in one
/// of its regions, and with the same limit and kinds of warning.
pub(crate) fn has_call(target: &AwsTarget, place: &Place, call: &Call) -> bool {
    let Some(service) = catalog::service(&call.service) else {
        return false;
    };
    let is_in = |region: &str| {
        (service.global && region == GLOBAL_REGION)
            || target.regions.iter().any(|allowed| allowed == region)
    };
    if place.account.as_deref() != Some(target.role.account())
        || place.role.as_deref() != Some(target.role.name())
        || !place.region.as_deref().is_some_and(is_in)
    {
        return false;
    }
    let is_same = |narrowing: &Narrowing| {
        let whole = matches!(narrowing, Narrowing::WholeRole(_));
        let danger = danger::of(service.prefix, &call.operation, whole);
        let limit = Limit::from(narrowing);
        Call::new(service.prefix, call.operation.clone(), limit, &danger) == *call
    };
    if !call.is_known() {
        return is_same(&Narrowing::WholeRole(Whole::Unknown));
    }
    let mut entries = catalog::operations(service, &call.operation).iter();
    if is_listed(&target.whole_role, service, &call.operation) {
        return entries.next().is_some() && is_same(&Narrowing::WholeRole(Whole::Listed));
    }
    entries.any(|entry| narrowed(entry.actions).is_ok_and(|found| is_same(&found)))
}

/// The service that `host` is of, and the region that a call there is signed for.
fn place<'a>(host: &'a str, target: Limits<'_>) -> Result<(&'static Service, &'a str), String> {
    let allowed = |region: &str| {
        if target.regions.iter().any(|allowed| allowed == region) {
            return Ok(());
        }
        Err(format!(
            "the target {} may not call {region}: its regions are {}",
            target.name,
            target.regions.join(", ")
        ))
    };
    // Some of these look like a host of a region too.
    if let Some(service) = catalog::service_of_host(host) {
        // The others have regions, and this is their host in one of them.
        if !service.global {
            allowed(GLOBAL_REGION)?;
        }
        return Ok((service, GLOBAL_REGION));
    }
    let unknown = || format!("warden does not know the AWS service at {host}");
    let name = host
        .strip_suffix(DOMAIN)
        .and_then(|name| name.strip_suffix('.'))
        .ok_or_else(unknown)?;
    let mut labels = name.split('.');
    if labels
        .clone()
        .any(|label| label == "dualstack" || label.split('-').any(|word| word == "fips"))
    {
        return Err(format!(
            "warden does not call dual-stack or FIPS hosts such as {host}: use the usual host of \
             the service"
        ));
    }
    if labels.nth(1).is_some_and(|label| label == "s3") || labels.any(|label| label == "s3") {
        return Err(format!(
            "warden does not call {host}, which has the bucket in its name: use the path form, \
             with the bucket in the path"
        ));
    }
    if s3::is_other_host(name) {
        return Err(format!(
            "warden does not call {host}: of S3 it calls only s3.<region>.{DOMAIN}, with the bucket \
             in the path, and not S3 Control, S3 Express, Object Lambda, access points or \
             accelerated buckets"
        ));
    }
    let (prefix, region) = name.rsplit_once('.').ok_or_else(unknown)?;
    let service = catalog::service(prefix).ok_or_else(unknown)?;
    allowed(region)?;
    Ok((service, region))
}

/// The one value of the header `name`, if the request has it.
///
/// # Errors
/// If there are several, or it is long or not printable ASCII.
fn header<'a>(request: Request<'a>, name: &str) -> Result<Option<&'a str>, String> {
    let mut values = request.headers.iter().filter(|(n, _)| n.as_str() == name);
    let Some((_, value)) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(format!("the request has more than one {name} header"));
    }
    value
        .to_str()
        .ok()
        .filter(|value| value.len() <= MAX_HEADER)
        .map(Some)
        .ok_or_else(|| format!("the {name} header is too long or not printable"))
}

/// Refuse what would change how AWS reads the call, or who AWS takes the caller for, and what only
/// warden has a meaning for.
fn check_headers(request: Request<'_>) -> Result<(), String> {
    for (name, _) in request.headers {
        let name = name.as_str();
        let is_of_warden = name
            .strip_prefix("x-")
            .unwrap_or(name)
            .starts_with("warden-");
        if matches!(
            name,
            "x-amz-security-token"
                | "x-amz-date"
                | "x-amz-content-sha256"
                | "x-http-method"
                | "x-http-method-override"
                | "x-method-override"
                | "x-amz-s3session-token"
        ) || (is_of_warden && !matches!(name, SCOPE_REGION | SCOPE_SERVICE))
        {
            return Err(format!("warden does not send the header {name} to AWS"));
        }
    }
    // Warden looks for its credential in the answer, so it must be able to read that.
    if header(request, "accept-encoding")?.is_some_and(|value| value != "identity") {
        return Err(
            "warden asks AWS for no compressed answer: accept-encoding must be identity".to_owned(),
        );
    }
    let query = request.path_and_query.query().unwrap_or_default();
    if url::form_urlencoded::parse(query.as_bytes()).any(|(name, _)| is_of_signature(&name)) {
        return Err(signs_itself());
    }
    Ok(())
}

/// Whether `name` is a field of a query or a form that AWS could read as part of a signature,
/// of version 4 or 2.
fn is_of_signature(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "x-amz-algorithm"
            | "x-amz-credential"
            | "x-amz-date"
            | "x-amz-expires"
            | "x-amz-signedheaders"
            | "x-amz-signature"
            | "x-amz-security-token"
            | "x-amz-s3session-token"
            | "awsaccesskeyid"
            | "signature"
            | "signatureversion"
            | "signaturemethod"
    )
}

fn signs_itself() -> String {
    "warden signs the call itself: leave out the fields of a signature, such as X-Amz-Signature or \
     AWSAccessKeyId"
        .to_owned()
}

/// The region and the service that the tool signed `request` for, as its launcher says.
fn scope(request: Request<'_>) -> Result<(&str, &str), String> {
    let region = header(request, SCOPE_REGION)?;
    let service = header(request, SCOPE_SERVICE)?;
    region.zip(service).ok_or_else(|| {
        "the call does not say which region and service the tool signed it for".to_owned()
    })
}

/// Refuse a call that the tool signed for another region or service than its host is for.
fn check_scope(
    request: Request<'_>,
    host: &str,
    service: &Service,
    region: &str,
) -> Result<(), String> {
    let (said_region, said_service) = scope(request)?;
    if said_region == region && said_service == service.signing_name {
        return Ok(());
    }
    Err(format!(
        "the tool signed this call for {} in {}, but {host} is {} in {region}",
        shown(said_service),
        shown(said_region),
        service.signing_name
    ))
}

/// `text` of the tool, if it is no longer than a name and has nothing that misleads a reader.
fn shown(text: &str) -> &str {
    let misleads = |c: char| c.is_whitespace() || c.is_control() || is_hidden_char(c);
    if (1..=64).contains(&text.len()) && !text.chars().any(misleads) {
        text
    } else {
        "something else"
    }
}

/// Whether `listed`, which has `service:Operation` in each entry, has this one.
///
/// An entry names a service by its endpoint prefix. It can name it as IAM does if no service has
/// that name as its prefix, or if the prefix has a dot, which no entry can have: `cloudwatch` for
/// `monitoring`, and `ecr` for `api.ecr`.
fn is_listed(listed: &[String], service: &Service, operation: &str) -> bool {
    listed.iter().any(|entry| {
        entry.split_once(':').is_some_and(|(name, listed)| {
            let by_iam = || service.prefix.contains('.') || catalog::service(name).is_none();
            listed == operation && (name == service.prefix || (name == service.iam && by_iam()))
        })
    })
}

/// Whether AWS takes without a credential every operation that `entry` of `whole_role` lists.
pub(crate) fn is_listed_unsigned(entry: &str) -> bool {
    let Some((_, operation)) = entry.split_once(':') else {
        return false;
    };
    let listed = [entry.to_owned()];
    // One name of IAM can be that of several services, of which not all have the operation.
    let mut services = catalog::services()
        .iter()
        .filter(|service| is_listed(&listed, service, operation))
        .filter(|service| !catalog::operations(service, operation).is_empty())
        .peekable();
    services.peek().is_some()
        && services.all(|service| {
            let danger = danger::of(service.prefix, operation, true);
            danger.iter().any(|w| w.group == Group::Unsigned)
        })
}

/// The narrowing to `actions`, which a known operation needs.
///
/// # Errors
/// If one of them is no action. The call is not sent with the whole role then.
fn narrowed(actions: &[catalog::Action]) -> Result<Narrowing, String> {
    if actions.is_empty() {
        return Ok(Narrowing::WholeRole(Whole::NoActions));
    }
    let narrowed = Narrowed::new(actions.iter().map(|action| action.name).collect())?;
    Ok(narrowed.map_or(Narrowing::WholeRole(Whole::TooLarge), Narrowing::Actions))
}

/// What the fuzz target checks of a call: its authority, and its session policy if it has one.
#[cfg(feature = "fuzzing")]
pub(crate) fn fuzz_classify(request: Request<'_>) -> Option<(String, Option<String>)> {
    let limits = Limits {
        name: &"build".parse().ok()?,
        role: &"arn:aws:iam::123456789012:role/warden-build".parse().ok()?,
        regions: &["eu-west-1".to_owned()],
        whole_role: &["cloudformation:CreateStack".to_owned()],
    };
    let found = within(request, limits).ok()?;
    let policy = policy(&found.narrowing).map(|policy| policy.canonical().to_owned());
    Some((found.authority.to_string(), policy))
}
