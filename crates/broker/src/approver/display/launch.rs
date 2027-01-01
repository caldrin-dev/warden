//! What an approver device shows of a call through `warden launch`, and of a permission for such
//! calls that is asked for ahead.

use std::fmt::Write as _;

use warden_broker_proto::AgentName;
use warden_broker_proto::operation::{OperationAccess, Provider};
use warden_broker_proto::permissions::OperationPermission;

use super::{Lines, NAMED_BELOW, NeedsPasskey, plain};
use crate::api::launch::Review;
use crate::approval::pages::utc_parts;
use crate::approval::words;
use crate::launcher::words::{FROM_LAUNCHER, rule_lets, rule_where};
use crate::operation::permission::{Action, Place, Reach, Severity};
use crate::requests::automatic::{OperationScope, PermissionTerms, Rule, RuleScope, RuleTarget};

/// That the access `does` this, and what `action` can do in `place`, the worst first. That includes
/// the log that a deployment returns too if `logs`.
fn can(lines: &mut Lines, does: &str, (action, place): (&Action, &Place), logs: bool) {
    let warnings = action.warnings(place);
    let mut rest = warnings.iter().map(|warning| {
        let label = match warning.severity {
            Severity::Danger | Severity::Change => "warning",
            Severity::Note => "detail",
        };
        (label, warning.text.as_ref())
    });
    let Some((label, first)) = rest.next() else {
        return lines.can(does, None);
    };
    lines.say("can", does);
    if logs {
        lines.say(label, format!("{first} {}", words::LOG_DANGER));
    } else {
        lines.say(label, first);
    }
    for (label, text) in rest {
        lines.say(label, text);
    }
}

/// What else there is to know of `action` in `place` on `resource`. None of it is the agent's text.
fn more(lines: &mut Lines, (action, place): (&Action, &Place), resource: Option<&str>) {
    if action.warnings(place).is_empty()
        && let Some(note) = action.note()
    {
        lines.say("detail", note);
    }
    if let Some(more) = action.more(place, resource) {
        lines.say("detail", more);
    }
}

/// The namespace and the region that a call names, unless it is not held to them at all, or its
/// tailnet.
fn place(provider: &Provider, action: &Action) -> String {
    if let Action::Aws(call) = action {
        return call.placed(&action.place(provider));
    }
    let reach = action.reach();
    let (namespace, region) = match provider {
        Provider::Nomad { namespace, region } => (namespace.as_str(), region),
        Provider::Aws { account, .. } => return format!("AWS account {account}"),
        Provider::Tailscale { tailnet } => return format!("tailnet {tailnet}"),
        Provider::Cloudflare { account } => return format!("Cloudflare account {account}"),
    };
    let namespace = match namespace {
        "*" => "all namespaces".to_owned(),
        name => format!("namespace {name}"),
    };
    match reach {
        Reach::Cluster => format!("region {region}"),
        Reach::EveryRegion => format!("{namespace} · every region"),
        _ => format!("{namespace} · region {region}"),
    }
}

/// Everything that the one `call` sends is in the lines, in `review`'s escaped form.
pub(super) fn call(lines: &mut Lines, call: &OperationAccess, review: &Review) {
    let action = &review.permission.action;
    let reach = action.reach();
    let log = review.deployment_log();
    let shown = place(&call.provider, action);
    let access = format!("{} · {shown} · repo {}", call.kind(), call.repository);
    lines.say("access", access);
    let job = review.job.as_deref();
    let (does, named) = action.does(job);
    let does = match (action, named) {
        // Warden's own name for it, from the catalog.
        (Action::Aws(call), Some(name)) if call.is_known() => format!("{does} {name}"),
        (Action::Aws(_), _) => format!("{does} an operation {NAMED_BELOW}"),
        (_, Some(_)) => format!("{does} {NAMED_BELOW}"),
        (_, None) => does.to_owned(),
    };
    let at = (action, &action.place(&call.provider));
    can(lines, &does, at, log.is_some());
    if review.device_wide() {
        lines.say("warning", words::DEVICE_WIDE.join(". "));
    }
    if let Some(said) = words::unchecked(reach) {
        lines.say("detail", said);
    }
    more(lines, at, None);
    if review.deployment() {
        lines.say("then", words::REGISTRATION);
    }
    lines.say("the agent gets back", &review.disclosure);
    if let Some(log) = log {
        let extent = words::LOG_EXTENT;
        let said = format!("Also one log of a task {NAMED_BELOW}{extent}");
        lines.say("the agent gets back", said);
        lines.quote("log", format!("{} of {}", log.stream, log.task));
    }
    lines.say("detail", format!("Sent to {}", review.origin()));
    lines.say("detail", format!("Project {}", review.op.scope().project));
    if let Some(job) = job {
        lines.quote("job", job);
    }
    if let Some(name) = unknown_operation(action) {
        lines.quote("operation", name);
    }
    lines.quote("call", &review.line);
    // Warden's words, around what the call says. For AWS they are those of `more`.
    if !review.effects.is_empty() && reach != Reach::Role {
        lines.quote("effects", &review.effects);
    }
    // A line feed in a header or a body is escaped there, so each of these is one part of it.
    for part in review.details.lines().filter(|part| !part.is_empty()) {
        lines.quote_escaped("sends", sent(part));
    }
}

/// The operation of AWS that `action` names, if warden does not know it: the name is the agent's.
fn unknown_operation(action: &Action) -> Option<String> {
    match action {
        Action::Aws(call) if !call.is_known() => Some(call.name()),
        _ => None,
    }
}

/// A `part` of what a call sends, `name: value`. Without a value it is `name:`, as the space would
/// come out as an escape that the agent did not write.
pub(super) fn sent(part: &str) -> &str {
    match part.split_once(": ") {
        Some((_, "")) => part.trim_end_matches(' '),
        _ => part,
    }
}

/// Longest name of the agent's in the words of a rule, in characters. It is the longest name of a
/// job.
const NAME_LIMIT: usize = 128;

/// Stands in the words of a rule for the name of the agent's that comes after them.
const NAMED_AT_THE_END: &str = "(named at the end)";

/// The `name` that an agent or a launcher chose, in quotes that it cannot close.
fn quoted(name: &str) -> String {
    let short: String = name.chars().take(NAME_LIMIT).collect();
    let shown = plain(&short).replace('"', "\\u{22}");
    let cut = if short.len() < name.len() { "…" } else { "" };
    format!("\"{shown}{cut}\"")
}

/// What the saved rule of `scope` lets its agent do, and until when, on one line for a
/// notification. The page of the rules has all of it.
pub(crate) fn rule_in_words(scope: &RuleScope) -> String {
    let agent = &scope.agent;
    let (mut said, named) = match &scope.target {
        RuleTarget::Operation(operation) => {
            let permission = &operation.permission;
            let call = permission.action.unclassified();
            let call = call.map(|(method, path)| format!("{method} {path}"));
            let named = permission.resource.clone().or(call);
            let named = named.or_else(|| unknown_operation(&permission.action));
            let can = allows(agent, operation, NAMED_AT_THE_END);
            let account = match &permission.action {
                // The account does not limit it either.
                Action::Aws(call) if call.is_unsigned() => ",".to_owned(),
                Action::Aws(_) => format!(" in {}", operation.place.account()),
                Action::Nomad(_) | Action::Tailscale(_) | Action::Cloudflare { .. } => {
                    String::new()
                }
            };
            (format!("{can}{account} on {}", operation.target), named)
        }
        RuleTarget::Call(call) => (rule_lets(agent, call), None),
        RuleTarget::Releases(scope) => {
            let releases = match scope.count.get() {
                1 => "1 release".to_owned(),
                count => format!("{count} releases"),
            };
            let said = format!("{agent} can make {releases} of {}", scope.repository);
            (said, None)
        }
        RuleTarget::Installation { .. } | RuleTarget::Github(_) | RuleTarget::Exact(_) => {
            (format!("{agent} has a new rule"), None)
        }
    };
    match scope.expires_at {
        Some(end) => {
            let (date, time) = utc_parts(end);
            let _ = write!(said, ", until {date} {time}");
        }
        None => said.push_str(", with no end date"),
    }
    // At the end, and marked as the agent's, it cannot read as words of warden's.
    if let Some(name) = named {
        let _ = write!(said, ". Name from the agent: {}", quoted(&name));
    }
    said
}

/// As [`rule_in_words`], for the notice of a new rule. "This" session or project says nothing there,
/// so a rule for the calls of an app also has the line of its card that says where it holds, with
/// the `label` that the launcher gives that.
pub(crate) fn new_rule_in_words(scope: &RuleScope, label: Option<&str>) -> String {
    let said = rule_in_words(scope);
    match &scope.target {
        RuleTarget::Call(call) => {
            let (before, name, after) = rule_where(&call.reach, label);
            let name = name.map(|name| format!(" {} {FROM_LAUNCHER}", quoted(name)));
            format!("{said}. {before}{}{after}.", name.unwrap_or_default())
        }
        RuleTarget::Operation(_)
        | RuleTarget::Installation { .. }
        | RuleTarget::Github(_)
        | RuleTarget::Exact(_)
        | RuleTarget::Releases(_) => said,
    }
}

/// What a rule of `scope` lets its agent do. `named` stands for the names that the agent gave.
fn allows(agent: &AgentName, scope: &OperationScope, named: &str) -> String {
    let action = &scope.permission.action;
    let (before, after) = action.words().rule;
    if let Action::Aws(call) = action {
        let name = if call.is_known() {
            call.name()
        } else {
            named.to_owned()
        };
        let reaches = call.rule_reaches(&scope.place);
        return format!("{agent} can {before} {name} {after}{reaches}");
    }
    let namespace = match scope.place.namespace.as_deref() {
        Some("*") => "every namespace".to_owned(),
        Some(name) => format!("namespace {name}"),
        None => "any namespace".to_owned(),
    };
    let mut said = format!("{agent} can {before}");
    if scope.permission.resource.is_some() || action.unclassified().is_some() {
        said = format!("{said} {named}");
    }
    if !after.is_empty() {
        said = format!("{said} {after}");
    }
    let within = match action.reach() {
        Reach::Namespace | Reach::EveryRegion => format!(" in {namespace}"),
        Reach::ById => format!(" of {namespace}"),
        Reach::ByIdInAnyRegion => format!(" of {namespace} and any region"),
        Reach::Cluster | Reach::Role | Reach::Tailnet | Reach::OfCredential | Reach::Unknown => {
            String::new()
        }
    };
    said.push_str(&within);
    if scope.logs {
        said.push_str(", and read one log of each deployment");
    }
    said
}

/// What may not limit the calls of a rule, although an agent named it.
fn unlimited(reach: Reach) -> Option<&'static str> {
    match reach {
        Reach::ById => Some("Nomad finds it by ID, whatever namespace the call names."),
        Reach::ByIdInAnyRegion => Some(
            "Nomad finds it by ID, whatever namespace the call names. It can also be in another \
             region than the call names.",
        ),
        Reach::OfCredential => Some(words::OTHER_TAILNET),
        Reach::Unknown => Some(
            "The rule is for calls that name this namespace and this region. Warden cannot tell \
             whether that limits them.",
        ),
        Reach::Namespace | Reach::EveryRegion | Reach::Cluster | Reach::Role | Reach::Tailnet => {
            None
        }
    }
}

/// That approving replaces `rule`, which would enable one that was stopped.
fn replaces(rule: &Rule) -> Result<String, NeedsPasskey> {
    if !rule.is_enabled() {
        return Err(NeedsPasskey::StoppedRule);
    }
    Ok(format!(
        "Approving this {}",
        replaces_yours(rule.scope.expires_at)
    ))
}

/// What becomes of a rule that ends at `expires_at` when another one takes its place, after what does
/// that.
pub(crate) fn replaces_yours(expires_at: Option<i64>) -> String {
    let end = expires_at.map_or_else(
        || "no end date".to_owned(),
        |end| {
            let (date, time) = utc_parts(end);
            format!("the end date {date} {time}")
        },
    );
    format!(
        "replaces your rule for the same calls, which has {end}. Calls that it approved and that \
         have not finished end."
    )
}

/// The rule that approving `terms` saves, for calls that nobody made yet.
///
/// # Errors
/// [`NeedsPasskey::StoppedRule`] if it takes the place of a rule that was stopped.
pub(super) fn ahead(
    lines: &mut Lines,
    agent: &AgentName,
    wanted: &OperationPermission,
    terms: &PermissionTerms,
) -> Result<(), NeedsPasskey> {
    let scope = &terms.scope;
    let action = &scope.permission.action;
    let mut access = wanted.kind();
    let mut region = scope.place.region.as_deref();
    if let Action::Aws(call) = action {
        access = format!("{access} · {}", call.placed(&scope.place));
        region = None;
    }
    for (what, name) in [
        ("namespace", unknown_namespace(scope)),
        ("region", region),
        ("tailnet", scope.place.tailnet.as_deref()),
        ("repo", Some(scope.repository.as_str())),
    ] {
        if let Some(name) = name {
            access = format!("{access} · {what} {name}");
        }
    }
    lines.say("access", access);
    let at = (action, &scope.place);
    can(lines, &allows(agent, scope, NAMED_BELOW), at, scope.logs);
    if let Some(rule) = &terms.replaces {
        lines.say("warning", replaces(rule)?);
    }
    if let Some(said) = unlimited(action.reach()) {
        lines.say("detail", said);
    }
    let resource = scope.permission.resource.as_deref();
    more(lines, at, resource);
    if let Action::Aws(call) = action {
        lines.say("detail", call.covers());
    }
    lines.say("detail", words::COVERS_ALL.concat());
    lines.say("detail", format!("Sent to {}", scope.origin));
    lines.say("detail", format!("Project {}", scope.project));
    let revision = scope.policy_revision;
    lines.say("detail", format!("Launcher policy version {revision}"));
    if let Some(name) = resource {
        lines.quote("name", name);
    }
    if let Some((method, path)) = action.unclassified() {
        lines.quote("call", format!("{method} {path}"));
    }
    if let Some(name) = unknown_operation(action) {
        lines.quote("operation", name);
    }
    Ok(())
}

/// The namespace of a rule whose sentence in [`allows`] does not name it.
fn unknown_namespace(scope: &OperationScope) -> Option<&str> {
    let is_unknown = scope.permission.action.reach() == Reach::Unknown;
    scope.place.namespace.as_deref().filter(|_| is_unknown)
}
