//! What the permissions for calls of `warden launch` share, whatever provider the calls go to:
//! where a launch comes from and goes to, and the words for one that was asked for.

use anyhow::Result;
use serde::Deserialize as _;
use serde_json::{Map, Value, json};
use warden_broker_proto::aws::AskedCalls;
use warden_broker_proto::offers::Offers;
use warden_broker_proto::operation::Provider;
use warden_broker_proto::permissions::OperationPermission;
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{Id, TargetName};

use super::{aws, nomad, tailscale, usage};
use crate::setup_github::shell_quote;

/// What this checkout is enrolled to launch.
#[derive(Debug, Clone)]
pub(crate) struct Launches {
    /// Where one goes that names no target.
    pub(crate) target: TargetName,
    /// Where one can go that names it.
    pub(crate) others: Vec<TargetName>,
    pub(crate) project: Id,
    pub(crate) repository: RepoName,
}

impl Launches {
    /// Those of the current directory.
    ///
    /// # Errors
    /// A usage error if it is not the checkout of an enrolled launcher.
    #[cfg(target_os = "macos")]
    pub(crate) fn here() -> Result<Self> {
        crate::launch::enrolled().map_err(|e| {
            usage(&format!(
                "this directory is not a checkout enrolled for `warden launch` ({e:#}). Go to \
                 the root of the one that is, or name the target, the project and the repository: \
                 --target, --project and --repository, or those fields in a file"
            ))
        })
    }

    /// `warden launch` runs on macOS only, so there are none here.
    ///
    /// # Errors
    /// Always a usage error, which says what to name instead.
    #[cfg(not(target_os = "macos"))]
    pub(crate) fn here() -> Result<Self> {
        Err(usage(
            &"`warden launch` runs on macOS only, so nothing here says where its calls go. Name \
              the target, the project and the repository of the launches on the Mac: --target, \
              --project and --repository, or those fields in a file",
        ))
    }

    /// Whether a launch can go to `target`.
    pub(super) fn go_to(&self, target: &TargetName) -> bool {
        self.target == *target || self.others.contains(target)
    }
}

/// The broker knows the repository of a launch in lower case.
pub(super) fn lower_case(repository: &RepoName) -> Result<RepoName> {
    RepoName::try_from(repository.as_str().to_ascii_lowercase()).map_err(|e| usage(&e))
}

/// Fill in what a file leaves out of `access`, a permission for calls: where they come from and
/// go to, from `here`, and what the provider of its action has for a call that does not say more.
/// A repository that it names can be in any case, as on the command line.
///
/// # Errors
/// Those of `here` and of `offers`, each asked only if it is needed, and a usage error if they
/// do not say which tailnet or AWS target the calls go to.
pub(super) async fn fill_in<'a>(
    access: &mut Map<String, Value>,
    here: impl FnOnce() -> Result<Launches>,
    offers: impl AsyncFnOnce() -> Result<&'a Offers>,
) -> Result<()> {
    let here = if ["target", "project", "repository"]
        .iter()
        .all(|field| access.contains_key(*field))
    {
        None
    } else {
        Some(here()?)
    };
    let has_place = access.contains_key("target") && access.contains_key("provider");
    let is_for = |provider: &str| {
        let action = access.get("action");
        action.is_some_and(|action| action.get(provider).is_some())
    };
    let (is_tailscale, is_aws) = (is_for("tailscale"), is_for("aws"));
    if is_aws {
        if !access.contains_key("target") {
            return Err(usage(
                &"a permission for calls to AWS has to name its target",
            ));
        }
        access
            .entry("provider")
            .or_insert_with(|| json!(aws::provider(None)));
    } else if !has_place && is_tailscale {
        let named = access.get("target").map(|name| {
            let name = name.as_str().unwrap_or_default().to_owned();
            TargetName::try_from(name).map_err(|e| usage(&e))
        });
        let named = named.transpose()?;
        let tailnet = tailscale::choose(named.as_ref(), here.as_ref(), offers().await?)?;
        access.entry("target").or_insert(json!(tailnet.name));
        access
            .entry("provider")
            .or_insert_with(|| json!({"tailscale": {"tailnet": tailnet.tailnet}}));
    }
    if let Some(here) = here {
        let repository = lower_case(&here.repository)?;
        for (field, value) in [
            ("target", json!(here.target)),
            ("project", json!(here.project)),
            ("repository", json!(repository)),
        ] {
            access.entry(field).or_insert(value);
        }
    }
    if let Some(Value::String(repository)) = access.get_mut("repository") {
        repository.make_ascii_lowercase();
    }
    access.entry("provider").or_insert_with(nomad::provider);
    Ok(())
}

/// The name that the actions of `provider` are under, which is also that of its command.
const fn kind(provider: &Provider) -> &'static str {
    match provider {
        Provider::Aws { .. } => "aws",
        Provider::Nomad { .. } => "nomad",
        Provider::Tailscale { .. } => "tailscale",
        Provider::Cloudflare { .. } => "cloudflare",
    }
}

/// `wanted` in a few words.
pub(super) fn describe(wanted: &OperationPermission) -> String {
    let kind = kind(&wanted.provider);
    let place = match &wanted.provider {
        Provider::Nomad { namespace, region } => format!("namespace {namespace}, region {region}"),
        // What an agent leaves out, the broker has from the target.
        Provider::Aws {
            account,
            role,
            region,
        } => {
            let region = if region.is_empty() {
                "in the first region of the target".to_owned()
            } else {
                format!("region {region}")
            };
            if account.is_empty() {
                region
            } else {
                format!("AWS account {account}, role {role}, {region}")
            }
        }
        Provider::Tailscale { tailnet } => format!("tailnet {tailnet}"),
        Provider::Cloudflare { account } => format!("Cloudflare account {account}"),
    };
    let name = wanted.action.get(kind).and_then(Value::as_str);
    let mut call = name.map_or_else(|| unknown(wanted, kind), |name| format!("{kind} {name}"));
    if let Some(resource) = &wanted.resource {
        call.push(' ');
        call.push_str(resource);
    }
    if wanted.logs {
        call.push_str(" with the log of a task");
    }
    format!("{call} on {}, {place}", wanted.target)
}

/// Calls to the provider `kind` whose action has no name, by the method and the path that a file
/// gives for them.
fn unknown(wanted: &OperationPermission, kind: &str) -> String {
    if let Some([method, path, group]) = cloudflare_call(wanted) {
        return format!("cloudflare {method} {path} with {group}");
    }
    if let Some(call) = aws_call(wanted) {
        let at = call.endpoint.map(|endpoint| format!(" at {endpoint}"));
        let at = at.unwrap_or_default();
        return format!("aws {}:{}{at}", call.service, call.operation);
    }
    let given = |field: &str| {
        let action = wanted.action.get(kind)?.get("unclassified")?;
        action.get(field)?.as_str()
    };
    match (given("method"), given("path")) {
        (Some(method), Some(path)) => {
            format!("{kind} calls that warden does not know, {method} {path},")
        }
        _ => format!("{kind} calls that warden does not know"),
    }
}

fn cloudflare_call(wanted: &OperationPermission) -> Option<[&str; 3]> {
    let call = wanted.action.get("cloudflare")?;
    Some([
        call.get("method")?.as_str()?,
        call.get("path")?.as_str()?,
        call.get("group")?.as_str()?,
    ])
}

fn aws_call(wanted: &OperationPermission) -> Option<AskedCalls> {
    AskedCalls::deserialize(wanted.action.get("aws")?).ok()
}

/// All of `wanted`, as the arguments that ask for it again, for a shell. In words if no command
/// can ask for it.
pub(crate) fn command(wanted: &OperationPermission) -> String {
    let (project, repository) = (&wanted.project, &wanted.repository);
    if let Provider::Aws { region, .. } = &wanted.provider
        && let Some(call) = aws_call(wanted)
    {
        let endpoint = call.endpoint.as_deref().map(word);
        let endpoint = endpoint.map(|endpoint| format!(" --endpoint {endpoint}"));
        let region = (!region.is_empty()).then(|| format!(" --region {}", word(region)));
        return format!(
            "aws {} {}{}{} --project {project} --repository {repository}",
            wanted.target,
            word(&format!("{}:{}", call.service, call.operation)),
            region.unwrap_or_default(),
            endpoint.unwrap_or_default(),
        );
    }
    if let Provider::Cloudflare { account } = &wanted.provider
        && let Some([method, path, group]) = cloudflare_call(wanted)
    {
        return format!(
            "cloudflare {} {} --target {} --account {} --group {}",
            word(method),
            word(path),
            wanted.target,
            word(account),
            word(group)
        );
    }
    let kind = kind(&wanted.provider);
    let name = wanted.action.get(kind).and_then(Value::as_str);
    // Only a file can ask for the log of a task elsewhere, which the broker then refuses.
    let place = match &wanted.provider {
        Provider::Nomad { namespace, region } => {
            let logs = if wanted.logs { " --logs" } else { "" };
            let (namespace, region) = (word(namespace), word(region));
            Some(format!(" --namespace {namespace} --region {region}{logs}"))
        }
        // No command asks for one of AWS that has no operation.
        Provider::Aws { .. } => None,
        Provider::Tailscale { .. } | Provider::Cloudflare { .. } => {
            (!wanted.logs).then(String::new)
        }
    };
    let (Some(name), Some(place)) = (name, place) else {
        let what = describe(wanted);
        return format!("{what}, project {project}, repository {repository}");
    };
    let resource = wanted
        .resource
        .as_deref()
        .map(|name| format!(" {}", word(name)));
    format!(
        "{kind} {}{} --target {} --project {project} --repository {repository}{place}",
        word(name),
        resource.unwrap_or_default(),
        wanted.target,
    )
}

/// `value` as one word for a shell, in quotes only if it needs them.
fn word(value: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"-_./:@".contains(&b);
    if !value.is_empty() && value.bytes().all(plain) {
        value.to_owned()
    } else {
        shell_quote(value)
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::process::Command;

    use super::*;

    /// A checkout enrolled for a cluster, and for `tailnet-01` too.
    pub(in crate::needs) fn here() -> Result<Launches> {
        Ok(Launches {
            target: "cluster".parse()?,
            others: vec!["tailnet-01".parse()?],
            project: "3".repeat(32).parse()?,
            repository: RepoName::try_from("Example/Service".to_owned())?,
        })
    }

    /// The words of `line`, once a shell has read it.
    pub(in crate::needs) fn words(line: &str) -> Vec<String> {
        let script = format!("printf '%s\\n' {line}");
        let read = Command::new("sh").args(["-c", &script]).output().unwrap();
        let read = String::from_utf8(read.stdout).unwrap();
        read.lines().map(str::to_owned).collect()
    }

    /// There is no checkout to go to.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn without_launches_only_the_flags_can_say_where_the_calls_go() {
        let refused = Launches::here().unwrap_err().to_string();
        assert!(refused.contains("runs on macOS only"), "{refused}");
        assert!(refused.contains("--repository"), "{refused}");
        assert!(!refused.contains("Go to"), "{refused}");
    }
}
