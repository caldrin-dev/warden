//! The calls to Nomad that `warden launch` will make, named before it makes one. Where they
//! come from and go to is what this checkout is enrolled for, unless the agent says another.

use anyhow::Result;
use clap::Args;
use serde_json::{Map, Value, json};
use warden_broker_proto::operation::Provider;
use warden_broker_proto::permissions::OperationPermission;
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{Access, Id, TargetName, Window};

use super::usage;

/// The namespace and the region of a call that names none.
const NAMESPACE: &str = "default";
const REGION: &str = "global";

/// Calls to Nomad through `warden launch`.
#[derive(Debug, Args)]
pub(crate) struct NomadNeed {
    /// What the calls do, such as `deploy_job`, `read_job` or `read_logs`. The answer to a name
    /// that warden does not know lists those that it does.
    pub action: String,
    /// What the action is done to, for an action that names it: a job, a node by its full ID or
    /// a variable by its path.
    pub resource: Option<String>,
    /// Target the calls go to (default: that of the launches of this checkout).
    #[arg(long)]
    pub target: Option<TargetName>,
    /// Project ID of the launches (default: that of the launches of this checkout).
    #[arg(long)]
    pub project: Option<Id>,
    /// Repository of the launches, `owner/name` (default: that of the launches of this
    /// checkout).
    #[arg(long)]
    pub repository: Option<RepoName>,
    /// Namespace that the calls name; `*` is for a list in all of them.
    #[arg(long, default_value = NAMESPACE)]
    pub namespace: String,
    /// Region that the calls name.
    #[arg(long, default_value = REGION)]
    pub region: String,
    /// With `deploy_job`: also for deployments that return the log of a task.
    #[arg(long)]
    pub logs: bool,
    /// Requested duration, 1m to 365d (for example 2h30m).
    #[arg(long = "for", default_value = "8h")]
    pub window: Window,
}

/// What this checkout is enrolled to launch.
#[derive(Debug, Clone)]
pub(crate) struct Launches {
    pub(crate) target: TargetName,
    pub(crate) project: Id,
    pub(crate) repository: RepoName,
}

impl Launches {
    /// Those of the current directory.
    ///
    /// # Errors
    /// A usage error if it is not the checkout of an enrolled launcher.
    pub(crate) fn here() -> Result<Self> {
        #[cfg(target_os = "macos")]
        let found = crate::launch::enrolled();
        #[cfg(not(target_os = "macos"))]
        let found: Result<Self> = Err(anyhow::anyhow!("`warden launch` runs on macOS only"));
        found.map_err(|e| {
            usage(&format!(
                "this directory is not a checkout enrolled for `warden launch` ({e:#}). Go to \
                 the root of the one that is, or name the target, the project and the repository"
            ))
        })
    }
}

impl NomadNeed {
    /// # Errors
    /// A usage error if it does not say where the calls go and `here`, asked only then, fails.
    pub(crate) fn asked(self, here: impl FnOnce() -> Result<Launches>) -> Result<(Access, Window)> {
        let (target, project, repository) = match (self.target, self.project, self.repository) {
            (Some(target), Some(project), Some(repository)) => (target, project, repository),
            (target, project, repository) => {
                let here = here()?;
                (
                    target.unwrap_or(here.target),
                    project.unwrap_or(here.project),
                    repository.unwrap_or(here.repository),
                )
            }
        };
        let access = Access::Permission(Box::new(OperationPermission {
            target,
            project,
            repository: lower_case(&repository)?,
            provider: Provider::Nomad {
                namespace: self.namespace,
                region: self.region,
            },
            action: json!({"nomad": self.action}),
            resource: self.resource,
            logs: self.logs,
        }));
        Ok((access, self.window))
    }
}

/// The broker knows the repository of a launch in lower case.
fn lower_case(repository: &RepoName) -> Result<RepoName> {
    RepoName::try_from(repository.as_str().to_ascii_lowercase()).map_err(|e| usage(&e))
}

/// Fill in what a file leaves out of `access`, a permission for calls: where they go, from
/// `here`, and the namespace and the region that a call without them has.
///
/// # Errors
/// Those of `here`, asked only if it is needed.
pub(super) fn fill_in(
    access: &mut Map<String, Value>,
    here: impl FnOnce() -> Result<Launches>,
) -> Result<()> {
    if ["target", "project", "repository"]
        .iter()
        .any(|field| !access.contains_key(*field))
    {
        let here = here()?;
        let repository = lower_case(&here.repository)?;
        for (field, value) in [
            ("target", json!(here.target)),
            ("project", json!(here.project)),
            ("repository", json!(repository)),
        ] {
            access.entry(field).or_insert(value);
        }
    }
    access
        .entry("provider")
        .or_insert_with(|| json!({"nomad": {"namespace": NAMESPACE, "region": REGION}}));
    Ok(())
}

/// The action and what it is done to, as in the command.
fn call(wanted: &OperationPermission) -> String {
    let action = &wanted.action;
    let name = action.get("nomad").and_then(Value::as_str);
    let mut call = name.map_or_else(|| format!("nomad {action}"), |name| format!("nomad {name}"));
    if let Some(resource) = &wanted.resource {
        call.push(' ');
        call.push_str(resource);
    }
    call
}

/// `wanted` in a few words.
pub(super) fn describe(wanted: &OperationPermission) -> String {
    let Provider::Nomad { namespace, region } = &wanted.provider;
    let logs = if wanted.logs {
        " with the log of a task"
    } else {
        ""
    };
    format!(
        "{}{logs} on {}, namespace {namespace}, region {region}",
        call(wanted),
        wanted.target
    )
}

/// All of `wanted`, as the arguments that ask for it again.
pub(crate) fn command(wanted: &OperationPermission) -> String {
    let Provider::Nomad { namespace, region } = &wanted.provider;
    let logs = if wanted.logs { " --logs" } else { "" };
    format!(
        "{} --target {} --project {} --repository {} --namespace {namespace} --region \
         {region}{logs}",
        call(wanted),
        wanted.target,
        wanted.project,
        wanted.repository
    )
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;
    use crate::EXIT_USAGE;
    use crate::Exit;

    #[derive(Debug, clap::Parser)]
    struct Words {
        #[command(flatten)]
        need: NomadNeed,
    }

    fn here() -> Result<Launches> {
        Ok(Launches {
            target: "cluster".parse()?,
            project: "3".repeat(32).parse()?,
            repository: RepoName::try_from("Example/Service".to_owned())?,
        })
    }

    fn asked(line: &str, here: impl FnOnce() -> Result<Launches>) -> Result<OperationPermission> {
        let words = Words::try_parse_from(line.split_whitespace()).unwrap();
        let (access, _) = words.need.asked(here)?;
        let Access::Permission(permission) = access else {
            panic!("{access:?}")
        };
        Ok(*permission)
    }

    #[test]
    fn what_is_left_out_is_that_of_the_checkout() {
        let short = asked("nomad deploy_job web", here).unwrap();
        assert_eq!(short.check_new(), Ok(()));
        assert_eq!(short.repository.as_str(), "example/service");
        let nowhere = || Err(usage(&"not here"));
        let full = asked(&command(&short), nowhere).unwrap();
        assert_eq!(full, short);
        let refused = asked("nomad deploy_job web --target cluster", nowhere).unwrap_err();
        assert_eq!(refused.downcast_ref::<Exit>().unwrap().code, EXIT_USAGE);
    }

    /// `warden status` prints it so that the request can be made again.
    #[test]
    fn the_command_of_a_permission_asks_for_the_same() {
        let line = "nomad deploy_job web --target other --namespace build --region west --logs";
        let wanted = asked(line, here).unwrap();
        assert_eq!(wanted.target.to_string(), "other");
        assert_eq!(asked(&command(&wanted), here).unwrap(), wanted);
        assert_eq!(
            describe(&wanted),
            "nomad deploy_job web with the log of a task on other, namespace build, region west"
        );
    }
}
