//! The calls to Nomad that `warden launch` will make, named before it makes one. Where they
//! come from and go to is what this checkout is enrolled for, unless the agent says another.

use anyhow::Result;
use clap::Args;
use serde_json::{Value, json};
use warden_broker_proto::operation::Provider;
use warden_broker_proto::permissions::OperationPermission;
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{Access, Id, TargetName, Window};

use super::calls::{Launches, lower_case};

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

/// The provider, as a file has it, of a call that names neither a namespace nor a region.
pub(super) fn provider() -> Value {
    json!({"nomad": {"namespace": NAMESPACE, "region": REGION}})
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

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;
    use crate::EXIT_USAGE;
    use crate::Exit;
    use crate::needs::calls::tests::{here, words};
    use crate::needs::calls::{command, describe};
    use crate::needs::usage;

    #[derive(Debug, clap::Parser)]
    struct Words {
        #[command(flatten)]
        need: NomadNeed,
    }

    /// What `line` asks for, once a shell has read it.
    fn asked(line: &str, here: impl FnOnce() -> Result<Launches>) -> Result<OperationPermission> {
        let words = Words::try_parse_from(words(line)).unwrap();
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

    #[test]
    fn a_shell_reads_the_command_as_it_was_meant() {
        for (action, resource, namespace) in [
            ("read_variable", Some("app/$(id);it's`id`"), "default"),
            ("list_jobs", None, "*"),
        ] {
            let mut wanted = asked("nomad list_jobs", here).unwrap();
            wanted.action = json!({"nomad": action});
            wanted.resource = resource.map(str::to_owned);
            wanted.provider = Provider::Nomad {
                namespace: namespace.to_owned(),
                region: REGION.to_owned(),
            };
            assert_eq!(asked(&command(&wanted), here).unwrap(), wanted);
        }
    }

    /// Only a file can name such an action, so there is no command for it.
    #[test]
    fn an_action_that_warden_does_not_know_is_said_in_words() {
        let mut wanted = asked("nomad list_jobs", here).unwrap();
        wanted.action =
            json!({"nomad": {"unclassified": {"method": "PUT", "path": "/v1/x;id$(id)"}}});
        assert_eq!(
            command(&wanted),
            "nomad calls that warden does not know, PUT /v1/x;id$(id), on cluster, namespace \
             default, region global, project 33333333333333333333333333333333, repository \
             example/service"
        );
        assert_eq!(
            describe(&wanted),
            "nomad calls that warden does not know, PUT /v1/x;id$(id), on cluster, namespace \
             default, region global"
        );
    }

    #[test]
    fn a_wrong_place_is_named() {
        for (flag, named) in [("--region", "region"), ("--namespace", "namespace")] {
            let wanted = asked(&format!("nomad list_jobs {flag} 'a b'"), here).unwrap();
            let refused = wanted.check_new().unwrap_err().to_string();
            assert!(refused.contains(&format!("the {named} must")), "{refused}");
        }
    }
}
