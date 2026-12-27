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
use crate::setup_github::shell_quote;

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
/// `here`, and the namespace and the region that a call without them has. A repository that it
/// names can be in any case, as on the command line.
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
    if let Some(Value::String(repository)) = access.get_mut("repository") {
        repository.make_ascii_lowercase();
    }
    access
        .entry("provider")
        .or_insert_with(|| json!({"nomad": {"namespace": NAMESPACE, "region": REGION}}));
    Ok(())
}

/// The name of the action of `wanted`, unless it is one that a command cannot name.
fn name(wanted: &OperationPermission) -> Option<&str> {
    wanted.action.get("nomad")?.as_str()
}

/// `wanted` in a few words.
pub(super) fn describe(wanted: &OperationPermission) -> String {
    let (kind, place) = match &wanted.provider {
        Provider::Nomad { namespace, region } => {
            ("nomad", format!("namespace {namespace}, region {region}"))
        }
        Provider::Tailscale { tailnet } => ("tailscale", format!("tailnet {tailnet}")),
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

/// All of `wanted`, as the arguments that ask for it again, for a shell. In words if no command
/// can ask for it.
pub(crate) fn command(wanted: &OperationPermission) -> String {
    let (project, repository) = (&wanted.project, &wanted.repository);
    let (Some(name), Provider::Nomad { namespace, region }) = (name(wanted), &wanted.provider)
    else {
        let what = describe(wanted);
        return format!("{what}, project {project}, repository {repository}");
    };
    let resource = wanted
        .resource
        .as_deref()
        .map(|name| format!(" {}", word(name)));
    let logs = if wanted.logs { " --logs" } else { "" };
    format!(
        "nomad {}{} --target {} --project {project} --repository {repository} --namespace {} \
         --region {}{logs}",
        word(name),
        resource.unwrap_or_default(),
        wanted.target,
        word(namespace),
        word(region)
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
mod tests {
    use std::process::Command;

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

    /// What `line` asks for, once a shell has read it.
    fn asked(line: &str, here: impl FnOnce() -> Result<Launches>) -> Result<OperationPermission> {
        let script = format!("printf '%s\\n' {line}");
        let read = Command::new("sh").args(["-c", &script]).output().unwrap();
        let read = String::from_utf8(read.stdout).unwrap();
        let words = Words::try_parse_from(read.lines()).unwrap();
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
    fn a_permission_for_a_tailnet_is_said_in_words() {
        let mut wanted = asked("nomad list_jobs", here).unwrap();
        wanted.provider = Provider::Tailscale {
            tailnet: "example.ts.net".to_owned(),
        };
        let unknown = json!({"unclassified": {"method": "GET", "path": "/api/v2/x"}});
        for (action, resource, said) in [
            (
                json!("read_device"),
                Some("n1CNTRL"),
                "tailscale read_device n1CNTRL on cluster, tailnet example.ts.net",
            ),
            (
                unknown,
                None,
                "tailscale calls that warden does not know, GET /api/v2/x, on cluster, tailnet \
                 example.ts.net",
            ),
        ] {
            wanted.action = json!({"tailscale": action});
            wanted.resource = resource.map(str::to_owned);
            assert_eq!(describe(&wanted), said);
            assert!(command(&wanted).starts_with(&format!("{said}, project ")));
        }
    }

    #[test]
    fn a_wrong_place_is_named() {
        for (flag, named) in [("--region", "region"), ("--namespace", "namespace")] {
            let wanted = asked(&format!("nomad list_jobs {flag} 'a b'"), here).unwrap();
            let refused = wanted.check_new().unwrap_err().to_string();
            assert!(refused.contains(&format!("the {named} must")), "{refused}");
        }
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
