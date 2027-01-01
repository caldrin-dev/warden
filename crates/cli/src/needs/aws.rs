//! The calls to AWS that `warden launch` will make, named before it makes one. The agent names them,
//! and the broker alone says what such a call is and what limits it.

use anyhow::Result;
use clap::Args;
use serde_json::json;
use warden_broker_proto::aws::AskedCalls;
use warden_broker_proto::operation::Provider;
use warden_broker_proto::permissions::OperationPermission;
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{Access, Id, TargetName, Window};

use super::calls::{Launches, lower_case};

/// Calls to AWS through `warden launch`.
#[derive(Debug, Args)]
pub(crate) struct AwsNeed {
    /// The AWS target the calls go to, as `warden list` shows it.
    pub target: TargetName,
    /// The operation, such as `ec2:DescribeInstances`: the service as IAM names it, and the
    /// operation as AWS names it. For a call without a name that warden knows, the method, the path
    /// and the names of the fields of its query, such as `lambda:GET /2031-01-01/new?a&b`.
    #[arg(value_name = "SERVICE:OPERATION", value_parser = service_and_operation)]
    pub call: (String, String),
    /// Region that the calls go to (default: the first of the target).
    #[arg(long)]
    pub region: Option<String>,
    /// The start of the host names of the service, if its name means several. The broker then says
    /// which there are.
    #[arg(long)]
    pub endpoint: Option<String>,
    /// Project ID of the launches (default: that of the launches of this checkout).
    #[arg(long)]
    pub project: Option<Id>,
    /// Repository of the launches, `owner/name` (default: that of the launches of this
    /// checkout).
    #[arg(long)]
    pub repository: Option<RepoName>,
    /// Requested duration, 1m to 365d (for example 2h30m).
    #[arg(long = "for", default_value = "8h")]
    pub window: Window,
}

fn service_and_operation(text: &str) -> Result<(String, String), String> {
    match text.split_once(':') {
        Some((service, operation)) if !service.is_empty() && !operation.is_empty() => {
            Ok((service.to_owned(), operation.to_owned()))
        }
        _ => Err("write it as service:Operation, such as ec2:DescribeInstances".to_owned()),
    }
}

impl AwsNeed {
    /// Only the broker knows the role of the target, which it need not list.
    ///
    /// # Errors
    /// Those of `here`, asked only if the need does not say where the calls come from.
    pub(crate) fn asked(self, here: impl FnOnce() -> Result<Launches>) -> Result<(Access, Window)> {
        let (project, repository) = match (self.project, self.repository) {
            (Some(project), Some(repository)) => (project, repository),
            (project, repository) => {
                let here = here()?;
                (
                    project.unwrap_or(here.project),
                    repository.unwrap_or(here.repository),
                )
            }
        };
        let (service, operation) = self.call;
        let calls = AskedCalls {
            service,
            operation,
            endpoint: self.endpoint,
        };
        let access = Access::Permission(Box::new(OperationPermission {
            target: self.target,
            project,
            repository: lower_case(&repository)?,
            provider: provider(self.region),
            action: json!({ "aws": calls }),
            resource: None,
            logs: false,
        }));
        Ok((access, self.window))
    }
}

/// The role of the target that the need names, in `region` or else the first of the target. The
/// broker fills in what is empty.
pub(super) fn provider(region: Option<String>) -> Provider {
    Provider::Aws {
        account: String::new(),
        role: String::new(),
        region: region.unwrap_or_default(),
    }
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;
    use crate::needs::calls::tests::{here, words};
    use crate::needs::calls::{command, describe};
    use crate::needs::usage;

    #[derive(Debug, clap::Parser)]
    struct Words {
        #[command(flatten)]
        need: AwsNeed,
    }

    fn asked(line: &str, here: impl FnOnce() -> Result<Launches>) -> Result<OperationPermission> {
        let words = Words::try_parse_from(words(line))?;
        let (access, _) = words.need.asked(here)?;
        let Access::Permission(permission) = access else {
            panic!("{access:?}")
        };
        Ok(*permission)
    }

    fn nowhere() -> Result<Launches> {
        Err(usage(&"not here"))
    }

    /// `warden status` prints a request so that it can be made again, whatever its operation.
    #[test]
    fn the_same_calls_can_be_asked_for_again() {
        for (line, said) in [
            (
                "aws build ec2:DescribeInstances",
                "aws ec2:DescribeInstances on build, in the first region of the target",
            ),
            (
                "aws build ses:TagResource --endpoint email --region eu-central-1",
                "aws ses:TagResource at email on build, region eu-central-1",
            ),
            (
                "aws build 'lambda:PUT /2015-03-31/new?acl&b'",
                "aws lambda:PUT /2015-03-31/new?acl&b on build, in the first region of the target",
            ),
        ] {
            let mut wanted = asked(line, here).unwrap();
            assert_eq!(wanted.check_new(), Ok(()));
            assert_eq!(wanted.repository.as_str(), "example/service");
            assert_eq!(describe(&wanted), said);
            let again = command(&wanted);
            assert_eq!(asked(&again, nowhere).unwrap(), wanted, "{again}");

            // As the broker lists it once it was asked.
            wanted.provider = Provider::Aws {
                account: "123456789012".to_owned(),
                role: "warden-build".to_owned(),
                region: "eu-west-1".to_owned(),
            };
            let place = "AWS account 123456789012, role warden-build, region eu-west-1";
            assert!(describe(&wanted).ends_with(place));
            assert!(command(&wanted).contains(" --region eu-west-1 "));
        }
    }

    #[test]
    fn calls_that_are_not_named_are_a_usage_error() {
        for line in ["aws build DescribeInstances", "aws build ec2:", "aws build"] {
            assert!(Words::try_parse_from(words(line)).is_err(), "{line}");
        }
    }
}
