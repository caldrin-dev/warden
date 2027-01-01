//! The calls to AWS that `warden launch` will make, named before it makes one. The agent names them,
//! and the broker alone says what such a call is and what limits it.

use anyhow::Result;
use clap::Args;
use serde_json::json;
use warden_broker_proto::aws::AskedCalls;
use warden_broker_proto::offers::{AwsOffer, OfferPart, Offers};
use warden_broker_proto::operation::Provider;
use warden_broker_proto::permissions::OperationPermission;
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{Access, Id, TargetName, Window};

use super::{
    calls::{Launches, lower_case},
    readable, usage,
};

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
    /// # Errors
    /// Those of `offers`, which the broker makes, and of `here`, asked only if the need does not say
    /// where the calls come from. A usage error if the broker does not offer the target.
    pub(crate) async fn asked(
        self,
        here: impl FnOnce() -> Result<Launches>,
        offers: impl AsyncFnOnce() -> Result<Offers>,
    ) -> Result<(Access, Window)> {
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
        let offers = offers().await?;
        let provider = provider(role(&self.target, &offers)?, self.region);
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
            provider,
            action: json!({ "aws": calls }),
            resource: None,
            logs: false,
        }));
        Ok((access, self.window))
    }
}

/// The role that calls to `offer` have, in `region` or else the first of the target.
pub(super) fn provider(offer: &AwsOffer, region: Option<String>) -> Provider {
    let first = || offer.regions.first().cloned().unwrap_or_default();
    Provider::Aws {
        account: offer.account.clone(),
        role: offer.role.clone(),
        region: region.unwrap_or_else(first),
    }
}

/// The target `named`, of those that the broker offers.
///
/// # Errors
/// A usage error that names them if it is none, and if the broker cannot read them.
pub(super) fn role<'a>(named: &TargetName, offers: &'a Offers) -> Result<&'a AwsOffer> {
    readable(offers, OfferPart::Aws, "AWS targets")?;
    let found = offers.aws.iter().find(|offer| offer.name == *named);
    found.ok_or_else(|| {
        let all: Vec<_> = offers.aws.iter().map(|offer| offer.name.as_str()).collect();
        usage(&if all.is_empty() {
            "the broker offers this agent no AWS target".to_owned()
        } else {
            format!(
                "the target {named} is no AWS target that the broker offers. It offers: {}",
                all.join(", ")
            )
        })
    })
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;
    use crate::needs::calls::tests::{here, words};
    use crate::needs::calls::{command, describe};
    use crate::needs::tests::offers;
    use crate::{EXIT_USAGE, Exit};

    #[derive(Debug, clap::Parser)]
    struct Words {
        #[command(flatten)]
        need: AwsNeed,
    }

    async fn asked(
        line: &str,
        here: impl FnOnce() -> Result<Launches>,
    ) -> Result<OperationPermission> {
        let words = Words::try_parse_from(words(line))?;
        let (access, _) = words.need.asked(here, async || Ok(offers())).await?;
        let Access::Permission(permission) = access else {
            panic!("{access:?}")
        };
        Ok(*permission)
    }

    fn nowhere() -> Result<Launches> {
        Err(usage(&"not here"))
    }

    /// `warden status` prints a request so that it can be made again, whatever its operation.
    #[tokio::test]
    async fn the_same_calls_can_be_asked_for_again() {
        for (line, said) in [
            (
                "aws build ec2:DescribeInstances",
                "aws ec2:DescribeInstances on build, AWS account 123456789012, role warden-build, \
                 region eu-west-1",
            ),
            (
                "aws build ses:TagResource --endpoint email --region eu-central-1",
                "aws ses:TagResource at email on build, AWS account 123456789012, role \
                 warden-build, region eu-central-1",
            ),
            (
                "aws build 'lambda:PUT /2015-03-31/new?acl&b'",
                "aws lambda:PUT /2015-03-31/new?acl&b on build, AWS account 123456789012, role \
                 warden-build, region eu-west-1",
            ),
        ] {
            let wanted = asked(line, here).await.unwrap();
            assert_eq!(wanted.check_new(), Ok(()));
            assert_eq!(wanted.repository.as_str(), "example/service");
            assert_eq!(describe(&wanted), said);
            let again = command(&wanted);
            assert_eq!(asked(&again, nowhere).await.unwrap(), wanted, "{again}");
        }
    }

    #[tokio::test]
    async fn calls_that_are_not_named_are_a_usage_error() {
        for line in ["aws build DescribeInstances", "aws build ec2:", "aws build"] {
            assert!(Words::try_parse_from(words(line)).is_err(), "{line}");
        }
        let refused = asked("aws other ec2:DescribeInstances", here).await;
        let refused = refused.unwrap_err();
        let exit = refused.downcast_ref::<Exit>().unwrap();
        assert_eq!(exit.code, EXIT_USAGE);
        assert!(
            exit.message.contains("It offers: build"),
            "{}",
            exit.message
        );
    }
}
