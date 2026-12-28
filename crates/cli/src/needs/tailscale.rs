//! The calls to Tailscale that `warden launch` will make, named before it makes one. The broker
//! says which tailnet a target is, as a checkout knows only the name of the target.

use anyhow::{Result, bail};
use clap::Args;
use serde_json::json;
use warden_broker_proto::offers::{OfferPart, Offers, TailscaleOffer};
use warden_broker_proto::operation::Provider;
use warden_broker_proto::permissions::OperationPermission;
use warden_broker_proto::release::RepoName;
use warden_broker_proto::{Access, Id, TargetName, Window};

use super::{
    calls::{Launches, lower_case},
    usage,
};
use crate::{EXIT_ERROR, Exit, client, list};

/// Calls to Tailscale through `warden launch`.
#[derive(Debug, Args)]
pub(crate) struct TailscaleNeed {
    /// What the calls do, such as `list_devices`, `read_policy` or `set_device_tags`. The answer
    /// to a name that warden does not know lists those that it does.
    pub action: String,
    /// What the action is done to, for an action that names it, such as a device by its ID.
    pub resource: Option<String>,
    /// Target the calls go to (default: the tailnet that this checkout is enrolled for, if it is
    /// only one).
    #[arg(long)]
    pub target: Option<TargetName>,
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

impl TailscaleNeed {
    /// # Errors
    /// Those of `tailnets`, which the broker offers, and of `here`, asked only if the need does
    /// not say where the calls come from and go to. A usage error if they do not say it either.
    pub(crate) async fn asked(
        self,
        here: impl FnOnce() -> Result<Launches>,
        tailnets: impl AsyncFnOnce() -> Result<Vec<TailscaleOffer>>,
    ) -> Result<(Access, Window)> {
        let (project, repository, here) = match (self.project, self.repository, &self.target) {
            (Some(project), Some(repository), Some(_)) => (project, repository, None),
            (project, repository, _) => {
                let here = here()?;
                (
                    project.unwrap_or_else(|| here.project.clone()),
                    repository.unwrap_or_else(|| here.repository.clone()),
                    Some(here),
                )
            }
        };
        let offered = tailnets().await?;
        let tailnet = choose(self.target.as_ref(), here.as_ref(), &offered)?;
        let access = Access::Permission(Box::new(OperationPermission {
            target: tailnet.name.clone(),
            project,
            repository: lower_case(&repository)?,
            provider: Provider::Tailscale {
                tailnet: tailnet.tailnet.clone(),
            },
            action: json!({"tailscale": self.action}),
            resource: self.resource,
            logs: false,
        }));
        Ok((access, self.window))
    }
}

/// The tailnets that the broker offers this agent.
///
/// # Errors
/// If the broker cannot be asked, or cannot say it.
pub(crate) async fn offered() -> Result<Vec<TailscaleOffer>> {
    let (_, client) = client()?;
    let Some(body) = client.offers().await? else {
        bail!(Exit::new(EXIT_ERROR, list::too_old_message()));
    };
    let offers: Offers = client::read_offer(&body)?;
    if offers.unavailable.contains(&OfferPart::Tailscale) {
        bail!(Exit::new(
            EXIT_ERROR,
            "the broker cannot read its tailnets now. `warden-server doctor` tells the owner why"
        ));
    }
    Ok(offers.tailscale)
}

/// The one of the `offered` tailnets that calls go to: the target `named`, or else the only one
/// that `here` can launch to.
///
/// # Errors
/// A usage error if that is none, or several.
pub(super) fn choose<'a>(
    named: Option<&TargetName>,
    here: Option<&Launches>,
    offered: &'a [TailscaleOffer],
) -> Result<&'a TailscaleOffer> {
    let is_meant = |offer: &&TailscaleOffer| {
        named.map_or_else(
            || here.is_some_and(|here| here.go_to(&offer.name)),
            |named| offer.name == *named,
        )
    };
    let meant: Vec<_> = offered.iter().filter(is_meant).collect();
    if let [tailnet] = meant.as_slice() {
        return Ok(tailnet);
    }
    let list = |offers: &[&TailscaleOffer]| {
        let targets: Vec<_> = offers.iter().map(|offer| offer.name.as_str()).collect();
        targets.join(", ")
    };
    let all: Vec<_> = offered.iter().collect();
    Err(usage(&match named {
        _ if offered.is_empty() => "the broker offers this agent no tailnet".to_owned(),
        Some(named) => format!(
            "the target {named} is no tailnet that the broker offers. It offers: {}",
            list(&all)
        ),
        None if meant.is_empty() => format!(
            "this checkout is not enrolled for a tailnet that the broker offers. Name the target: \
             it offers {}",
            list(&all)
        ),
        None => format!(
            "this checkout is enrolled for several tailnets. Name the target, one of: {}",
            list(&meant)
        ),
    }))
}

#[cfg(test)]
mod tests {
    use clap::Parser as _;

    use super::*;
    use crate::EXIT_USAGE;
    use crate::needs::calls::tests::{here, words};
    use crate::needs::calls::{command, describe};

    #[derive(Debug, clap::Parser)]
    struct Words {
        #[command(flatten)]
        need: TailscaleNeed,
    }

    fn offer(name: &str) -> TailscaleOffer {
        TailscaleOffer {
            name: name.parse().unwrap(),
            tailnet: format!("{name}.example.ts.net"),
            scopes: Vec::new(),
            tags: Vec::new(),
            read_at: None,
        }
    }

    /// What `line` asks for in the checkout `here`, when the broker offers `tailnets`.
    async fn asked(
        line: &str,
        here: impl FnOnce() -> Result<Launches>,
        tailnets: &[&str],
    ) -> Result<OperationPermission> {
        let words = Words::try_parse_from(words(line)).unwrap();
        let offers = tailnets.iter().map(|name| offer(name)).collect();
        let (access, _) = words.need.asked(here, async || Ok(offers)).await?;
        let Access::Permission(permission) = access else {
            panic!("{access:?}")
        };
        Ok(*permission)
    }

    fn nowhere() -> Result<Launches> {
        Err(usage(&"not here"))
    }

    const BOTH: [&str; 2] = ["tailnet-01", "tailnet-02"];

    #[tokio::test]
    async fn what_is_left_out_is_that_of_the_checkout_and_the_tailnet_that_of_the_broker() {
        let line = "tailscale read_device n1CNTRL";
        let short = asked(line, here, &BOTH).await.unwrap();
        assert_eq!(short.check_new(), Ok(()));
        assert_eq!(
            describe(&short),
            "tailscale read_device n1CNTRL on tailnet-01, tailnet tailnet-01.example.ts.net"
        );
        assert_eq!(short.repository.as_str(), "example/service");
        // `warden status` prints it so that the request can be made again.
        let again = command(&short);
        assert_eq!(
            again,
            "tailscale read_device n1CNTRL --target tailnet-01 --project \
             33333333333333333333333333333333 --repository example/service"
        );
        assert_eq!(asked(&again, nowhere, &BOTH).await.unwrap(), short);
    }

    #[tokio::test]
    async fn a_tailnet_that_is_not_clear_is_asked_for_by_name() {
        let several = || {
            let mut here = here()?;
            here.others.push("tailnet-02".parse()?);
            Ok(here)
        };
        let other = "tailscale list_devices --target tailnet-03";
        for (refused, named) in [
            (
                asked("tailscale list_devices", several, &BOTH).await,
                "several",
            ),
            (
                asked("tailscale list_devices", here, &["tailnet-02"]).await,
                "tailnet-02",
            ),
            (
                asked("tailscale list_devices", here, &[]).await,
                "no tailnet",
            ),
            (asked(other, here, &BOTH).await, "tailnet-01, tailnet-02"),
            (asked(other, nowhere, &BOTH).await, "not here"),
        ] {
            let refused = refused.unwrap_err();
            let exit = refused.downcast_ref::<Exit>().unwrap();
            assert_eq!(exit.code, EXIT_USAGE);
            assert!(exit.message.contains(named), "{}", exit.message);
        }
        let second = "tailscale list_devices --target tailnet-02";
        let second = asked(second, several, &BOTH).await.unwrap();
        assert_eq!(second.target.as_str(), "tailnet-02");
    }

    /// Only a file can name such an action, so there is no command for it.
    #[tokio::test]
    async fn an_action_that_warden_does_not_know_is_said_in_words() {
        let line = "tailscale list_devices";
        let mut wanted = asked(line, here, &BOTH).await.unwrap();
        wanted.action =
            json!({"tailscale": {"unclassified": {"method": "GET", "path": "/api/v2/x"}}});
        let said = "tailscale calls that warden does not know, GET /api/v2/x, on tailnet-01, \
                    tailnet tailnet-01.example.ts.net";
        assert_eq!(describe(&wanted), said);
        assert!(command(&wanted).starts_with(&format!("{said}, project ")));
    }
}
