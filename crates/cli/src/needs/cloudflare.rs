//! Ask for exactly the tuple that the Cloudflare launch policy records.
use super::calls::{Launches, lower_case};
use anyhow::Result;
use clap::Args;
use serde_json::json;
use warden_broker_proto::{
    Access, TargetName, Window, operation::Provider, permissions::OperationPermission,
};

#[derive(Debug, Args)]
pub(crate) struct CloudflareNeed {
    /// Uppercase HTTP method.
    method: String,
    /// Concrete /client/v4 path without a query.
    path: String,
    /// Account ID of the enrolled issuer.
    #[arg(long)]
    account: String,
    /// Exact Cloudflare permission group for this operation.
    #[arg(long)]
    group: String,
    /// Enrolled target, defaulting to this project's primary target.
    #[arg(long)]
    target: Option<TargetName>,
    /// Requested duration.
    #[arg(long = "for", default_value = "8h")]
    window: Window,
}

impl CloudflareNeed {
    pub(crate) fn asked(self) -> Result<(Access, Window)> {
        let here = Launches::here()?;
        let target = self.target.unwrap_or_else(|| here.target.clone());
        if !here.go_to(&target) {
            return Err(super::usage(
                &"Cloudflare target is not enrolled for this checkout",
            ));
        }
        let action = json!({"cloudflare":{"account":self.account,"method":self.method,"path":self.path,"group":self.group}});
        Ok((
            Access::Permission(Box::new(OperationPermission {
                target,
                project: here.project,
                repository: lower_case(&here.repository)?,
                provider: Provider::Cloudflare {
                    account: self.account,
                },
                action,
                resource: None,
                logs: false,
            })),
            self.window,
        ))
    }
}
