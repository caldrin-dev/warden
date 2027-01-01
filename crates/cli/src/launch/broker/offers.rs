//! Which roles at AWS the broker has, by which a launch chooses its target before it registers.

use anyhow::Result;
use warden_broker_proto::offers::Offers;

use super::{Broker, Login};

impl Broker {
    /// What the broker offers this agent. One that has no AWS target, or is too old for any, names
    /// none.
    ///
    /// # Errors
    /// If it cannot be asked.
    pub(in crate::launch) async fn offers(&self) -> Result<Offers> {
        let path = format!("/{}", Offers::path());
        let req = self.http.get(self.server.join(&path)?);
        let req = match &self.login {
            Login::Device(_) => crate::client::device_request(req, &self.agent),
            Login::Signed(signer) => {
                let headers = signer.sign_request("GET", &path, &[]).await?;
                headers
                    .into_iter()
                    .fold(req, |req, (name, value)| req.header(name, value))
            }
        };
        self.check_controller()?;
        Self::decode(Self::send(req).await?).await
    }
}
