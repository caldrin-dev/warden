//! Which roles at AWS the broker has, by which a launch chooses its target before it registers.

use anyhow::{Result, ensure};
use warden_broker_proto::offers::{AwsOffer, OfferPart, Offers};

use super::{Broker, Login};

impl Broker {
    /// The AWS targets that the broker lists. One that has none, or is too old for any, lists none.
    ///
    /// # Errors
    /// If it cannot be asked, or cannot tell.
    pub(in crate::launch) async fn aws_offers(&self) -> Result<Vec<AwsOffer>> {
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
        let offers: Offers = Self::decode(Self::send(req).await?).await?;
        ensure!(
            !offers.unavailable.contains(&OfferPart::Aws),
            "the broker cannot read its AWS targets now: try again, or name another tool"
        );
        Ok(offers.aws)
    }
}
