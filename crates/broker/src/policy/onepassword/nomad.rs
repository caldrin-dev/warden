use super::{OnePasswordConnect, PolicyError, TargetName, titled_among};
use crate::policy::NomadTarget;

pub(super) const TAG: &str = "warden:nomad";

impl OnePasswordConnect {
    pub(super) async fn read_nomad(&self, name: &TargetName) -> Result<NomadTarget, PolicyError> {
        let summary = titled_among(
            &self.summaries().await?,
            TAG,
            name.as_str(),
            "a Nomad target",
        )?
        .ok_or_else(|| PolicyError::NotFound(name.to_string()))?;
        self.read_nomad_item(name, &summary.id).await
    }

    pub(super) async fn read_nomad_item(
        &self,
        name: &TargetName,
        id: &str,
    ) -> Result<NomadTarget, PolicyError> {
        let mut item = self.provider_item(TAG, name.as_str(), id).await?;
        NomadTarget::parse(name, id, |label| item.required(label))
    }
}
