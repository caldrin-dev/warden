use super::{OnePasswordConnect, PolicyError, TargetName, titled_among};
use crate::policy::NomadTarget;

pub(super) const POLICY_FIELDS: &[&str] = &[
    "origin",
    "ca_pem",
    "auth_method",
    "audience",
    "mode",
    "job",
    "namespace",
    "return_body",
];
pub(super) const CREDENTIALS: &[&str] = &["identity_pem", "jwt_key"];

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
        item.check_labels(&[POLICY_FIELDS, CREDENTIALS].concat())?;
        let invalid =
            || super::invalid(name.as_str(), "mode", "check the operation mode and scope");
        let job = match item.required("mode")?.as_str() {
            "job" => Some((
                item.required("namespace")?
                    .to_string()
                    .parse()
                    .map_err(|_| invalid())?,
                item.required("job")?
                    .to_string()
                    .parse()
                    .map_err(|_| invalid())?,
            )),
            "api" if item.optional("namespace")?.is_none() && item.optional("job")?.is_none() => {
                None
            }
            _ => return Err(invalid()),
        };
        let body = match item.optional("return_body")?.as_deref().map(String::as_str) {
            None | Some("no") => false,
            Some("yes") if job.is_none() => true,
            _ => return Err(invalid()),
        };
        NomadTarget::parse(name, id, job, body, |label| item.required(label))
    }
}
