//! Fixed one-node requests through the enrolled Nomad client. The stock
//! node commands first ask for an inventory that the broker withholds.
use std::{io::Write as _, process::Stdio};

use anyhow::{Context as _, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use warden_broker_proto::launch::{Request, Transport};

use super::{Options, deploy};

pub(super) struct Command {
    id: String,
    path: String,
    body: Option<&'static str>,
}

impl Command {
    pub(super) fn parse(
        tool: &str,
        args: &[String],
        options: &Options,
        upfront: bool,
    ) -> Result<Option<Self>> {
        if tool != "nomad" || args.first().is_none_or(|name| name != "worker") {
            return Ok(None);
        }
        ensure!(
            !upfront
                && !options.stdin
                && !options.managed
                && options.input.is_none()
                && options.input_dir.is_none(),
            "a worker command takes no input or upfront operation"
        );
        let [_, action, id] = args else {
            bail!("expected a worker action and full node ID");
        };
        ensure!(
            deploy::uuid(id) && !id.bytes().any(|c| c.is_ascii_uppercase()),
            "expected a full lowercase node ID"
        );
        let (suffix, body) = match action.as_str() {
            "status" => ("?warden_status=1", None),
            "enable" => ("/eligibility", Some(r#"{"Eligibility":"eligible"}"#)),
            "disable" => ("/eligibility", Some(r#"{"Eligibility":"ineligible"}"#)),
            // Nomad interprets a negative deadline as force and zero as no deadline.
            "drain" => ("/drain", Some(r#"{"DrainSpec":{"Deadline":0}}"#)),
            "cancel-drain" => ("/drain", Some(r#"{"DrainSpec":null,"MarkEligible":false}"#)),
            _ => bail!("unknown worker action"),
        };
        Ok(Some(Self {
            id: id.clone(),
            path: format!("/v1/node/{id}{suffix}"),
            body,
        }))
    }

    fn method(&self) -> &'static str {
        if self.body.is_some() { "PUT" } else { "GET" }
    }

    pub(super) fn arguments(&self) -> Vec<String> {
        vec![
            "operator".into(),
            "api".into(),
            "-X".into(),
            self.method().into(),
            self.path.clone(),
        ]
    }

    pub(super) fn stdin(&self) -> Result<Stdio> {
        let Some(body) = self.body else {
            return Ok(Stdio::null());
        };
        // The fixed JSON literals fit in an empty pipe. Close its only
        // writer before starting Nomad, which reads to EOF.
        let (reader, mut writer) = std::io::pipe()?;
        writer.write_all(body.as_bytes())?;
        Ok(reader.into())
    }

    pub(super) fn accepts(&self, request: &Request) -> bool {
        request.transport == Transport::Http
            && request.method == self.method()
            && request.path_and_query == self.path
            && request.host.is_none()
            && request.body_b64 == STANDARD.encode(self.body.unwrap_or_default())
    }

    pub(super) fn observe(&self, status: u16, body: &[u8]) -> Result<()> {
        // operator api can exit successfully even when the request failed.
        ensure!(status == 200, "worker operation returned HTTP {status}");
        if self.body.is_none() {
            let value: serde_json::Value =
                serde_json::from_slice(body).context("missing or invalid worker status")?;
            ensure!(
                value["ID"].as_str() == Some(self.id.as_str()),
                "wrong worker status"
            );
        }
        Ok(())
    }
}
