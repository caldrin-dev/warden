//! Authenticated WebSocket transport to the broker. Only the digest is in the
//! route. The broker verifies it against the first message before use.
use anyhow::{Context, Result, ensure};
use futures_util::SinkExt as _;
use sha2::{Digest as _, Sha256};
use tokio_tungstenite::{
    WebSocketStream,
    tungstenite::{
        Message,
        handshake::{client::generate_key, derive_accept_key},
        protocol::{Role, WebSocketConfig},
    },
};
use warden_broker_proto::launch::Execute;

use super::{Broker, Refused};

pub(in crate::launch) type Stream = WebSocketStream<reqwest::Upgraded>;

pub(in crate::launch) fn config() -> WebSocketConfig {
    WebSocketConfig::default()
        .max_frame_size(Some(65536))
        .max_message_size(Some(65536))
}

pub(in crate::launch) fn exec(target: &str) -> bool {
    let path = target.split('?').next().unwrap_or_default();
    path.strip_prefix("/v1/client/allocation/")
        .and_then(|s| s.strip_suffix("/exec"))
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

pub(in crate::launch) fn logs(target: &str) -> bool {
    let path = target.split('?').next().unwrap_or_default();
    path.strip_prefix("/v1/client/fs/logs/")
        .is_some_and(|id| !id.is_empty() && !id.contains('/'))
}

pub(in crate::launch) fn single<'a>(headers: &'a hyper::HeaderMap, name: &str) -> Result<&'a [u8]> {
    let mut values = headers.get_all(name).iter();
    let value = values.next().context("missing upgrade header")?;
    ensure!(values.next().is_none(), "duplicate upgrade header");
    Ok(value.as_bytes())
}

pub(in crate::launch) fn check_upgrade(headers: &hyper::HeaderMap) -> Result<()> {
    ensure!(
        single(headers, "upgrade")?.eq_ignore_ascii_case(b"websocket")
            && single(headers, "connection")?.eq_ignore_ascii_case(b"upgrade")
            && !headers.contains_key("sec-websocket-protocol")
            && !headers.contains_key("sec-websocket-extensions"),
        "invalid upgrade"
    );
    Ok(())
}

/// The request to open the stream of one operation, ready to go.
pub(in crate::launch) struct Opening {
    request: reqwest::RequestBuilder,
    key: String,
    /// The first message, which the request names by its digest.
    first: String,
}

impl Broker {
    /// The request to open the stream of the operation of `body`.
    pub(in crate::launch) fn ready_stream(&self, body: &Execute) -> Result<Opening> {
        let first = serde_json::to_string(body)?;
        ensure!(first.len() <= 65536, "stream request too large");
        let digest = Sha256::digest(first.as_bytes());
        let mut path = String::from("/v1/launch/stream/");
        for byte in digest {
            use std::fmt::Write as _;
            write!(path, "{byte:02x}")?;
        }
        let key = generate_key();
        let request = self
            .http
            .get(self.server.join(&path)?)
            .header("connection", "Upgrade")
            .header("upgrade", "websocket")
            .header("sec-websocket-version", "13")
            .header("sec-websocket-key", &key);
        Ok(Opening {
            request: self.show(request)?,
            key,
            first,
        })
    }

    pub(in crate::launch) async fn stream(&self, opening: Opening) -> Result<Stream> {
        let Opening {
            request,
            key,
            first,
        } = opening;
        if let Some(peer) = &self.controller {
            peer.check()?;
        }
        let response = request
            .send()
            .await
            .map_err(|_| anyhow::anyhow!("stream unavailable"))?;
        if response.status() != 101 {
            return Err(Refused::after_send(Refused::read(response).await.into()));
        }
        let headers = response.headers();
        ensure!(
            single(headers, "sec-websocket-accept")?
                == derive_accept_key(key.as_bytes()).as_bytes(),
            "invalid upgrade"
        );
        check_upgrade(headers)?;
        let mut stream = WebSocketStream::from_raw_socket(
            response.upgrade().await?,
            Role::Client,
            Some(config()),
        )
        .await;
        if let Some(peer) = &self.controller {
            peer.check()?;
        }
        stream.send(Message::Text(first.into())).await?;
        Ok(stream)
    }
}
