//! The launch credential authenticates the stream before we read its metadata.
//! The approval binds every block hash. Never emit an unchecked block.
use super::super::agent::LiveLaunch;
use super::{AppState, Caller, Execute, Failure, Json, Refused, Reply, State, deliver, denied};
use axum::{Extension, body::Body, http::HeaderMap};
use futures_util::{TryStreamExt as _, stream};
use sha2::{Digest as _, Sha256};
use std::{io, time::Duration};
use tokio::io::{AsyncRead, AsyncReadExt as _};
use tokio_util::io::StreamReader;
use warden_broker_proto::cloudflare::upload::{BLOCK, ENVELOPE, LIMIT, Manifest};

type Reader = std::pin::Pin<Box<dyn AsyncRead + Send>>;
pub(super) struct Payload {
    reader: Reader,
    size: u64,
}

pub(in crate::api) async fn stream_upload(
    State(state): State<AppState>,
    Extension(_live): Extension<LiveLaunch>,
    caller: Caller,
    headers: HeaderMap,
    body: Body,
) -> Result<Json<Reply>, Refused> {
    if headers
        .get("content-type")
        .is_none_or(|h| h != "application/octet-stream")
        || headers.contains_key("content-encoding")
    {
        return Err(denied().into());
    }
    let length = headers
        .get("content-length")
        .and_then(|v| v.to_str().ok()?.parse::<u64>().ok())
        .ok_or_else(denied)?;
    if length > LIMIT + ENVELOPE as u64 + 4 {
        return Err(denied().into());
    }
    let mut reader: Reader = Box::pin(StreamReader::new(
        body.into_data_stream().map_err(io::Error::other),
    ));
    let (metadata, size) = tokio::time::timeout(Duration::from_secs(15), async {
        let n = reader.read_u32().await.map_err(|_| denied())?;
        let size = length.checked_sub(4 + u64::from(n)).ok_or_else(denied)?;
        if n as usize > ENVELOPE || size > LIMIT {
            return Err(denied());
        }
        let mut raw = zeroize::Zeroizing::new(vec![0; n as usize]);
        reader.read_exact(&mut raw).await.map_err(|_| denied())?;
        let metadata: Execute = serde_json::from_slice(&raw).map_err(|_| denied())?;
        Ok::<_, Failure>((metadata, size))
    })
    .await
    .map_err(|_| denied())??;
    deliver(
        state,
        caller,
        metadata,
        false,
        Some(Payload { reader, size }),
    )
    .await
}

impl Payload {
    pub(super) fn verified(self, info: Manifest) -> Result<reqwest::Body, Failure> {
        if self.size != info.size {
            return Err(denied());
        }
        let state = (self.reader, info, 0usize, Sha256::new());
        let blocks = stream::try_unfold(state, |(mut reader, info, index, mut hash)| async move {
            let offset = index as u64 * BLOCK as u64;
            if offset >= info.size {
                return Ok(None);
            }
            let size = usize::try_from((info.size - offset).min(BLOCK as u64))
                .map_err(io::Error::other)?;
            let mut bytes = vec![0u8; size];
            reader.read_exact(&mut bytes).await?;
            if !info.accepts(index, &bytes) {
                return Err(io::Error::other("upload block mismatch"));
            }
            hash.update(&bytes);
            if offset + size as u64 == info.size && hash.clone().finalize().as_slice() != info.hash
            {
                return Err(io::Error::other("upload hash mismatch"));
            }
            Ok(Some((bytes, (reader, info, index + 1, hash))))
        });
        Ok(reqwest::Body::wrap_stream(blocks))
    }
}

#[cfg(test)]
mod tests;
