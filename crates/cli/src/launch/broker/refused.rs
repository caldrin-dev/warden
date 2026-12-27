//! An answer of the broker other than the one asked for, with the broker's own reason.

use std::fmt;

use reqwest::{Response, StatusCode, header::RETRY_AFTER};
use warden_broker_proto::ApiError;

use crate::launch::call::shorten;

/// The longest body that is read for a reason, in bytes.
const BODY: usize = 16 * 1024;

/// The most characters of a reason.
const REASON: usize = 600;

#[derive(Debug)]
pub(in crate::launch) struct Refused {
    pub(in crate::launch) status: StatusCode,
    reason: Option<String>,
    /// How long to wait before another try, in seconds.
    pub(in crate::launch) retry_after: Option<u64>,
}

impl Refused {
    /// What `response` says. A body without a reason, such as that of a gateway, is left out.
    pub(super) async fn read(mut response: Response) -> Self {
        let status = response.status();
        let retry_after = response
            .headers()
            .get(RETRY_AFTER)
            .and_then(|value| value.to_str().ok()?.parse().ok());
        let mut body = Vec::new();
        while let Ok(Some(chunk)) = response.chunk().await {
            if chunk.len() > BODY - body.len() {
                body.clear();
                break;
            }
            body.extend_from_slice(&chunk);
        }
        let said = serde_json::from_slice::<ApiError>(&body).ok();
        Self::new(status, said.map(|said| said.error), retry_after)
    }

    pub(in crate::launch) fn new(
        status: StatusCode,
        reason: Option<String>,
        retry_after: Option<u64>,
    ) -> Self {
        Self {
            status,
            reason: reason
                .map(|reason| shorten(&reason, REASON))
                .filter(|reason| !reason.is_empty()),
            retry_after,
        }
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "broker refused the launch operation ({})", self.status)?;
        match (&self.reason, self.retry_after) {
            // The broker's reason has the time to wait.
            (Some(reason), _) => write!(f, ": {reason}"),
            (None, Some(seconds)) => write!(f, ": try again in {seconds} s"),
            (None, None) => Ok(()),
        }
    }
}

impl std::error::Error for Refused {}
