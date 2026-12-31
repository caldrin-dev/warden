//! A large body is represented in the approved request by its length, whole SHA-256
//! and the SHA-256 of each consecutive block. The marker is never an upstream header.
use sha2::{Digest as _, Sha256};

pub const MARKER: &str = "warden-cloudflare-upload";
pub const VERSION: &[u8] = b"sha256-v1";
pub const BLOCK: usize = 1024 * 1024;
pub const LIMIT: u64 = 5 * 1024 * 1024 * 1024;
pub const PATH: &str = "/v1/launch/cloudflare/stream";
pub const ENVELOPE: usize = 1024 * 1024;

pub struct Manifest {
    pub size: u64,
    pub hash: [u8; 32],
    blocks: Vec<[u8; 32]>,
}

impl Manifest {
    #[must_use]
    pub fn parse(raw: &[u8]) -> Option<Self> {
        let size = u64::from_be_bytes(raw.get(..8)?.try_into().ok()?);
        if size <= super::MAX_UPLOAD as u64 || size > LIMIT {
            return None;
        }
        let count = usize::try_from(size.div_ceil(BLOCK as u64)).ok()?;
        if raw.len() != 40 + count * 32 {
            return None;
        }
        Some(Self {
            size,
            hash: raw.get(8..40)?.try_into().ok()?,
            blocks: raw.get(40..)?.as_chunks::<32>().0.to_vec(),
        })
    }

    #[must_use]
    pub fn accepts(&self, index: usize, bytes: &[u8]) -> bool {
        self.blocks
            .get(index)
            .is_some_and(|hash| hash.as_slice() == Sha256::digest(bytes).as_slice())
    }
}
