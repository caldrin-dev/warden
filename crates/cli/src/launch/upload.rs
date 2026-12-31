//! Read a large request once. The tool never gets the anonymous encrypted file,
//! the per-upload key, or the broker credential. Only an approval starts transmission.
use anyhow::{Result, anyhow, ensure};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use futures_util::{StreamExt as _, stream};
use http_body_util::BodyExt as _;
use hyper::body::Incoming;
use sha2::{Digest as _, Sha256};
use tokio::{
    fs::File,
    io::{AsyncReadExt as _, AsyncSeekExt as _, AsyncWriteExt as _},
};
use warden_broker_proto::cloudflare::{
    MAX_UPLOAD,
    upload::{BLOCK, ENVELOPE, LIMIT},
};
use zeroize::Zeroizing;

pub(super) struct Upload {
    file: File,
    key: LessSafeKey,
    size: u64,
}

// A fresh random key per file. Each position is sealed exactly once.
fn nonce(index: u64) -> Nonce {
    let mut bytes = [0; 12];
    bytes[4..].copy_from_slice(&index.to_be_bytes());
    Nonce::assume_unique_for_key(bytes)
}

impl Upload {
    fn new() -> Result<Self> {
        let mut bytes = Zeroizing::new([0; 32]);
        getrandom::fill(&mut *bytes).map_err(|_| anyhow!("upload key unavailable"))?;
        let key =
            UnboundKey::new(&AES_256_GCM, &*bytes).map_err(|_| anyhow!("invalid upload key"))?;
        Ok(Self {
            file: File::from_std(tempfile::tempfile()?),
            key: LessSafeKey::new(key),
            size: 0,
        })
    }

    async fn write(&mut self, manifest: &mut Vec<u8>, block: &mut Vec<u8>) -> Result<()> {
        manifest.extend_from_slice(&Sha256::digest(&block));
        let index = self.size / (BLOCK as u64);
        self.size += block.len() as u64;
        self.key
            .seal_in_place_append_tag(nonce(index), Aad::empty(), block)
            .map_err(|_| anyhow!("cannot seal upload block"))?;
        self.file.write_all(block).await?;
        block.clear();
        Ok(())
    }

    pub(super) fn body(self, metadata: Vec<u8>) -> Result<(u64, reqwest::Body)> {
        ensure!(metadata.len() <= ENVELOPE, "upload metadata too large");
        let mut prefix = u32::try_from(metadata.len())?.to_be_bytes().to_vec();
        prefix.extend(metadata);
        let length = self.size + prefix.len() as u64;
        let blocks = stream::try_unfold((self, 0u64), |(mut upload, offset)| async move {
            if offset == upload.size {
                return Ok::<_, std::io::Error>(None);
            }
            let length = (upload.size - offset).min(BLOCK as u64);
            let mut bytes = vec![
                0;
                usize::try_from(length).map_err(std::io::Error::other)?
                    + AES_256_GCM.tag_len()
            ];
            upload.file.read_exact(&mut bytes).await?;
            let data = upload
                .key
                .open_in_place(nonce(offset / BLOCK as u64), Aad::empty(), &mut bytes)
                .map_err(|_| std::io::Error::other("invalid upload block"))?;
            let n = data.len();
            bytes.truncate(n);
            Ok(Some((bytes, (upload, offset + length))))
        });
        Ok((
            length,
            reqwest::Body::wrap_stream(stream::once(async move { Ok(prefix) }).chain(blocks)),
        ))
    }
}

pub(super) async fn capture(mut input: Incoming) -> Result<(Vec<u8>, Option<Upload>)> {
    let mut buffered = Vec::new();
    let mut upload = None;
    let mut hashes = Vec::new();
    let mut hash = Sha256::new();
    let mut size = 0u64;
    while let Some(frame) = input.frame().await {
        let data = frame?
            .into_data()
            .map_err(|_| anyhow!("unexpected upload trailers"))?;
        size += data.len() as u64;
        ensure!(size <= LIMIT, "upload exceeds 5 GiB");
        hash.update(&data);
        buffered.extend_from_slice(&data);
        if size > MAX_UPLOAD as u64 && upload.is_none() {
            upload = Some(Upload::new()?);
        }
        if let Some(writer) = &mut upload {
            while buffered.len() >= BLOCK {
                let rest = buffered.split_off(BLOCK);
                writer.write(&mut hashes, &mut buffered).await?;
                buffered = rest;
            }
        }
    }
    let Some(mut writer) = upload else {
        return Ok((buffered, None));
    };
    if !buffered.is_empty() {
        writer.write(&mut hashes, &mut buffered).await?;
    }
    writer.file.rewind().await?;
    let mut manifest = size.to_be_bytes().to_vec();
    manifest.extend_from_slice(&hash.finalize());
    manifest.extend(hashes);
    Ok((manifest, Some(writer)))
}
