use super::{BLOCK, Manifest, Payload, Sha256};
use http_body_util::BodyExt as _;
use sha2::Digest as _;

// Inspect exactly the data frames the upstream HTTP client could transmit.
#[tokio::test]
async fn cloudflare_stream_withholds_bad_blocks_and_the_last_block_on_a_bad_total() {
    let original = vec![7u8; 5 * BLOCK + 1];
    let size = original.len() as u64;
    let mut raw = size.to_be_bytes().to_vec();
    raw.extend_from_slice(&Sha256::digest(&original));
    for block in original.chunks(BLOCK) {
        raw.extend_from_slice(&Sha256::digest(block));
    }
    for (change, truncate, bad_total, expected) in [
        (Some(0), false, false, 0),
        (Some(BLOCK + 3), false, false, BLOCK),
        (None, true, false, 5 * BLOCK),
        (None, false, true, 5 * BLOCK),
    ] {
        let mut data = original.clone();
        let mut approved = raw.clone();
        if let Some(index) = change {
            data[index] ^= 1;
        }
        if truncate {
            data.pop();
        }
        if bad_total {
            approved[8] ^= 1;
        }
        let input = Payload {
            reader: Box::pin(std::io::Cursor::new(data)),
            size,
        };
        let mut body = input
            .verified(Manifest::parse(&approved).unwrap())
            .ok()
            .unwrap();
        let mut sent = 0;
        while let Ok(frame) = body.frame().await.expect("must fail before EOF") {
            sent += frame.into_data().unwrap().len();
        }
        assert_eq!(sent, expected);
    }
}
