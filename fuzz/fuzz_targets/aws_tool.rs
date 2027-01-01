//! What the launcher reads of a request that the session's AWS CLI made: the scope of its signature
//! and the frames of an upload. The property: a region and a service are single words, and an upload
//! that is taken out of its frames is the one that they hold, with nothing left out.
//!
//! Input: the header, or the framed body.
#![no_main]
use libfuzzer_sys::fuzz_target;
use warden_broker_proto::aws::tool::{signed_for, unframed};

fuzz_target!(|data: &[u8]| {
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(found) = signed_for(text)
    {
        for name in [found.region, found.service] {
            assert!((1..=64).contains(&name.len()));
            assert!(name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'));
        }
        let scope = format!("/{}/{}/aws4_request", found.region, found.service);
        assert!(text.contains(&scope));
    }
    if let Ok(found) = unframed(data) {
        // As one chunk, it is the same upload.
        let mut again = Vec::new();
        if !found.body.is_empty() {
            again.extend(format!("{:x}\r\n", found.body.len()).bytes());
            again.extend(&found.body);
            again.extend(b"\r\n");
        }
        again.extend(b"0\r\n");
        for (name, value) in &found.trailers {
            again.extend(format!("{name}:{value}\r\n").bytes());
        }
        again.extend(b"\r\n");
        assert_eq!(unframed(&again), Ok(found));
    }
});
