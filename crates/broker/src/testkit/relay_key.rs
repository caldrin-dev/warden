//! A relay host key as an owner stores it.
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};

use crate::relay::host_key;

/// The file with the host key of a relay whose data is in `dir`. The key is made the first
/// time, so a relay that is started again has the same one.
///
/// # Panics
/// If the key cannot be made or written.
#[must_use]
pub fn relay_key_file(dir: &Path) -> PathBuf {
    let path = dir.join("relay_host_ed25519");
    if !path.exists() {
        let key = host_key::generate().expect("make a relay host key");
        let text = key.private_key_openssh().expect("encode a relay host key");
        fs::write(&path, text.as_bytes()).expect("write a relay host key");
        fs::set_permissions(&path, Permissions::from_mode(0o400)).expect("protect the key");
    }
    path
}
