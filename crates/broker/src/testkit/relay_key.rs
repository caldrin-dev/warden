//! A relay host key and a receipt key as an owner stores them.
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
        protect(&path, &text);
    }
    path
}

/// The file with the receipt key of a broker whose data is in `dir`, made as for
/// [`relay_key_file`].
///
/// # Panics
/// If the key cannot be made or written.
#[must_use]
pub fn receipt_file(dir: &Path) -> PathBuf {
    let path = dir.join("receipt_ed25519");
    if !path.exists() {
        let text = crate::approver::new_receipt_file().expect("make a receipt key");
        protect(&path, &text);
    }
    path
}

/// Write `text` to `path` as a secret file that only its owner can read.
fn protect(path: &Path, text: &str) {
    fs::write(path, text).expect("write a key");
    fs::set_permissions(path, Permissions::from_mode(0o400)).expect("protect the key");
}
