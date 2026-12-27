//! Writes the issuer's two public files to a directory that the owner publishes.

use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use anyhow::{Context as _, Result};
use warden_broker_proto::Id;

use super::{DISCOVERY_PATH, Issuer, JWKS_PATH};

/// Everyone may read them: they hold nothing secret.
const MODE: u32 = 0o644;
const DIR_MODE: u32 = 0o755;

/// Write the issuer's two files under `dir`, in place of those that are there. `also` is a
/// second public key to list, as [`Issuer::jwks`] takes it. This blocks.
///
/// # Errors
/// If `also` is refused, before anything is written, or if a file cannot be written.
pub fn write(issuer: &Issuer, also: Option<&[u8]>, dir: &Path) -> Result<()> {
    let jwks = issuer.jwks(also)?;
    // The keys first, as the other file sends verifiers to them.
    for (path, content) in [(JWKS_PATH, jwks), (DISCOVERY_PATH, issuer.discovery())] {
        let path = dir.join(path.trim_start_matches('/'));
        replace(&path, &content).with_context(|| format!("writing {}", path.display()))?;
    }
    Ok(())
}

/// Make `dir` and those above it that are missing. Everyone may read what is made, whatever
/// the umask. A directory that is there keeps its mode.
fn create_dirs(dir: &Path) -> io::Result<()> {
    if dir.as_os_str().is_empty() || dir.is_dir() {
        return Ok(());
    }
    if let Some(parent) = dir.parent() {
        create_dirs(parent)?;
    }
    match fs::create_dir(dir) {
        Ok(()) => fs::set_permissions(dir, Permissions::from_mode(DIR_MODE)),
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && dir.is_dir() => Ok(()),
        Err(e) => Err(e),
    }
}

/// Write the file in one step, so that a server never sends half of it.
fn replace(path: &Path, content: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        create_dirs(parent)?;
    }
    let next = path.with_extension(format!("{}.new", Id::random()));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&next)?;
    let written = file
        .set_permissions(Permissions::from_mode(MODE))
        .and_then(|()| writeln!(file, "{content}"))
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&next, path));
    if written.is_err() {
        // What is reported is why it failed: a file left behind is not served as either.
        let _ = fs::remove_file(&next);
    }
    written
}
