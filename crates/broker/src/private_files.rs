//! The directory of a file that warden creates, which is the relay's host key.
//!
//! **Whoever can write to a directory can replace the files in it**, whatever the files'
//! modes. So warden refuses to start if others can write to it, or if it belongs to a user
//! other than warden's and root. It never changes the directory.

use std::fs::{self, File};
use std::io;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

/// The bits that let someone else replace what is in a directory.
const GROUP_AND_OTHER_WRITE: u32 = 0o022;

/// Someone else can replace the files in a directory, or it cannot be checked.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PrivateFileError {
    /// The directory could not be inspected.
    #[error("{}: cannot check that it is private to warden's user: {source}", path.display())]
    Io {
        /// The directory.
        path: PathBuf,
        /// The I/O failure.
        #[source]
        source: io::Error,
    },
    /// The directory is not there.
    #[error(
        "the directory {} does not exist. Create it with mode 0700, owned by warden's user \
         (uid {euid})",
        path.display()
    )]
    DirectoryMissing {
        /// The directory.
        path: PathBuf,
        /// Who warden runs as.
        euid: u32,
    },
    /// Others can write to the directory.
    #[error(
        "the directory {} has mode {mode:04o}, so others can replace warden's files in \
         it. Use a directory only warden's user can write to: mode 0700, owned by that user",
        path.display()
    )]
    DirectoryWritable {
        /// The directory.
        path: PathBuf,
        /// Its mode.
        mode: u32,
    },
    /// The directory belongs to someone other than warden's user and root.
    #[error(
        "the directory {} belongs to uid {owner}, who can replace warden's files in it, and \
         warden runs as uid {euid}. Give it to warden's user: chown {euid} {}",
        path.display(),
        path.display()
    )]
    DirectoryOwner {
        /// The directory.
        path: PathBuf,
        /// Who owns it.
        owner: u32,
        /// Who warden runs as.
        euid: u32,
    },
}

/// Whether a directory that belongs to `owner` lets someone other than root and
/// the user `euid` replace what is in it, whatever its mode: an owner can change
/// the mode.
pub(crate) const fn owner_can_replace_files(owner: u32, euid: u32) -> bool {
    owner != euid && owner != 0
}

/// Whether the permission bits `mode` of a directory let someone other than its
/// owner replace what is in it.
pub(crate) const fn others_can_replace_files(mode: u32) -> bool {
    mode & GROUP_AND_OTHER_WRITE != 0
}

/// The directory holding the file at `path`.
#[must_use]
pub fn directory_of(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// Make the name of a new file at `path` durable: syncing a file does not sync
/// the directory entry that leads to it.
pub(crate) fn sync_parent(path: &Path) -> io::Result<()> {
    File::open(directory_of(path))?.sync_all()
}

/// Refuse `directory` if someone other than root and the user `euid` can replace
/// what is in it.
fn check_directory(directory: &Path, euid: u32) -> Result<(), PrivateFileError> {
    let path = directory.to_owned();
    let meta = match fs::metadata(directory) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(PrivateFileError::DirectoryMissing { path, euid });
        }
        Err(source) => return Err(PrivateFileError::Io { path, source }),
    };
    let owner = meta.uid();
    if owner_can_replace_files(owner, euid) {
        return Err(PrivateFileError::DirectoryOwner { path, owner, euid });
    }
    let mode = meta.mode() & 0o7777;
    if others_can_replace_files(mode) {
        return Err(PrivateFileError::DirectoryWritable { path, mode });
    }
    Ok(())
}

/// Check the directory of `file`, which warden creates.
///
/// # Errors
/// [`PrivateFileError::DirectoryWritable`] or [`PrivateFileError::DirectoryOwner`]
/// if someone else can replace the files in it,
/// [`PrivateFileError::DirectoryMissing`] if it does not exist, and
/// [`PrivateFileError::Io`] if that cannot be found out: the file could not be
/// opened there either.
pub async fn check_directory_of(file: &Path) -> Result<(), PrivateFileError> {
    let directory = directory_of(file).to_owned();
    let euid = rustix::process::geteuid().as_raw();
    tokio::task::spawn_blocking(move || check_directory(&directory, euid))
        .await
        .map_err(|e| PrivateFileError::Io {
            path: directory_of(file).to_owned(),
            source: io::Error::other(e),
        })?
}

#[cfg(test)]
mod tests;
