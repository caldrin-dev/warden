//! Keeping warden's files private to its user, whatever the directory's mode.
//!
//! The database, its `SQLite` companions, the audit log and the audience are
//! created 0600, and an existing one with group or other bits is corrected
//! when it is opened. A symbolic link in place of one is refused, so a mode is
//! never changed on a file somewhere else. The relay's host key is stricter:
//! `relay::host_key` refuses a loose one, as `ssh` does.
//!
//! **A file that cannot be made private stops warden.** Nothing else protects
//! it, so carrying on would hide the problem. A file that is already private
//! needs no change, so it works on a read-only mount too.
//!
//! **warden changes the data directory only when it is clearly warden's**: its
//! own non-root user owns it, and nothing but warden's own files is in it. So
//! `/data` or a directory made for warden is corrected, and `$HOME` or `/var/lib`
//! holding a database is not. A directory warden leaves alone has one of two
//! outcomes. If others can write to it, or it belongs to a user other than warden's
//! and root, someone else can replace the files in it, whatever the files' modes, so
//! warden refuses to start. If others can only read it they can see the files' names
//! and sizes but not their contents, so warden warns, and `warden-server doctor`
//! fails it.
//!
//! **The audit log, the audience and the relay's host key may be in other
//! directories.** warden never changes those, and refuses to start on the same
//! two conditions.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File, Permissions};
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags};

const FILE_MODE: u32 = 0o600;
const DIRECTORY_MODE: u32 = 0o700;
/// The bits a private file or directory does not have.
const GROUP_AND_OTHER: u32 = 0o077;
/// The bits that let someone else replace what is in a directory.
const GROUP_AND_OTHER_WRITE: u32 = 0o022;
/// What `SQLite` keeps next to a database, named after its real path.
const DATABASE_COMPANIONS: [&str; 3] = ["-wal", "-shm", "-journal"];

/// A file or the data directory could not be kept private to warden's user.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum PrivateFileError {
    /// The file could not be opened or inspected.
    #[error("{}: cannot check that it is private to warden's user: {source}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// The I/O failure.
        #[source]
        source: io::Error,
    },
    /// warden's user may not open the file.
    #[error(
        "{} belongs to uid {owner} with mode {mode:04o}, and warden, running as uid {euid}, \
         cannot open it: {source}. Give it to warden's user: chown {euid} {}",
        path.display(),
        path.display()
    )]
    NoAccess {
        /// The file.
        path: PathBuf,
        /// Who owns it.
        owner: u32,
        /// Its mode.
        mode: u32,
        /// Who warden runs as.
        euid: u32,
        /// The I/O failure.
        #[source]
        source: io::Error,
    },
    /// A symbolic link is at the path.
    #[error("{} is a symbolic link: point the setting at the file itself", path.display())]
    SymbolicLink {
        /// The path.
        path: PathBuf,
    },
    /// Something other than a regular file is at the path.
    #[error("{} is not a regular file", path.display())]
    NotRegular {
        /// The path.
        path: PathBuf,
    },
    /// A database that must exist is missing, or its file is empty.
    #[error(
        "there is no database at {}, and warden creates one only when it starts. If warden \
         started for the first time just now, wait a moment and try again. Otherwise put yours \
         back or correct WARDEN_DB_PATH, or restart warden to begin with a new one, without \
         agents, passkeys or grants",
        path.display()
    )]
    NoDatabase {
        /// The path.
        path: PathBuf,
    },
    /// The file has group or other bits, and they could not be removed.
    #[error(
        "{} belongs to uid {owner} with mode {mode:04o}, and warden, running as uid {euid}, \
         could not change it to 0600: {source}. As its owner or root, run chown {euid} and \
         chmod 0600 on it, or correct the mount it is on",
        path.display()
    )]
    Loose {
        /// The file.
        path: PathBuf,
        /// Who owns it.
        owner: u32,
        /// Its mode.
        mode: u32,
        /// Who warden runs as.
        euid: u32,
        /// Why it could not be changed.
        #[source]
        source: io::Error,
    },
    /// A directory holding one of warden's files other than the database is not
    /// there.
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
    /// Others can write to a directory holding warden's files, and warden left
    /// it alone.
    #[error(
        "the directory {} has mode {mode:04o}, so others can replace warden's files in \
         it, and warden did not change it: {reason}. Use a directory only warden's user can \
         write to: mode 0700, owned by that user",
        path.display()
    )]
    DirectoryWritable {
        /// The directory.
        path: PathBuf,
        /// Its mode.
        mode: u32,
        /// Why warden did not or could not change it.
        reason: String,
    },
    /// A directory holding warden's files belongs to someone other than
    /// warden's user and root.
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

fn io_error(path: &Path) -> impl FnOnce(io::Error) -> PrivateFileError + '_ {
    move |source| PrivateFileError::Io {
        path: path.to_owned(),
        source,
    }
}

fn euid() -> u32 {
    rustix::process::geteuid().as_raw()
}

/// Why opening `path` failed, in the most useful terms available.
fn open_error(path: &Path, errno: rustix::io::Errno) -> PrivateFileError {
    let source = io::Error::from(errno);
    if errno == rustix::io::Errno::LOOP {
        return PrivateFileError::SymbolicLink {
            path: path.to_owned(),
        };
    }
    match fs::symlink_metadata(path) {
        // Such as a directory, which does not open for writing.
        Ok(meta) if !meta.is_file() => PrivateFileError::NotRegular {
            path: path.to_owned(),
        },
        Ok(meta) if source.kind() == io::ErrorKind::PermissionDenied => {
            PrivateFileError::NoAccess {
                path: path.to_owned(),
                owner: meta.uid(),
                mode: meta.mode() & 0o7777,
                euid: euid(),
                source,
            }
        }
        _ => io_error(path)(source),
    }
}

/// Open `path` without following a symbolic link or waiting on a FIFO.
fn open(path: &Path, flags: OFlags, mode: Mode) -> Result<File, PrivateFileError> {
    let flags = flags | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    rustix::fs::open(path, flags, mode)
        .map(File::from)
        .map_err(|errno| open_error(path, errno))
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

/// The directory holding the file at `path`. The database's is the data
/// directory.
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

/// Make the open `file`, found at `path`, private to warden's user.
fn make_private(file: &File, path: &Path) -> Result<(), PrivateFileError> {
    make_private_with(file, path, |file| {
        file.set_permissions(Permissions::from_mode(FILE_MODE))
    })
}

fn make_private_with(
    file: &File,
    path: &Path,
    change_mode: impl FnOnce(&File) -> io::Result<()>,
) -> Result<(), PrivateFileError> {
    let meta = file.metadata().map_err(io_error(path))?;
    if !meta.is_file() {
        return Err(PrivateFileError::NotRegular {
            path: path.to_owned(),
        });
    }
    let mode = meta.mode() & 0o7777;
    if mode & GROUP_AND_OTHER == 0 {
        return Ok(());
    }
    let loose = |source| PrivateFileError::Loose {
        path: path.to_owned(),
        owner: meta.uid(),
        mode,
        euid: euid(),
        source,
    };
    change_mode(file).map_err(loose)?;
    // Some file systems accept the call and keep the mode.
    let after = file.metadata().map_err(io_error(path))?.mode();
    if after & GROUP_AND_OTHER != 0 {
        return Err(loose(io::Error::other("the mode did not change")));
    }
    Ok(())
}

/// Make the existing regular file at `path` private.
pub(crate) fn make_existing_private(path: &Path) -> Result<(), PrivateFileError> {
    let file = open(path, OFlags::RDONLY, Mode::empty())?;
    make_private(&file, path)
}

/// Open the audit log at `path` for reading and appending, creating it if it is
/// missing, and make it private. A new file's name is synced too.
pub(crate) fn open_private_log(path: &Path) -> Result<File, PrivateFileError> {
    let flags = OFlags::RDWR | OFlags::APPEND;
    let file = match open(path, flags, Mode::empty()) {
        Err(PrivateFileError::Io { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            let file = open(path, flags | OFlags::CREATE, Mode::RUSR | Mode::WUSR)?;
            sync_parent(path).map_err(io_error(directory_of(path)))?;
            file
        }
        other => other?,
    };
    make_private(&file, path)?;
    Ok(file)
}

/// Create the database file 0600 if it is missing, and make it and the files
/// `SQLite` keeps next to it private. Must run before `SQLite` opens it: `SQLite`
/// would create the database with the umask's mode, and it gives a new WAL or
/// SHM file the mode of the database, so a private database keeps them private.
#[cfg(test)]
pub(crate) fn prepare_database(db_path: &Path) -> Result<(), PrivateFileError> {
    let flags = OFlags::RDONLY | OFlags::CREATE;
    let file = open(db_path, flags, Mode::RUSR | Mode::WUSR)?;
    make_database_private(&file, db_path)
}

/// [`prepare_database`] for a database that must exist: a missing or empty file is
/// refused.
pub(crate) fn prepare_existing_database(db_path: &Path) -> Result<(), PrivateFileError> {
    let missing = || PrivateFileError::NoDatabase {
        path: db_path.to_owned(),
    };
    let file = open(db_path, OFlags::RDONLY, Mode::empty()).map_err(|e| match e {
        PrivateFileError::Io { source, .. } if source.kind() == io::ErrorKind::NotFound => {
            missing()
        }
        e => e,
    })?;
    make_database_private(&file, db_path)?;
    if file.metadata().map_err(io_error(db_path))?.len() == 0 {
        return Err(missing());
    }
    Ok(())
}

fn make_database_private(file: &File, db_path: &Path) -> Result<(), PrivateFileError> {
    make_private(file, db_path)?;
    // SQLite resolves links in the directories above it, and keeps the
    // companions at the path it gets.
    let real = fs::canonicalize(db_path).map_err(io_error(db_path))?;
    for suffix in DATABASE_COMPANIONS {
        let mut name = OsString::from(real.as_os_str());
        name.push(suffix);
        match make_existing_private(Path::new(&name)) {
            Err(PrivateFileError::Io { source, .. })
                if source.kind() == io::ErrorKind::NotFound => {}
            other => other?,
        }
    }
    Ok(())
}

/// What became of the data directory, when warden can start.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DirectoryState {
    /// It already had no group or other bits.
    Private,
    /// warden removed them.
    Tightened,
    /// Others can read it, but not write to it, and warden left it alone.
    Readable {
        /// Why warden did not or could not change it.
        reason: String,
    },
    /// warden could not find out its mode. Opening the files in it will say
    /// more if that is a problem.
    Unchecked {
        /// What went wrong.
        reason: String,
    },
}

/// Whether `name` is one of warden's files in the data directory: a name in
/// `own`, one of the database's companions, or a temporary file warden makes
/// for one (`.<name>.<hex>.tmp`).
fn is_own_file(name: &OsStr, own: &[&OsStr]) -> bool {
    own.iter().any(|&file| {
        if name == file {
            return true;
        }
        let bytes = name.as_bytes();
        let file = file.as_bytes();
        let companion = bytes.strip_prefix(file).is_some_and(|suffix| {
            DATABASE_COMPANIONS
                .iter()
                .any(|companion| suffix == companion.as_bytes())
        });
        let temporary = bytes
            .strip_prefix(b".")
            .and_then(|rest| rest.strip_prefix(file))
            .and_then(|rest| rest.strip_prefix(b"."))
            .is_some_and(|rest| rest.ends_with(b".tmp"));
        companion || temporary
    })
}

/// Why warden does not call `directory` its own, if it does not.
fn not_warden_s(directory: &Path, owner: u32, euid: u32, own: &[&OsStr]) -> Option<String> {
    if euid == 0 {
        return Some("warden runs as root, so owning it does not show that it is warden's".into());
    }
    if owner != euid {
        return Some(format!(
            "it belongs to uid {owner}, and warden runs as uid {euid}"
        ));
    }
    let entries = match fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(e) => return Some(format!("what is in it cannot be listed: {e}")),
    };
    for entry in entries {
        match entry {
            Ok(entry) if is_own_file(&entry.file_name(), own) => {}
            Ok(_) => return Some("it holds files that are not warden's".into()),
            Err(e) => return Some(format!("what is in it cannot be listed: {e}")),
        }
    }
    None
}

fn tighten_directory(
    directory: &Path,
    own: &[&OsStr],
    euid: u32,
) -> Result<DirectoryState, PrivateFileError> {
    let meta = match fs::metadata(directory) {
        Ok(meta) => meta,
        Err(e) => {
            return Ok(DirectoryState::Unchecked {
                reason: e.to_string(),
            });
        }
    };
    check_directory_owner(directory, meta.uid(), euid)?;
    let mode = meta.mode() & 0o7777;
    if mode & GROUP_AND_OTHER == 0 {
        return Ok(DirectoryState::Private);
    }
    let reason = match not_warden_s(directory, meta.uid(), euid, own) {
        Some(reason) => reason,
        None => match fs::set_permissions(directory, Permissions::from_mode(DIRECTORY_MODE)) {
            Ok(()) => return Ok(DirectoryState::Tightened),
            Err(e) => format!("its mode could not be changed: {e}"),
        },
    };
    if others_can_replace_files(mode) {
        Err(PrivateFileError::DirectoryWritable {
            path: directory.to_owned(),
            mode,
            reason,
        })
    } else {
        Ok(DirectoryState::Readable { reason })
    }
}

fn check_directory_owner(directory: &Path, owner: u32, euid: u32) -> Result<(), PrivateFileError> {
    if owner_can_replace_files(owner, euid) {
        return Err(PrivateFileError::DirectoryOwner {
            path: directory.to_owned(),
            owner,
            euid,
        });
    }
    Ok(())
}

/// Refuse `directory` if someone other than root and the user `euid` can replace
/// what is in it.
fn check_directory(directory: &Path, euid: u32) -> Result<(), PrivateFileError> {
    let meta = fs::metadata(directory).map_err(|source| {
        if source.kind() == io::ErrorKind::NotFound {
            PrivateFileError::DirectoryMissing {
                path: directory.to_owned(),
                euid,
            }
        } else {
            io_error(directory)(source)
        }
    })?;
    check_directory_owner(directory, meta.uid(), euid)?;
    let mode = meta.mode() & 0o7777;
    if others_can_replace_files(mode) {
        return Err(PrivateFileError::DirectoryWritable {
            path: directory.to_owned(),
            mode,
            reason: "it corrects only the directory of WARDEN_DB_PATH".into(),
        });
    }
    Ok(())
}

/// Check the directory of each of `files`, which are warden's files other than the
/// database. Must run after [`tighten_data_directory`], which corrects the
/// one they usually share with it.
///
/// # Errors
/// [`PrivateFileError::DirectoryWritable`] or [`PrivateFileError::DirectoryOwner`]
/// if someone else can replace the files in one,
/// [`PrivateFileError::DirectoryMissing`] if one does not exist, and
/// [`PrivateFileError::Io`] if that cannot be found out: the file could not be
/// opened there either.
pub async fn check_directories(files: &[&Path]) -> Result<(), PrivateFileError> {
    let euid = euid();
    for file in files {
        let directory = directory_of(file).to_owned();
        tokio::task::spawn_blocking(move || check_directory(&directory, euid))
            .await
            .map_err(|e| io_error(directory_of(file))(io::Error::other(e)))??;
    }
    Ok(())
}

/// Make the directory holding the database at `db_path` private if it is clearly
/// warden's (see the module's description). `others` are the paths of warden's
/// other files, which may be in it.
///
/// # Errors
/// [`PrivateFileError::DirectoryWritable`] if others can write to it and warden
/// left it alone, and [`PrivateFileError::DirectoryOwner`] if it belongs to
/// someone other than warden's user and root.
pub async fn tighten_data_directory(
    db_path: &Path,
    others: &[&Path],
) -> Result<DirectoryState, PrivateFileError> {
    let directory = directory_of(db_path).to_owned();
    let names: Vec<OsString> = std::iter::once(db_path)
        .chain(others.iter().copied())
        .filter_map(Path::file_name)
        .map(OsStr::to_owned)
        .collect();
    let euid = euid();
    tokio::task::spawn_blocking(move || {
        let own: Vec<&OsStr> = names.iter().map(OsString::as_os_str).collect();
        tighten_directory(&directory, &own, euid)
    })
    .await
    .map_err(|e| PrivateFileError::Io {
        path: directory_of(db_path).to_owned(),
        source: io::Error::other(e),
    })?
}

#[cfg(test)]
mod tests;
