//! The state directory and what is in it. It is opened once, without following a link, and all else
//! is reached through that descriptor: what was checked is what is read, written or deleted. This
//! blocks.

use std::ffi::CString;
use std::fs::{File, Metadata};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use rustix::fs::{
    AtFlags, Dir, FileType, Mode, OFlags, fchmod, mkdirat, openat, renameat, statat, unlinkat,
};
use rustix::io::Errno;
use warden_broker_proto::Id;
use zeroize::Zeroizing;

use super::{Fault, Keys, KeysError, Remedy, new_files};
use crate::audit::Position;
use crate::policy::local::files::{Refusal, open_directory, open_regular};

/// Largest file with a key. Each is less than a tenth of it.
const MAX_KEY_BYTES: usize = 4096;

/// Largest mark. It grows by 67 bytes with each `audit accept`, so this is enough for more than 900
/// of them. Warden writes no larger one, as it could not read it again.
const MAX_MARK_BYTES: usize = 64 * 1024;

/// What the name of a directory starts with until all of it is written.
const UNFINISHED: &str = ".new-";

/// The mode bits of a directory and of a file that are the service's alone.
const DIRECTORY_MODE: u32 = 0o700;
const FILE_MODE: u32 = 0o600;

/// The mode bits that let another user do anything.
const OF_OTHERS: u32 = 0o077;

/// Something in the state directory, and what to say where it cannot be used. An error of the
/// system that can pass is [`KeysError::Files`] instead.
struct Item {
    missing: &'static str,
    /// What that means: a key that is gone is lost, and a directory can be made.
    if_missing: fn(&'static str) -> KeysError,
    not_safe: &'static str,
    /// Whether who can read it can read a key.
    holds_a_key: bool,
}

const STATE: Item = Item {
    missing: "the state directory does not exist: make it, or bring it back with the keys in it if \
              warden ran before",
    if_missing: |missing| KeysError::Refused(Fault::new(missing, Remedy::BringBack)),
    not_safe: "the state directory must belong to the service's user with mode 0700, and nobody \
               else may be able to replace it: each directory above it belongs to that user or \
               root, no other can write there, and no part of the path is a symbolic link",
    // The directories in it have modes of their own.
    holds_a_key: false,
};
const KEYS: Item = Item {
    missing: "the directory with the keys of this deployment is missing",
    if_missing: KeysError::Lost,
    not_safe: "the directory with the keys must be a real directory that belongs to the service's \
               user, with mode 0700",
    holds_a_key: true,
};
const FORMER: Item = Item {
    missing: "the directory of a former deployment is missing",
    if_missing: |missing| KeysError::Refused(missing.into()),
    not_safe: "what is left of a former deployment, or of a start that was cut short, must be a \
               real directory that belongs to the service's user and that it can read, or the \
               service does not delete it",
    // None that is in use.
    holds_a_key: false,
};
const RECEIPT: Item = Item {
    missing: "receipt.key is missing",
    if_missing: KeysError::Lost,
    not_safe: "receipt.key must be a regular file that belongs to the service's user, with mode \
               0600 and no second name",
    holds_a_key: true,
};
const LISTENER: Item = Item {
    missing: "listener.key is missing",
    if_missing: KeysError::Lost,
    not_safe: "listener.key must be a regular file that belongs to the service's user, with mode \
               0600 and no second name",
    holds_a_key: true,
};
const MARK: Item = Item {
    missing: "the file mark, which says how far the audit log had come, is missing beside the keys",
    if_missing: KeysError::Lost,
    not_safe: "the file mark beside the keys must be a regular file that belongs to the service's \
               user, with mode 0600 and no second name",
    holds_a_key: false,
};

const RECEIPT_FILE: &str = "receipt.key";
const LISTENER_FILE: &str = "listener.key";
const MARK_FILE: &str = "mark";

/// The next mark, until all of it is written.
const NEXT_MARK_FILE: &str = "mark.new";

impl Item {
    /// Why it cannot be used after `refusal`. `is_open` says whether another user could read it.
    fn refused(&self, refusal: Refusal, is_open: impl FnOnce() -> bool) -> KeysError {
        match refusal {
            Refusal::Missing => (self.if_missing)(self.missing),
            Refusal::Rule(_) | Refusal::Io(io::ErrorKind::PermissionDenied) => {
                self.not_safe(is_open())
            }
            Refusal::Io(kind) => KeysError::Files(kind.into()),
        }
    }

    fn not_safe(&self, is_open: bool) -> KeysError {
        let remedy = if self.holds_a_key && is_open {
            Remedy::MayBeCopied
        } else {
            Remedy::Correct
        };
        KeysError::Refused(Fault::new(self.not_safe, remedy))
    }

    fn safe_if(&self, is_safe: bool) -> Result<(), KeysError> {
        if is_safe {
            Ok(())
        } else {
            Err(self.not_safe(false))
        }
    }

    /// That what has `meta` belongs to this user and has exactly `mode`.
    fn check_own(&self, meta: &Metadata, mode: u32) -> Result<(), KeysError> {
        if is_own(meta) && meta.mode() & 0o7777 == mode {
            Ok(())
        } else {
            Err(self.not_safe(!is_own(meta) || meta.mode() & OF_OTHERS != 0))
        }
    }

    /// Open the directory `name` in `parent`, and give what it is.
    fn open_directory(&self, parent: &File, name: &str) -> Result<(File, Metadata), KeysError> {
        let directory = openat(parent, name, to_list(), Mode::empty())
            .map(File::from)
            .map_err(|errno| self.refused(errno.into(), || is_open_to_others(parent, name)))?;
        let meta = directory.metadata().map_err(KeysError::Files)?;
        Ok((directory, meta))
    }

    /// All of the file `name` in `directory`, which has at most `max_bytes`, in memory that is
    /// wiped. It is allocated once at its largest, so that growing it leaves no copy of a key
    /// behind.
    fn read(
        &self,
        directory: &File,
        name: &str,
        max_bytes: usize,
    ) -> Result<Zeroizing<Vec<u8>>, KeysError> {
        let (file, meta) = open_regular(directory, Path::new(name))
            .map_err(|refusal| self.refused(refusal, || is_open_to_others(directory, name)))?;
        self.check_own(&meta, FILE_MODE)?;
        self.safe_if(meta.nlink() == 1)?;
        let mut content = Zeroizing::new(Vec::with_capacity(max_bytes + 1));
        let most = u64::try_from(max_bytes).map_or(u64::MAX, |bytes| bytes + 1);
        file.take(most)
            .read_to_end(&mut content)
            .map_err(KeysError::Files)?;
        if content.len() > max_bytes {
            return Err(KeysError::Lost(
                "a file with a key, or the mark beside them, is larger than warden makes one",
            ));
        }
        Ok(content)
    }
}

fn is_own(meta: &Metadata) -> bool {
    meta.uid() == rustix::process::geteuid().as_raw()
}

/// Whether the file or directory `name` in `parent`, which the service could not open, is one that
/// another user could. The mode of a link says nothing of what it leads to.
fn is_open_to_others(parent: &File, name: &str) -> bool {
    statat(parent, name, AtFlags::SYMLINK_NOFOLLOW).is_ok_and(|found| {
        let is_own = found.st_uid == rustix::process::geteuid().as_raw();
        let mode = Mode::from_raw_mode(found.st_mode);
        FileType::from_raw_mode(found.st_mode) != FileType::Symlink
            && (!is_own || mode.intersects(Mode::RWXG | Mode::RWXO))
    })
}

/// How a directory is opened whose entries are listed.
fn to_list() -> OFlags {
    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC
}

/// Why a change in the state directory failed. Waiting does not give a right.
fn not_changed(error: impl Into<io::Error>) -> KeysError {
    let error = error.into();
    if error.kind() == io::ErrorKind::PermissionDenied {
        KeysError::Refused("the service may not change what is in its state directory".into())
    } else {
        KeysError::Files(error)
    }
}

/// Every name in `directory`.
fn all_names(directory: &File) -> Result<Vec<CString>, KeysError> {
    let failed = |errno: Errno| KeysError::Files(errno.into());
    // One of its own, as listing moves the place in it.
    let listed = openat(directory, ".", to_list(), Mode::empty()).map_err(failed)?;
    let mut names = Vec::new();
    for entry in Dir::new(listed).map_err(failed)? {
        let entry = entry.map_err(failed)?;
        let name = entry.file_name();
        if name != c"." && name != c".." {
            names.push(name.to_owned());
        }
    }
    // So that what is reported does not change from one try to the next.
    names.sort_unstable();
    Ok(names)
}

/// The names in `directory` that are text. Warden makes no others, so in the state directory the
/// rest is not the service's.
fn names(directory: &File) -> Result<Vec<String>, KeysError> {
    Ok(all_names(directory)?
        .into_iter()
        .filter_map(|name| name.into_string().ok())
        .collect())
}

fn id_in(name: &str) -> Option<Id> {
    Id::try_from(name.to_owned()).ok()
}

/// The state directory, open.
pub(in crate::standalone) struct StateDirectory(File);

impl StateDirectory {
    /// Open the one at `path`, which must be this user's alone.
    pub(in crate::standalone) fn open(path: &Path) -> Result<Self, KeysError> {
        let euid = rustix::process::geteuid().as_raw();
        let directory =
            open_directory(path, euid).map_err(|refusal| STATE.refused(refusal, || false))?;
        let meta = directory.metadata().map_err(KeysError::Files)?;
        STATE.check_own(&meta, DIRECTORY_MODE)?;
        Ok(Self(directory))
    }

    /// The deployments for which there is something here, whatever it is. Any other name is not
    /// the service's.
    pub(super) fn deployments(&self) -> Result<Vec<Id>, KeysError> {
        Ok(names(&self.0)?
            .iter()
            .filter_map(|name| id_in(name))
            .collect())
    }

    /// Delete what a first start left that was cut short before the directory had its name. No key
    /// in it was ever used.
    pub(super) fn remove_unfinished(&self) -> Result<(), KeysError> {
        for name in names(&self.0)? {
            if name.strip_prefix(UNFINISHED).and_then(id_in).is_some() {
                self.remove(&name)?;
            }
        }
        Ok(())
    }

    /// That [`Self::remove_former`] can delete the directory of `id`, as far as can be told.
    pub(super) fn check_former(&self, id: &Id) -> Result<(), KeysError> {
        files_in(&self.open_to_remove(id.as_str())?).map(drop)
    }

    /// Delete the directory of `id` with the secrets in it.
    pub(super) fn remove_former(&self, id: &Id) -> Result<(), KeysError> {
        self.remove(id.as_str())
    }

    /// Any mode does with which the service can read it: secrets that were opened to others are the
    /// last to keep. It gets the mode that the deletion needs, which fails where the disk cannot be
    /// written, as the deletion would.
    fn open_to_remove(&self, name: &str) -> Result<File, KeysError> {
        let (directory, meta) = FORMER.open_directory(&self.0, name)?;
        FORMER.safe_if(is_own(&meta))?;
        fchmod(&directory, Mode::RWXU).map_err(not_changed)?;
        Ok(directory)
    }

    /// Delete the directory `name` and the files in it. The directory goes last, so that one that
    /// is cut short is found again.
    fn remove(&self, name: &str) -> Result<(), KeysError> {
        let directory = self.open_to_remove(name)?;
        for file in files_in(&directory)? {
            unlinkat(&directory, &file, AtFlags::empty()).map_err(not_changed)?;
        }
        directory.sync_all().map_err(KeysError::Files)?;
        unlinkat(&self.0, name, AtFlags::REMOVEDIR).map_err(not_changed)?;
        self.sync()
    }

    /// Make new keys for `id`, with `mark` beside them, whole or not at all: the directory gets its
    /// name once the disk has all that is in it.
    pub(super) fn make(&self, id: &Id, mark: &Position) -> Result<(), KeysError> {
        let (receipt, listener) = new_files()?;
        let unfinished = format!("{UNFINISHED}{id}");
        mkdirat(&self.0, &unfinished, Mode::RWXU).map_err(not_changed)?;
        let directory = openat(&self.0, &unfinished, to_list(), Mode::empty())
            .map(File::from)
            .map_err(not_changed)?;
        // Whatever the umask is.
        fchmod(&directory, Mode::RWXU).map_err(not_changed)?;
        write(&directory, RECEIPT_FILE, receipt.as_bytes())?;
        write(&directory, LISTENER_FILE, listener.as_ref())?;
        write(&directory, MARK_FILE, &mark_content(mark)?)?;
        directory.sync_all().map_err(KeysError::Files)?;
        renameat(&self.0, &unfinished, &self.0, id.as_str()).map_err(not_changed)
    }

    /// See that the disk has the names in here. Without that, a power cut could still take new
    /// keys away, also those of a start that ended just after [`Self::make`].
    pub(super) fn sync(&self) -> Result<(), KeysError> {
        self.0.sync_all().map_err(KeysError::Files)
    }

    /// The directory of `id`, which is in use.
    pub(in crate::standalone) fn own(&self, id: &Id) -> Result<OwnDirectory, KeysError> {
        let (directory, meta) = KEYS.open_directory(&self.0, id.as_str())?;
        KEYS.check_own(&meta, DIRECTORY_MODE)?;
        Ok(OwnDirectory(directory))
    }
}

/// The directory of the deployment in use, open.
pub(in crate::standalone) struct OwnDirectory(File);

impl OwnDirectory {
    /// The keys.
    pub(super) fn keys(&self) -> Result<Keys, KeysError> {
        let receipt = RECEIPT.read(&self.0, RECEIPT_FILE, MAX_KEY_BYTES)?;
        let listener = LISTENER.read(&self.0, LISTENER_FILE, MAX_KEY_BYTES)?;
        Keys::parse(&receipt, listener)
    }

    /// The stored mark.
    pub(in crate::standalone) fn mark(&self) -> Result<Position, KeysError> {
        let content = MARK.read(&self.0, MARK_FILE, MAX_MARK_BYTES)?;
        Position::parse(&content).ok_or(KeysError::Lost(
            "the file mark beside the keys does not say how far the audit log had come",
        ))
    }

    /// Put `mark` in place of the stored one. Whatever fails can pass, a right that is missing
    /// too: the stored one was read, so a service that runs goes on with it.
    pub(in crate::standalone) fn replace_mark(&self, mark: &Position) -> Result<(), KeysError> {
        let content = mark_content(mark)?;
        let replace = || {
            match unlinkat(&self.0, NEXT_MARK_FILE, AtFlags::empty()) {
                Ok(()) | Err(Errno::NOENT) => {}
                Err(errno) => return Err(errno.into()),
            }
            create(&self.0, NEXT_MARK_FILE, &content)?;
            renameat(&self.0, NEXT_MARK_FILE, &self.0, MARK_FILE)?;
            self.0.sync_all()
        };
        replace().map_err(KeysError::Files)
    }
}

/// What the file of `mark` holds. One that would be too large is an error, and not made smaller: a
/// log that it leaves out could be used again.
fn mark_content(mark: &Position) -> Result<Vec<u8>, KeysError> {
    let content = serde_json::to_vec(mark).map_err(|error| KeysError::Files(error.into()))?;
    if content.len() > MAX_MARK_BYTES {
        return Err(KeysError::Files(io::ErrorKind::FileTooLarge.into()));
    }
    Ok(content)
}

/// The names in `directory`, which the service deletes. Warden makes files alone there, with names
/// that are text. Anything else is refused, and not left out: the directory could then never be
/// deleted.
fn files_in(directory: &File) -> Result<Vec<CString>, KeysError> {
    let names = all_names(directory)?;
    for name in &names {
        if name.to_str().is_err() {
            return Err(KeysError::Refused(
                "what is left of a former deployment, or of a start that was cut short, has a \
                 file in it that warden did not make, as its name is not text"
                    .into(),
            ));
        }
        let found = statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|errno| KeysError::Files(errno.into()))?;
        if FileType::from_raw_mode(found.st_mode) == FileType::Directory {
            return Err(KeysError::Refused(
                "what is left of a former deployment, or of a start that was cut short, has a \
                 directory in it that warden did not make"
                    .into(),
            ));
        }
    }
    Ok(names)
}

/// [`create`], where a right that is missing is refused.
fn write(directory: &File, name: &str, content: &[u8]) -> Result<(), KeysError> {
    create(directory, name, content).map_err(not_changed)
}

/// Write the new file `name` in `directory`, and sync it.
fn create(directory: &File, name: &str, content: &[u8]) -> io::Result<()> {
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mode = Mode::RUSR | Mode::WUSR;
    let mut file = File::from(openat(directory, name, flags, mode)?);
    fchmod(&file, mode)?;
    file.write_all(content)?;
    file.sync_all()
}
