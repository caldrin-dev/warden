//! The control socket: a Unix socket that the service makes for the programs of its own host.

use std::ffi::{OsStr, OsString};
use std::fs::{File, TryLockError};
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use futures_util::FutureExt as _;
use rustix::fs::{AtFlags, FileType, Mode, OFlags, Stat, chmodat, openat, statat, unlinkat};
use rustix::io::Errno;
use serde::Serialize;
use tokio::net::{UnixListener, UnixStream};

use crate::policy::local::files::{Refusal, open_directory};
use crate::serve::Accept;

/// Longest path of a socket. macOS takes no longer one.
const LONGEST_PATH: usize = 103;

/// Whether a socket can be made at `path`, as far as its text says.
pub(crate) fn check_path(path: &Path) -> Result<(), &'static str> {
    let is_usable = path.is_absolute()
        && path.file_name().is_some()
        && path.as_os_str().as_bytes().len() <= LONGEST_PATH;
    if is_usable {
        Ok(())
    } else {
        Err("must be the absolute path of a socket, of at most 103 bytes")
    }
}

/// What a caller is to the service. Being `root` is not being the administrator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Caller {
    Root,
    User,
}

/// Who is at the other end: the user ID that the kernel gave.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Peer {
    uid: u32,
}

impl Peer {
    pub(crate) fn caller(self) -> Caller {
        if self.uid == 0 {
            Caller::Root
        } else {
            Caller::User
        }
    }
}

/// Why there is no control socket. No text names a path.
#[derive(Debug, thiserror::Error)]
pub(crate) enum SocketError {
    #[error("the path of the control socket {0}")]
    Path(&'static str),
    /// Of the directory, or of one above it.
    #[error("the directory of the control socket cannot be used: {0}")]
    Directory(Refusal),
    #[error("another service is using this path for its control socket: stop that one first")]
    Taken,
    /// Of the lock file.
    #[error("the lock file next to the control socket cannot be used: {0}")]
    Lock(Refusal),
    #[error(
        "something answers on the control socket already, so another service runs: stop that one \
         first"
    )]
    InUse,
    #[error(
        "it cannot be told whether another service answers on the control socket ({0}), so the \
         socket is left as it is"
    )]
    Unclear(io::ErrorKind),
    #[error(
        "the path of the control socket holds something that is not a socket, which is left as it \
         is: move it away, or name another path"
    )]
    NotASocket,
    #[error(
        "the control socket did not get the group of its directory: set the set-group-ID bit of \
         the directory, with mode 2750"
    )]
    Group,
    #[error("the control socket does not have the owner and the mode that it was made with")]
    Changed,
    #[error("{doing} the control socket failed: {kind}")]
    Io {
        doing: &'static str,
        kind: io::ErrorKind,
    },
}

impl SocketError {
    fn io(doing: &'static str) -> impl Fn(Errno) -> Self {
        move |errno| Self::Io {
            doing,
            kind: io::Error::from(errno).kind(),
        }
    }
}

/// The control socket, whose file goes when this does.
pub(crate) struct ControlListener {
    /// Before the listener, as fields are dropped in this order: while the socket is open, no
    /// other file can have its inode, by which the file to remove is known.
    file: SocketFile,
    listener: UnixListener,
}

/// The file of a socket that this process made.
struct SocketFile {
    /// Held open, so that what is looked at and removed is in the directory that was checked.
    directory: File,
    name: OsString,
    /// What was made there.
    made: Stat,
    /// The lock of [`lock_the_path`], held until the file is removed.
    _lock: File,
}

impl ControlListener {
    /// Make the control socket at `path`, in a directory that only this user can write to and
    /// only its group can enter. The mode of the file and that directory are what decides who
    /// can connect.
    ///
    /// # Errors
    /// The directory is not such a one, another service uses the path, or the socket did not get
    /// the group of the directory. What was there is as it was, but for a socket that was left
    /// over, which can be gone. Of this try the lock file stays, and the new socket if it could
    /// not be looked at or removed: the next start replaces that one.
    pub(crate) fn bind(path: &Path) -> Result<Self, SocketError> {
        check_path(path).map_err(SocketError::Path)?;
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            return Err(SocketError::Path("must name a file in a directory"));
        };
        let (directory, group) = open_control_directory(parent)?;
        // Without what the text of `path` may have after the name, such as a slash.
        let path = parent.join(name);
        let lock = lock_the_path(&directory, name)?;
        remove_left_over(&directory, name, &path)?;
        // Until the mode is set, the directory keeps out all but its group.
        let listener = UnixListener::bind(&path).map_err(|error| SocketError::Io {
            doing: "making",
            kind: error.kind(),
        })?;
        let made = look_at(&directory, name).map_err(SocketError::io("looking at"))?;
        // From here on an error removes the file.
        let bound = Self {
            file: SocketFile {
                directory,
                name: name.to_owned(),
                made,
                _lock: lock,
            },
            listener,
        };
        bound.file.let_the_group_in(group)?;
        Ok(bound)
    }
}

/// Open the directory of the control socket: this user's, which its group cannot write to and
/// others cannot enter. Returns it and its group.
fn open_control_directory(path: &Path) -> Result<(File, u32), SocketError> {
    let uid = rustix::process::geteuid().as_raw();
    let directory = open_directory(path, uid).map_err(SocketError::Directory)?;
    let meta = directory
        .metadata()
        .map_err(|error| SocketError::Directory(Refusal::Io(error.kind())))?;
    if meta.uid() != uid {
        return Err(SocketError::Directory(Refusal::Rule(
            "it does not belong to the user that runs this service",
        )));
    }
    if meta.mode() & 0o027 != 0 {
        return Err(SocketError::Directory(Refusal::Rule(
            "its group can write to it, or others can open it: its mode must be 0750, or 2750",
        )));
    }
    Ok((directory, meta.gid()))
}

/// Take the lock that says that the socket `name` in `directory` is this service's: an exclusive
/// one on the file `name.lock` next to it, until what this returns is dropped. The system ends it
/// with the process, also after a crash. The file is never deleted, or two services could hold
/// the lock on two files of that name. The directory is not locked itself, as its group can open
/// it, and could then keep every service from starting.
fn lock_the_path(directory: &File, name: &OsStr) -> Result<File, SocketError> {
    let mut lock_name = name.to_owned();
    lock_name.push(".lock");
    let flags =
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let io = |error: io::Error| SocketError::Lock(Refusal::Io(error.kind()));
    let rule = |reason| SocketError::Lock(Refusal::Rule(reason));
    let lock = openat(directory, &lock_name, flags, Mode::RUSR | Mode::WUSR)
        .map(File::from)
        .map_err(|errno| match errno {
            Errno::LOOP => rule("it is a symbolic link"),
            other => io(other.into()),
        })?;
    let meta = lock.metadata().map_err(io)?;
    if !meta.is_file() {
        return Err(rule("it is not a regular file"));
    }
    if meta.uid() != rustix::process::geteuid().as_raw() {
        return Err(rule(
            "it does not belong to the user that runs this service",
        ));
    }
    if meta.mode() & 0o077 != 0 {
        return Err(rule("others can open it: its mode must be 0600"));
    }
    match lock.try_lock() {
        Ok(()) => Ok(lock),
        Err(TryLockError::WouldBlock) => Err(SocketError::Taken),
        Err(TryLockError::Error(error)) => Err(io(error)),
    }
}

fn look_at(directory: &File, name: &OsStr) -> Result<Stat, Errno> {
    statat(directory, name, AtFlags::SYMLINK_NOFOLLOW)
}

/// Remove the socket of a service that ended without doing so, if there is one at `path`, which
/// is `name` in `directory`. The caller holds the lock of the path, so no service that lives made
/// it. Only this user can change that directory, so nobody puts another file there in between.
fn remove_left_over(directory: &File, name: &OsStr, path: &Path) -> Result<(), SocketError> {
    let there = match look_at(directory, name) {
        Err(Errno::NOENT) => return Ok(()),
        there => there.map_err(SocketError::io("looking at"))?,
    };
    if FileType::from_raw_mode(there.st_mode) != FileType::Socket {
        return Err(SocketError::NotASocket);
    }
    // Another program, which takes no lock, may still listen there. To connect to a Unix socket
    // never waits for the other end: a refusal is there at once. macOS also refuses where the
    // queue is full. A service of warden is not replaced for that, as it holds the lock.
    match UnixStream::connect(path).now_or_never() {
        Some(Err(error)) if error.kind() == io::ErrorKind::ConnectionRefused => {
            unlinkat(directory, name, AtFlags::empty()).map_err(SocketError::io("replacing"))
        }
        Some(Err(error)) => Err(SocketError::Unclear(error.kind())),
        Some(Ok(_)) | None => Err(SocketError::InUse),
    }
}

impl SocketFile {
    /// Give the file its mode, and check that it has that, its owner, and `group`, which is that
    /// of the directory.
    fn let_the_group_in(&self, group: u32) -> Result<(), SocketError> {
        let mode = Mode::RUSR | Mode::WUSR | Mode::RGRP | Mode::WGRP;
        chmodat(&self.directory, &self.name, mode, AtFlags::empty())
            .map_err(SocketError::io("setting the mode of"))?;
        let now = look_at(&self.directory, &self.name).map_err(SocketError::io("looking at"))?;
        if !self.is_it(&now)
            || FileType::from_raw_mode(now.st_mode) != FileType::Socket
            || Mode::from_raw_mode(now.st_mode) != mode
            || now.st_uid != rustix::process::geteuid().as_raw()
        {
            return Err(SocketError::Changed);
        }
        if now.st_gid != group {
            return Err(SocketError::Group);
        }
        Ok(())
    }

    fn is_it(&self, there: &Stat) -> bool {
        (there.st_dev, there.st_ino) == (self.made.st_dev, self.made.st_ino)
    }
}

impl Drop for SocketFile {
    /// Remove the file, unless another one took its place.
    fn drop(&mut self) {
        if look_at(&self.directory, &self.name).is_ok_and(|there| self.is_it(&there)) {
            // One that stays is removed by the next start, as after a crash.
            let _ = unlinkat(&self.directory, &self.name, AtFlags::empty());
        }
    }
}

/// The next connection whose caller `identify` can tell. Any other is closed, and the next one
/// is looked at without a pause: a caller must not be able to hold up the others that way.
async fn accept_known(
    listener: &UnixListener,
    identify: impl Fn(&UnixStream) -> io::Result<u32>,
) -> io::Result<(UnixStream, Peer)> {
    loop {
        let (stream, _) = listener.accept().await?;
        if let Ok(uid) = identify(&stream) {
            return Ok((stream, Peer { uid }));
        }
    }
}

fn user_of(stream: &UnixStream) -> io::Result<u32> {
    Ok(stream.peer_cred()?.uid())
}

impl Accept for ControlListener {
    type Io = UnixStream;
    type Peer = Peer;

    async fn accept(&mut self) -> io::Result<(UnixStream, Peer)> {
        accept_known(&self.listener, user_of).await
    }

    fn is_reserved(peer: &Peer) -> bool {
        peer.caller() == Caller::Root
    }
}

#[cfg(test)]
mod tests;
