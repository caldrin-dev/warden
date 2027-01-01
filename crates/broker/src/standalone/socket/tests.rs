//! Tests of where the control socket is made, and of who is at its other end.

use std::cell::Cell;
use std::fs::{self, Permissions};
use std::io;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
use std::os::unix::net::UnixListener as OtherListener;
use std::path::{Path, PathBuf};

use tempfile::TempDir;
use tokio::io::AsyncReadExt as _;
use tokio::net::{UnixListener, UnixStream};

use super::{Caller, ControlListener, Peer, SocketError, accept_known, user_of};
use crate::serve::Accept as _;
use crate::test_wait::within_hang;

fn this_user() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
}

/// A directory as the installer makes it, there as long as the first value, and its real path.
fn directory() -> (TempDir, PathBuf) {
    let dir = TempDir::new().unwrap();
    let path = dir.path().canonicalize().unwrap();
    chmod(&path, 0o2750);
    (dir, path)
}

fn refusal(path: &Path) -> SocketError {
    match ControlListener::bind(path) {
        Ok(_) => panic!("{path:?} was taken"),
        Err(error) => error,
    }
}

#[test]
fn only_uid_0_is_root() {
    assert_eq!(Peer { uid: 0 }.caller(), Caller::Root);
    for uid in [1, 501, u32::MAX] {
        assert_eq!(Peer { uid }.caller(), Caller::User, "{uid}");
    }
}

#[tokio::test]
async fn the_socket_has_the_directorys_group_and_mode_0660() {
    let (_dir, path) = directory();
    let own = rustix::process::getegid();
    let second = rustix::process::getgroups()
        .unwrap()
        .into_iter()
        .find(|group| *group != own);
    if let Some(second) = second {
        std::os::unix::fs::chown(&path, None, Some(second.as_raw())).unwrap();
        // The change can take the set-group-ID bit away.
        chmod(&path, 0o2750);
    }
    let socket = path.join("control.sock");
    let _listener = ControlListener::bind(&socket).unwrap();
    let made = fs::symlink_metadata(&socket).unwrap();
    assert_eq!(made.gid(), fs::metadata(&path).unwrap().gid());
    assert_eq!(made.uid(), this_user());
    assert_eq!(made.mode() & 0o7777, 0o660);
}

/// On Linux a directory without the set-group-ID bit gives the socket the service's own group,
/// and the callers of the control group could not connect.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_socket_of_another_group_is_refused_and_removed() {
    let (_dir, path) = directory();
    let own = rustix::process::getegid();
    let Some(second) = rustix::process::getgroups()
        .unwrap()
        .into_iter()
        .find(|group| *group != own)
    else {
        return;
    };
    std::os::unix::fs::chown(&path, None, Some(second.as_raw())).unwrap();
    chmod(&path, 0o750);
    let error = refusal(&path.join("control.sock"));
    assert!(matches!(error, SocketError::Group), "{error}");
    assert!(error.to_string().contains("set-group-ID"), "{error}");
    assert!(!path.join("control.sock").exists());
}

#[tokio::test]
async fn an_unsafe_control_directory_is_refused() {
    let (_dir, path) = directory();
    let socket = path.join("control.sock");
    for open in [0o770, 0o755, 0o751, 0o1777] {
        chmod(&path, open);
        let error = refusal(&socket);
        assert!(
            matches!(error, SocketError::Directory(_)),
            "{open:o}: {error}"
        );
        assert!(!socket.exists(), "{open:o}");
    }
    chmod(&path, 0o750);

    let real = path.join("real");
    fs::create_dir(&real).unwrap();
    chmod(&real, 0o750);
    symlink(&real, path.join("link")).unwrap();
    for refused in ["link/control.sock", "none/control.sock"] {
        let error = refusal(&path.join(refused));
        assert!(
            matches!(error, SocketError::Directory(_)),
            "{refused}: {error}"
        );
    }
    drop(ControlListener::bind(&real.join("control.sock")).unwrap());

    // Above the directory nobody else may write either.
    chmod(&path, 0o770);
    let error = refusal(&real.join("control.sock"));
    assert!(matches!(error, SocketError::Directory(_)), "{error}");
}

/// Root's directory: the service would make its socket where it is not the only one to.
#[tokio::test]
async fn a_control_directory_of_another_user_is_refused() {
    let error = refusal(Path::new("/control.sock"));
    assert!(matches!(error, SocketError::Directory(_)), "{error}");
}

#[tokio::test]
async fn a_path_that_no_socket_can_have_is_refused() {
    let (_dir, path) = directory();
    let long = path.join("s".repeat(103 - path.as_os_str().len()));
    assert_eq!(long.as_os_str().len(), 104);
    for refused in [&long, Path::new("control.sock"), Path::new("/")] {
        let error = refusal(refused);
        assert!(matches!(error, SocketError::Path(_)), "{error}");
    }
}

#[tokio::test]
async fn a_socket_left_over_is_replaced() {
    let (_dir, path) = directory();
    let socket = path.join("control.sock");
    // As after a crash: the file stays, and nobody listens.
    drop(OtherListener::bind(&socket).unwrap());
    assert!(socket.exists());
    let _listener = ControlListener::bind(&socket).unwrap();
    UnixStream::connect(&socket).await.unwrap();
}

#[tokio::test]
async fn a_live_socket_is_refused_and_still_answers() {
    let (_dir, path) = directory();
    let socket = path.join("control.sock");
    let other = OtherListener::bind(&socket).unwrap();
    let before = fs::symlink_metadata(&socket).unwrap().ino();
    let error = refusal(&socket);
    assert!(matches!(error, SocketError::InUse), "{error}");
    assert_eq!(fs::symlink_metadata(&socket).unwrap().ino(), before);
    drop(other);
}

/// A service whose queue is full is not one that ended. macOS cannot tell them apart.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_socket_with_a_full_queue_is_not_taken_for_one_left_over() {
    let (_dir, path) = directory();
    let socket = path.join("control.sock");
    let other = tokio::net::UnixSocket::new_stream().unwrap();
    other.bind(&socket).unwrap();
    let _other = other.listen(1).unwrap();
    let mut queued = Vec::new();
    while let Ok(stream) = UnixStream::connect(&socket).await {
        queued.push(stream);
    }
    refusal(&socket);
    assert!(socket.exists());
}

#[tokio::test]
async fn a_file_that_is_no_socket_is_refused_and_kept() {
    let (_dir, path) = directory();
    let file = path.join("control.sock");
    fs::write(&file, "kept").unwrap();
    let error = refusal(&file);
    assert!(matches!(error, SocketError::NotASocket), "{error}");
    assert_eq!(fs::read_to_string(&file).unwrap(), "kept");

    // Nor is a link followed, to a socket that nobody listens on either.
    let real = path.join("real.sock");
    drop(OtherListener::bind(&real).unwrap());
    let link = path.join("link.sock");
    symlink(&real, &link).unwrap();
    let error = refusal(&link);
    assert!(matches!(error, SocketError::NotASocket), "{error}");
    assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
    assert!(real.exists());
}

#[tokio::test]
async fn an_ended_service_removes_its_own_socket_only() {
    let (_dir, path) = directory();
    let socket = path.join("control.sock");
    drop(ControlListener::bind(&socket).unwrap());
    assert!(!socket.exists());

    let first = ControlListener::bind(&socket).unwrap();
    // Kept under another name, so that the new file cannot get its inode.
    fs::rename(&socket, path.join("first.sock")).unwrap();
    let _other = OtherListener::bind(&socket).unwrap();
    drop(first);
    assert!(socket.exists());
}

/// Whoever connects is who the kernel says, and a connection that it says nothing of is closed.
#[tokio::test]
async fn a_caller_that_the_kernel_does_not_name_is_closed() {
    let (_dir, path) = directory();
    let socket = path.join("control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let mut nameless = UnixStream::connect(&socket).await.unwrap();
    let _named = UnixStream::connect(&socket).await.unwrap();
    let asked = Cell::new(0);
    let identify = |stream: &UnixStream| {
        asked.set(asked.get() + 1);
        if asked.get() == 1 {
            return Err(io::Error::from(io::ErrorKind::NotConnected));
        }
        user_of(stream)
    };
    let (_stream, peer) = within_hang("the next caller", accept_known(&listener, identify))
        .await
        .unwrap();
    assert_eq!(peer, Peer { uid: this_user() });
    let read = within_hang("the end of the first", nameless.read(&mut [0; 1])).await;
    assert_eq!(read.unwrap(), 0);
}

#[tokio::test]
async fn a_connection_says_which_user_made_it() {
    let (_dir, path) = directory();
    let socket = path.join("control.sock");
    let mut listener = ControlListener::bind(&socket).unwrap();
    let _caller = UnixStream::connect(&socket).await.unwrap();
    let (_stream, peer) = within_hang("the caller", listener.accept()).await.unwrap();
    assert_eq!(peer, Peer { uid: this_user() });
}
