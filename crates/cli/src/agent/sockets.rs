//! Where the sockets of per-grant agents go.

use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Result, ensure};
use warden_broker_proto::Id;

use super::state_dir_path;

/// Longest Unix socket path, NUL excluded, accepted everywhere (macOS
/// `sun_path` holds 104 bytes; Linux 108).
const MAX_SOCKET_PATH: usize = 103;

/// How many characters of a grant's id its socket is named after.
const SOCKET_ID_LEN: usize = 12;

/// Where agent sockets go, without creating or changing anything. On macOS,
/// where `$TMPDIR` is private to the user, `$TMPDIR/warden-<uid>`. Elsewhere
/// `/tmp` is shared, so that another user could take the name first, and
/// systemd removes `$XDG_RUNTIME_DIR` at logout, with the sockets of live
/// grants: `sockets` in the state directory. Only if that path is too long for
/// a socket, `$XDG_RUNTIME_DIR/warden`, when the variable names a directory
/// only this user can write to.
///
/// # Errors
/// As [`state_dir_path`].
pub(crate) fn socket_dir() -> Result<PathBuf> {
    let private_temp = cfg!(target_os = "macos").then(std::env::temp_dir);
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    Ok(choose_socket_dir(
        private_temp.as_deref(),
        &state_dir_path()?,
        runtime.as_deref(),
    ))
}

/// [`socket_dir`] for the given temporary directory (when it is private to the
/// user), state directory and `$XDG_RUNTIME_DIR`.
fn choose_socket_dir(private_temp: Option<&Path>, state: &Path, runtime: Option<&Path>) -> PathBuf {
    if let Some(temp) = private_temp {
        return sockets_in_temp(temp);
    }
    let in_state = sockets_in_state(state);
    match runtime {
        Some(runtime) if !holds_socket_paths(&in_state) && is_own_dir(runtime) => {
            sockets_in_runtime(runtime)
        }
        _ => in_state,
    }
}

/// Every directory the socket of a grant made here can be in, whichever version
/// of the CLI made it: the ones [`socket_dir`] chooses from, and
/// `$TMPDIR/warden-<uid>`, which older versions used on every system.
///
/// # Errors
/// As [`state_dir_path`].
pub(super) fn known_socket_dirs() -> Result<Vec<PathBuf>> {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    Ok(own_socket_dirs(
        &std::env::temp_dir(),
        &state_dir_path()?,
        runtime.as_deref(),
    ))
}

/// [`known_socket_dirs`] for the given temporary directory, state directory and
/// `$XDG_RUNTIME_DIR`. The temporary directory can be shared, so a directory that
/// is missing, or that another user can write to, is left out.
fn own_socket_dirs(temp: &Path, state: &Path, runtime: Option<&Path>) -> Vec<PathBuf> {
    let mut dirs = vec![sockets_in_state(state), sockets_in_temp(temp)];
    dirs.extend(runtime.map(sockets_in_runtime));
    dirs.retain(|dir| is_own_dir(dir));
    dirs
}

fn sockets_in_state(state: &Path) -> PathBuf {
    state.join("sockets")
}

fn sockets_in_runtime(runtime: &Path) -> PathBuf {
    runtime.join("warden")
}

fn sockets_in_temp(temp: &Path) -> PathBuf {
    temp.join(format!("warden-{}", rustix::process::getuid().as_raw()))
}

/// Whether the path of a socket in `sockets` is short enough: every one is
/// named `<SOCKET_ID_LEN characters>.sock`.
fn holds_socket_paths(sockets: &Path) -> bool {
    sockets.as_os_str().len() + "/".len() + SOCKET_ID_LEN + ".sock".len() <= MAX_SOCKET_PATH
}

/// Whether `dir` is the absolute path of a directory that belongs to this user
/// and that no other user can write to.
pub(crate) fn is_own_dir(dir: &Path) -> bool {
    dir.is_absolute()
        && fs::metadata(dir).is_ok_and(|meta| {
            meta.is_dir()
                && meta.uid() == rustix::process::getuid().as_raw()
                && meta.mode() & 0o022 == 0
        })
}

/// Socket path for `grant_id` under `sockets`.
pub(super) fn socket_path(sockets: &Path, grant_id: &Id) -> Result<PathBuf> {
    let socket = sockets.join(format!("{}.sock", &grant_id.as_str()[..SOCKET_ID_LEN]));
    ensure!(
        socket.as_os_str().len() <= MAX_SOCKET_PATH,
        "agent socket path {} is longer than {MAX_SOCKET_PATH} bytes; set {} to a shorter \
         directory of your own that no other user can write to",
        socket.display(),
        if cfg!(target_os = "macos") {
            "TMPDIR"
        } else {
            "XDG_RUNTIME_DIR"
        }
    );
    Ok(socket)
}

#[cfg(test)]
mod tests;
