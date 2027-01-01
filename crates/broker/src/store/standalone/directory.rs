//! Whether the directory of the database's socket can be trusted, before anything connects.

use std::os::unix::fs::MetadataExt as _;
use std::path::Path;

use crate::policy::local::files::{GROUP_OTHER_WRITE, Refusal, open_directory};

/// Whether only root and `owner` can have put a socket into `path`. Each directory above it is
/// root's or that user's, and only a sticky one may be written by others. The last one is that
/// user's alone: in a sticky one, others could still make the socket before the database does.
pub(crate) fn check(path: &Path, owner: u32) -> Result<(), Refusal> {
    // Its parts are looked up from the root, so another path would not be the one that is used.
    if !path.is_absolute() {
        return Err(Refusal::Rule("the path must be absolute, without .."));
    }
    let last = open_directory(path, owner)?
        .metadata()
        .map_err(|error| Refusal::Io(error.kind()))?;
    if last.uid() != owner {
        return Err(Refusal::Rule(
            "does not belong to the user that runs the database",
        ));
    }
    if last.mode() & GROUP_OTHER_WRITE != 0 {
        return Err(Refusal::Rule("can be written by group or others"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::path::{Path, PathBuf};

    use tempfile::TempDir;

    use super::check;
    use crate::policy::local::files::Refusal;

    fn this_user() -> u32 {
        rustix::process::geteuid().as_raw()
    }

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, Permissions::from_mode(mode)).unwrap();
    }

    /// A directory that is there as long as the first value, and its real path.
    fn directory() -> (TempDir, PathBuf) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().canonicalize().unwrap();
        (dir, path)
    }

    fn is_refused(path: &Path, owner: u32) -> bool {
        matches!(check(path, owner), Err(Refusal::Rule(_)))
    }

    #[test]
    fn a_socket_directory_of_another_user_is_refused() {
        let (_dir, path) = directory();
        assert_eq!(check(&path, this_user()), Ok(()));
        assert!(is_refused(&path, this_user() + 1));
    }

    /// Root may own what is above the directory, but the directory itself is the user's.
    #[test]
    fn a_socket_directory_of_root_is_not_the_users() {
        assert!(is_refused(Path::new("/"), this_user()));
    }

    #[test]
    fn a_parent_that_others_can_write_is_refused() {
        let (_dir, parent) = directory();
        let last = parent.join("last");
        fs::create_dir(&last).unwrap();
        chmod(&last, 0o750);
        for open in [0o775, 0o777] {
            chmod(&parent, open);
            assert!(is_refused(&last, this_user()), "{open:o}");
        }
        // In a sticky directory nobody can replace what another user owns.
        chmod(&parent, 0o1777);
        assert_eq!(check(&last, this_user()), Ok(()));
    }

    #[test]
    fn a_socket_directory_that_others_can_write_is_refused() {
        let (_dir, path) = directory();
        for open in [0o770, 0o702, 0o777, 0o1777] {
            chmod(&path, open);
            assert!(is_refused(&path, this_user()), "{open:o}");
        }
        chmod(&path, 0o755);
        assert_eq!(check(&path, this_user()), Ok(()));
    }

    #[test]
    fn a_path_that_is_not_absolute_is_refused() {
        let (_dir, path) = directory();
        assert!(is_refused(path.strip_prefix("/").unwrap(), this_user()));
        assert!(is_refused(Path::new(""), 0));
        assert!(is_refused(&path.join(".."), this_user()));
    }

    #[test]
    fn a_link_on_the_path_is_refused_and_a_missing_directory_is_told_apart() {
        let (_dir, path) = directory();
        fs::create_dir(path.join("real")).unwrap();
        fs::create_dir(path.join("real/last")).unwrap();
        symlink(path.join("real"), path.join("link")).unwrap();
        assert_eq!(check(&path.join("real/last"), this_user()), Ok(()));
        assert!(is_refused(&path.join("link"), this_user()));
        assert!(is_refused(&path.join("link/last"), this_user()));
        assert_eq!(
            check(&path.join("none"), this_user()),
            Err(Refusal::Missing)
        );
    }
}
