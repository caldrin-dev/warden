//! The real git for tests.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::Command;
use std::sync::LazyLock;

/// The `PATH` with the directory of git itself first. On macOS, `/usr/bin/git` only looks up
/// which git to run, which takes several times as long as most runs of git, and much longer
/// with a `HOME` that is new, as the one of a test is.
///
/// # Panics
/// If this process has a `PATH` that no directory can be added to.
#[must_use]
pub fn path() -> OsString {
    static PATH: LazyLock<OsString> = LazyLock::new(|| {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let dirs = std::env::split_paths(&path);
        std::env::join_paths(directory().into_iter().chain(dirs)).expect("a PATH")
    });
    PATH.clone()
}

/// The directory of the git that `/usr/bin/git` runs, if there is such a git.
#[must_use]
pub fn directory() -> Option<PathBuf> {
    static DIRECTORY: LazyLock<Option<PathBuf>> = LazyLock::new(|| {
        if !cfg!(target_os = "macos") {
            return None;
        }
        let developer = Command::new("/usr/bin/xcode-select")
            .arg("--print-path")
            .output()
            .ok()?;
        let developer = String::from_utf8(developer.stdout).ok()?;
        let directory = PathBuf::from(developer.trim_end()).join("usr/bin");
        directory.join("git").is_file().then_some(directory)
    });
    DIRECTORY.clone()
}
