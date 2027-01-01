//! Where settings are read from: the environment, and for a secret the file
//! its `*_FILE` variable names.
//!
//! A secret read from a file is held here in memory that is wiped, and is only
//! lent out: [`Settings::get`] never returns one. A token stays in such memory.
//! A webhook or ntfy topic URL is then parsed into a `url::Url`, which is
//! redacted in output but not wiped.

use std::fs::File;
use std::io::{self, Read as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;

use rustix::fs::{Mode, OFlags};
use zeroize::Zeroizing;

use super::{CONNECT_TOKEN_VARIABLES, ConfigError};
use crate::notify::ChannelKind;

/// Largest secret file accepted, in bytes. Far above any token or URL; it
/// keeps a wrong path from being read into memory whole.
pub(super) const MAX_SECRET_FILE_BYTES: u16 = 32 * 1024;

/// The variable `var` of the process, to tell the mode and read its settings. One that is not
/// text comes with its unreadable parts replaced: it is never read as unset.
#[must_use]
pub fn from_environment(var: &str) -> Option<String> {
    std::env::var_os(var).map(|value| value.to_string_lossy().into_owned())
}

/// The settings: the environment, and the secrets read from files.
pub(crate) struct Settings<'a> {
    lookup: &'a dyn Fn(&str) -> Option<String>,
    /// Each secret under the name of the variable it stands for.
    files: Vec<(&'static str, Zeroizing<String>)>,
}

impl<'a> Settings<'a> {
    /// Read the environment through `lookup` (variable name to value), and the
    /// secret files it names.
    pub(super) fn read(lookup: &'a dyn Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        Ok(Self {
            lookup,
            files: read_secret_files(lookup)?,
        })
    }

    /// The variable `var`, unless it is unset or blank. A secret read from a
    /// file is not here: see [`Self::with_secret`].
    pub(crate) fn get(&self, var: &str) -> Option<String> {
        (self.lookup)(var).filter(|v| !v.trim().is_empty())
    }

    /// Whether the variable `var` exists, even blank.
    pub(crate) fn is_present(&self, var: &str) -> bool {
        (self.lookup)(var).is_some()
    }

    /// Whether `var` has a value, its own or from a file.
    pub(crate) fn is_set(&self, var: &str) -> bool {
        self.with_secret(var, |_| ()).is_some()
    }

    /// Lend the secret `var`, from its file or its variable, to `read`. `None`
    /// if it is unset or blank.
    pub(crate) fn with_secret<T>(&self, var: &str, read: impl FnOnce(&str) -> T) -> Option<T> {
        if let Some((_, value)) = self.files.iter().find(|(name, _)| *name == var) {
            return Some(read(value));
        }
        self.get(var).map(|value| read(&Zeroizing::new(value)))
    }
}

/// The secret in the file at `path`, which `var` names: one line, without its
/// line ending. It must be a regular file that other users cannot access; group
/// access is allowed, as systemd shows a credential it grants through an ACL with
/// group bits. The checks are on the open file and the read is from it, so the
/// file checked is the file read.
fn read_secret_file(var: &'static str, path: &Path) -> Result<Zeroizing<String>, ConfigError> {
    let unreadable = |e: io::Error| ConfigError::SecretFile {
        var,
        kind: e.kind(),
    };
    let invalid = |reason| ConfigError::Invalid { var, reason };
    // Never block opening something that is not a regular file, such as a
    // FIFO: that is refused below.
    let file = File::from(
        rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| unreadable(e.into()))?,
    );
    let meta = file.metadata().map_err(unreadable)?;
    if !meta.is_file() {
        return Err(invalid("must name a regular file"));
    }
    if meta.permissions().mode() & 0o007 != 0 {
        return Err(invalid("the file must not be accessible to other users"));
    }
    // Allocated once at its largest, so that growing it leaves no copy of the
    // secret behind for `Zeroizing` to miss.
    let mut value = Zeroizing::new(String::with_capacity(
        usize::from(MAX_SECRET_FILE_BYTES) + 1,
    ));
    file.take(u64::from(MAX_SECRET_FILE_BYTES) + 1)
        .read_to_string(&mut value)
        .map_err(|e| match e.kind() {
            io::ErrorKind::InvalidData => invalid("the file is not valid UTF-8"),
            _ => unreadable(e),
        })?;
    if value.len() > usize::from(MAX_SECRET_FILE_BYTES) {
        return Err(invalid("the file is too large for a secret"));
    }
    let line_length = value.trim_end_matches(['\r', '\n']).len();
    value.truncate(line_length);
    if value.contains(['\r', '\n']) {
        return Err(invalid("the file must hold a single line"));
    }
    if value.trim().is_empty() {
        return Err(invalid("the file is empty"));
    }
    Ok(value)
}

/// The secrets configured through `*_FILE` variables, each under the name of
/// the variable it stands for. Setting both forms of one secret is refused:
/// neither can be assumed to be the one meant.
fn read_secret_files(
    lookup: &dyn Fn(&str) -> Option<String>,
) -> Result<Vec<(&'static str, Zeroizing<String>)>, ConfigError> {
    let mut secrets = Vec::new();
    let variables = ChannelKind::ALL
        .iter()
        .flat_map(|kind| kind.file_variables())
        .chain([&CONNECT_TOKEN_VARIABLES]);
    for &(var, file_var) in variables {
        let Some(path) = lookup(file_var).filter(|v| !v.trim().is_empty()) else {
            continue;
        };
        if lookup(var).is_some_and(|v| !v.trim().is_empty()) {
            return Err(ConfigError::Invalid {
                var: file_var,
                reason: "set together with the variable it stands for; set only one",
            });
        }
        secrets.push((var, read_secret_file(file_var, Path::new(&path))?));
    }
    Ok(secrets)
}
