//! `WARDEN_MODE`, and the settings of the standalone mode. They are a type of their own: no
//! code of the hosted service can run with them.

use std::ffi::OsString;
use std::path::PathBuf;

use super::warnings::{STANDALONE_SETTINGS, server_settings, unknown_settings};
use super::{ConfigError, SettingWarning, local_path};
use crate::standalone::{NotOffered, check_offered, socket};

/// Which service runs. Unset, it is today's.
pub(super) const MODE: &str = "WARDEN_MODE";

/// The directory where the service keeps its keys.
pub(super) const STATE_DIR: &str = "WARDEN_STATE_DIR";

/// The path of the control socket.
pub(super) const CONTROL_SOCKET: &str = "WARDEN_CONTROL_SOCKET";

/// The system user that runs PostgreSQL.
pub(super) const DATABASE_UID: &str = "WARDEN_DATABASE_UID";

/// The directory of the database's socket, as for every program of PostgreSQL.
const DATABASE_DIRECTORY: &str = "PGHOST";

/// PostgreSQL's variables that name a server in another way.
const OTHER_WAYS_TO_A_DATABASE: [&str; 2] = ["PGHOSTADDR", "PGSERVICE"];

/// Which service `WARDEN_MODE` asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Today's, for which the variable is unset or blank.
    Hosted,
    /// The one that starts with nothing and is set up while it runs.
    Standalone,
}

/// Which service `WARDEN_MODE` asks for.
///
/// # Errors
/// It has another value, or asks for a mode that this build does not offer.
pub fn mode(lookup: &impl Fn(&str) -> Option<String>) -> Result<Mode, ConfigError> {
    mode_if(check_offered(), lookup)
}

/// [`mode`], in a build that has the standalone mode if it is `offered`.
pub(super) fn mode_if(
    offered: Result<(), NotOffered>,
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<Mode, ConfigError> {
    match set(lookup, MODE).as_deref() {
        None => Ok(Mode::Hosted),
        Some("standalone") => {
            offered.map_err(ConfigError::NotOffered)?;
            Ok(Mode::Standalone)
        }
        Some(_) => Err(ConfigError::Invalid {
            var: MODE,
            reason: "must be standalone, or unset for the hosted service",
        }),
    }
}

/// `var`, unless it is unset or blank.
fn set(lookup: &impl Fn(&str) -> Option<String>, var: &str) -> Option<String> {
    lookup(var).filter(|value| !value.trim().is_empty())
}

/// Refuse a setting of the mode that is not text, before either service reads its settings through
/// a lookup that only gives text: it would be read as unset, or as another value. `read` gives a
/// variable as the system has it.
pub(super) fn refuse_unless_text(
    read: impl Fn(&str) -> Option<OsString>,
) -> Result<(), ConfigError> {
    let is_text = |var: &str| read(var).is_none_or(|value| value.to_str().is_some());
    match STANDALONE_SETTINGS.into_iter().find(|var| !is_text(var)) {
        Some(var) => Err(ConfigError::Invalid {
            var,
            reason: "is not valid UTF-8",
        }),
        None => Ok(()),
    }
}

/// The first step of everything that reads the settings of the hosted service. A setting of the
/// standalone mode without the mode is refused: someone believes that the mode is on.
pub(super) fn refuse_unless_hosted(
    lookup: &impl Fn(&str) -> Option<String>,
) -> Result<(), ConfigError> {
    if mode(lookup)? == Mode::Standalone {
        return Err(ConfigError::Invalid {
            var: MODE,
            reason: "is standalone, and these settings are of the hosted service",
        });
    }
    match [STATE_DIR, CONTROL_SOCKET, DATABASE_UID]
        .into_iter()
        .find(|var| set(lookup, var).is_some())
    {
        Some(var) => Err(ConfigError::Invalid {
            var,
            reason: "set, but WARDEN_MODE is not standalone",
        }),
        None => Ok(()),
    }
}

/// The settings of the standalone service. Those of the database are PostgreSQL's own variables.
#[derive(Debug, Clone)]
pub struct Standalone {
    /// `WARDEN_STATE_DIR`: where the service keeps its keys. What it is, and whose, is checked
    /// each time that it is opened.
    pub state_dir: PathBuf,
    /// `WARDEN_CONTROL_SOCKET`: where the service makes its control socket.
    pub control_socket: PathBuf,
    /// `WARDEN_DATABASE_UID`: the only user, next to root, that may have made the directory of
    /// the database's socket.
    pub database_uid: u32,
    /// Variables that look like a setting and are none.
    pub warnings: Vec<SettingWarning>,
}

impl Standalone {
    /// Read the settings from the process environment.
    ///
    /// # Errors
    /// [`ConfigError`] naming the first missing or invalid variable.
    pub fn from_env() -> Result<Self, ConfigError> {
        refuse_unless_text(|var| std::env::var_os(var))?;
        let mut settings = Self::from_lookup(super::from_environment)?;
        let names = std::env::vars_os().map(|(name, _)| name);
        settings.warnings = unknown_settings(names);
        Ok(settings)
    }

    /// Read the settings through `lookup` (variable name to value).
    ///
    /// # Errors
    /// [`ConfigError`] naming the first missing or invalid variable.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        if mode(&lookup)? != Mode::Standalone {
            return Err(ConfigError::Invalid {
                var: MODE,
                reason: "is not standalone, and these settings are of that mode",
            });
        }
        if let Some(var) = server_settings().find(|var| set(&lookup, var).is_some()) {
            return Err(ConfigError::Invalid {
                var,
                reason: "has no effect while WARDEN_MODE is standalone: unset it",
            });
        }
        let required = |var| set(&lookup, var).ok_or(ConfigError::Missing(var));
        let state_dir = local_path(STATE_DIR, &required(STATE_DIR)?)?;
        let control_socket = local_path(CONTROL_SOCKET, &required(CONTROL_SOCKET)?)?;
        socket::check_path(&control_socket).map_err(|reason| ConfigError::Invalid {
            var: CONTROL_SOCKET,
            reason,
        })?;
        let database_uid = required(DATABASE_UID)?
            .parse()
            .map_err(|_| ConfigError::Invalid {
                var: DATABASE_UID,
                reason: "must be the number of the system user that runs PostgreSQL",
            })?;
        // The service reads it again when it connects, as each of its commands does.
        let directory = required(DATABASE_DIRECTORY)?;
        local_path(DATABASE_DIRECTORY, &directory)?;
        // What no connection takes (`store::connection_options`): the service would report a
        // database that it cannot reach, and never say why.
        if directory.contains(',') {
            return Err(ConfigError::Invalid {
                var: DATABASE_DIRECTORY,
                reason: "must name one directory, without a comma",
            });
        }
        if let Some(var) = OTHER_WAYS_TO_A_DATABASE
            .into_iter()
            .find(|var| lookup(var).is_some())
        {
            return Err(ConfigError::Invalid {
                var,
                reason: "must not be set, not even blank: PGHOST names the database's socket",
            });
        }
        Ok(Self {
            state_dir,
            control_socket,
            database_uid,
            warnings: Vec::new(),
        })
    }
}
