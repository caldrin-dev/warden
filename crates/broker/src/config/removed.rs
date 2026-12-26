//! Settings of an earlier version, which stop the server and doctor while they are set.
//! Ignoring one could hide a move into the database that was not finished, or a limit
//! that now lies elsewhere.

use super::ConfigError;

/// Each with what replaces it.
const REMOVED: [(&str, &str); 5] = [
    (
        "WARDEN_DB_PATH",
        "set WARDEN_DEPLOYMENT to the content of the file it names, then remove it",
    ),
    (
        "WARDEN_AUDIT_PATH",
        "the audit log is in the database. Move the file it names there with `warden-server audit \
         import` if that is not done, then remove it",
    ),
    (
        "WARDEN_AUDIENCE_PATH",
        "the audience is in the database. Check that broker_identity.audience is the content of \
         the file it names, then remove it",
    ),
    (
        "WARDEN_RELAY_HOST_KEY_PATH",
        "set WARDEN_RELAY_HOST_KEY_FILE to a secret file with the key of the file it names, then \
         remove it",
    ),
    (
        "WARDEN_GITHUB_REQUEST_ALL",
        "an agent may request what the GitHub App's installation holds, unless the App's item \
         has the field extra_permissions, which is then the limit. Check that field, then \
         remove the variable",
    ),
];

/// Refuse the first of [`REMOVED`] that has a value. One that is blank says nothing: Compose
/// passes a variable that is unset on the host like that.
pub(super) fn refuse(lookup: &dyn Fn(&str) -> Option<String>) -> Result<(), ConfigError> {
    let set = |var: &str| lookup(var).is_some_and(|value| !value.trim().is_empty());
    match REMOVED.into_iter().find(|(var, _)| set(var)) {
        Some((var, replacement)) => Err(ConfigError::Removed { var, replacement }),
        None => Ok(()),
    }
}
