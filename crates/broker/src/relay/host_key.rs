//! The relay's SSH host key: Ed25519, read from the secret file that
//! `WARDEN_RELAY_HOST_KEY_FILE` names. warden never writes that file: `warden-server
//! relay-key` prints a new key for the owner to store. Its public half goes into every relay
//! grant so the CLI can pin it.
//!
//! The loader and the generator also serve the [receipt key](crate::approver), which is kept
//! in the same way: they are told the setting that names the file.

use std::fmt;
use std::fs::File;
use std::io::{self, Read as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags};
use ssh_key::private::Ed25519Keypair;
use ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey};
use zeroize::Zeroizing;

/// Largest key file read; an OpenSSH Ed25519 key is about 400 bytes.
const MAX_FILE_BYTES: u16 = 16 * 1024;

/// The setting that names the relay's host key file.
const SETTING: &str = "WARDEN_RELAY_HOST_KEY_FILE";

/// A key file of warden's could not be loaded, or a key could not be made. Messages never
/// carry key material.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HostKeyError {
    /// The file could not be read.
    #[error("{setting} {}: {source}", path.display())]
    Io {
        /// The setting that names the file.
        setting: &'static str,
        /// The key file.
        path: PathBuf,
        /// The I/O failure.
        #[source]
        source: io::Error,
    },
    /// The file is not a usable key, or others could change or read it.
    #[error("{setting} {}: {reason}", path.display())]
    Invalid {
        /// The setting that names the file.
        setting: &'static str,
        /// The key file.
        path: PathBuf,
        /// What is wrong with it.
        reason: &'static str,
    },
    /// The file belongs to a user who could change it.
    #[error(
        "{setting} {} belongs to user {owner}, who could change it: it must belong to the \
         user the server runs as, or to root",
        path.display()
    )]
    Owner {
        /// The setting that names the file.
        setting: &'static str,
        /// The key file.
        path: PathBuf,
        /// Whose it is.
        owner: u32,
    },
    /// The key could not be generated or encoded.
    /// (Not a `#[source]`: `ssh_key::Error` only implements `Error` with the
    /// `std` feature, which stays off, see the workspace manifest.)
    #[error("the key for {setting}: {error}")]
    Key {
        /// The setting that names the key's file.
        setting: &'static str,
        /// What failed.
        error: ssh_key::Error,
    },
    /// The system gave no random numbers to make a key from.
    #[error("the key for {setting}: OS random number generator unavailable")]
    Random {
        /// The setting that names the key's file.
        setting: &'static str,
    },
}

/// The relay's Ed25519 host key. The private half is wiped from memory when
/// this is dropped (ssh-key zeroizes Ed25519 private keys on drop) and is
/// never printed: `Debug` shows only the public key's fingerprint.
pub struct RelayHostKey {
    key: PrivateKey,
}

impl fmt::Debug for RelayHostKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayHostKey")
            .field("fingerprint", &self.fingerprint())
            .finish_non_exhaustive()
    }
}

impl RelayHostKey {
    /// The public key, OpenSSH format (`ssh-ed25519 AAAA…`).
    ///
    /// # Errors
    /// If the key cannot be encoded.
    pub fn public_key_openssh(&self) -> Result<String, HostKeyError> {
        let encoded = self.key.public_key().to_openssh();
        encoded.map_err(|error| key_error(SETTING, error))
    }

    /// The private key as the content of a file that [`load`] reads.
    ///
    /// # Errors
    /// If the key cannot be encoded.
    pub fn private_key_openssh(&self) -> Result<Zeroizing<String>, HostKeyError> {
        openssh_file(&self.key, SETTING)
    }

    /// The private key, for the SSH server. The copy is wiped on drop too.
    pub(crate) fn private_key(&self) -> PrivateKey {
        self.key.clone()
    }

    /// The public key's SHA-256 fingerprint (`SHA256:…`), for logs.
    #[must_use]
    pub fn fingerprint(&self) -> String {
        self.key
            .public_key()
            .fingerprint(HashAlg::Sha256)
            .to_string()
    }
}

/// Make a new host key.
///
/// # Errors
/// If the system gives no random numbers.
pub fn generate() -> Result<RelayHostKey, HostKeyError> {
    Ok(RelayHostKey {
        key: new_ed25519(SETTING)?,
    })
}

const fn key_error(setting: &'static str, error: ssh_key::Error) -> HostKeyError {
    HostKeyError::Key { setting, error }
}

/// A new Ed25519 private key, without a passphrase, for the file that `setting` names.
pub(crate) fn new_ed25519(setting: &'static str) -> Result<PrivateKey, HostKeyError> {
    let mut seed = Zeroizing::new([0; 32]);
    getrandom::fill(seed.as_mut()).map_err(|_| HostKeyError::Random { setting })?;
    PrivateKey::new(Ed25519Keypair::from_seed(&seed).into(), "")
        .map_err(|error| key_error(setting, error))
}

/// `key` as the content of the file that `setting` names, which [`read_ed25519`] reads.
pub(crate) fn openssh_file(
    key: &PrivateKey,
    setting: &'static str,
) -> Result<Zeroizing<String>, HostKeyError> {
    key.to_openssh(LineEnding::LF)
        .map_err(|error| key_error(setting, error))
}

/// Load the host key at `path`, which holds an unencrypted OpenSSH Ed25519 private key.
///
/// It must be a regular file that belongs to this process's user or to root, that its group
/// cannot write and others cannot access at all. Its group may read it: a scheduler can own
/// the file and give it to warden's group, and systemd shows a credential that it grants
/// through an ACL with group bits. Symbolic links are followed, as Kubernetes shows a secret
/// as one, and the file they lead to is checked.
///
/// This blocks.
///
/// # Errors
/// [`HostKeyError::Io`] if the file cannot be read, and [`HostKeyError::Owner`] or
/// [`HostKeyError::Invalid`] if it is not as above.
pub fn load(path: &Path) -> Result<RelayHostKey, HostKeyError> {
    load_as(path, rustix::process::geteuid().as_raw())
}

/// [`load`] for the user `euid`.
fn load_as(path: &Path, euid: u32) -> Result<RelayHostKey, HostKeyError> {
    Ok(RelayHostKey {
        key: read_ed25519(path, SETTING, euid)?,
    })
}

/// The unencrypted Ed25519 private key in the file at `path`, which `setting` names, under the
/// rules of [`load`], for the user `euid`.
pub(crate) fn read_ed25519(
    path: &Path,
    setting: &'static str,
    euid: u32,
) -> Result<PrivateKey, HostKeyError> {
    let io_error = |source| HostKeyError::Io {
        setting,
        path: path.to_owned(),
        source,
    };
    let invalid = |reason| HostKeyError::Invalid {
        setting,
        path: path.to_owned(),
        reason,
    };
    // Without blocking, as opening a FIFO would wait for a writer.
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = rustix::fs::open(path, flags, Mode::empty())
        .map(File::from)
        .map_err(|e| io_error(e.into()))?;
    // Checked on the open file, so the checks and the read see the same one.
    let meta = file.metadata().map_err(io_error)?;
    if !meta.is_file() {
        return Err(invalid("is not a regular file"));
    }
    if meta.uid() != euid && meta.uid() != 0 {
        return Err(HostKeyError::Owner {
            setting,
            path: path.to_owned(),
            owner: meta.uid(),
        });
    }
    if meta.mode() & 0o007 != 0 {
        return Err(invalid(
            "is accessible to other users; use mode 0400, or 0440 for a group",
        ));
    }
    if meta.mode() & 0o020 != 0 {
        return Err(invalid(
            "is a file its group can write; use mode 0400, or 0440 for a group",
        ));
    }
    // Allocated once at its largest, so that growing it leaves no copy of the key behind for
    // `Zeroizing` to miss.
    let mut text = Zeroizing::new(Vec::with_capacity(usize::from(MAX_FILE_BYTES) + 1));
    file.take(u64::from(MAX_FILE_BYTES) + 1)
        .read_to_end(&mut text)
        .map_err(io_error)?;
    if text.len() > usize::from(MAX_FILE_BYTES) {
        return Err(invalid("is too large to be an Ed25519 key"));
    }
    let key = PrivateKey::from_openssh(text.as_slice())
        .map_err(|_| invalid("is not an OpenSSH private key"))?;
    if key.is_encrypted() {
        return Err(invalid("is encrypted; warden needs it unencrypted"));
    }
    if key.algorithm() != Algorithm::Ed25519 {
        return Err(invalid("is not an Ed25519 key"));
    }
    Ok(key)
}

#[cfg(test)]
mod tests {
    use std::fs::{self, Permissions};
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::path::{Path, PathBuf};

    use super::{HostKeyError, MAX_FILE_BYTES, SETTING, generate, load, load_as};

    /// A file with `content` and `mode`, in place of the one before.
    fn write(dir: &tempfile::TempDir, content: &[u8], mode: u32) -> PathBuf {
        let path = dir.path().join("key");
        if path.exists() {
            fs::remove_file(&path).unwrap();
        }
        fs::write(&path, content).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(mode)).unwrap();
        path
    }

    /// Why the file at `path` is refused, which says nothing of what is in it.
    fn refused(path: &Path) -> String {
        let error = load(path).unwrap_err();
        assert!(matches!(error, HostKeyError::Invalid { .. }), "{error:?}");
        let shown = format!("{error} {error:?}");
        assert!(!shown.contains("BEGIN"), "{shown}");
        assert!(!shown.contains("secret-looking"), "{shown}");
        error.to_string()
    }

    /// A secret store may drop the last line ending, or hand out its own.
    #[test]
    fn a_generated_key_loads_however_a_store_ends_its_lines() {
        let dir = tempfile::tempdir().unwrap();
        let key = generate().unwrap();
        let public = key.public_key_openssh().unwrap();
        assert!(public.starts_with("ssh-ed25519 "), "{public}");
        assert_ne!(generate().unwrap().public_key_openssh().unwrap(), public);
        let text = key.private_key_openssh().unwrap();
        let crlf = text.replace('\n', "\r\n");
        for content in [text.as_str(), text.trim_end(), &crlf] {
            let loaded = load(&write(&dir, content.as_bytes(), 0o600)).unwrap();
            assert_eq!(loaded.public_key_openssh().unwrap(), public);
        }
        let shown = format!("{key:?}");
        assert!(shown.contains(&key.fingerprint()), "{shown}");
        assert!(!shown.contains("PRIVATE"), "{shown}");
    }

    #[test]
    fn a_file_that_others_could_change_or_read_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let text = generate().unwrap().private_key_openssh().unwrap();
        for mode in [0o400, 0o600, 0o440, 0o640] {
            load(&write(&dir, text.as_bytes(), mode)).unwrap();
        }
        for mode in [0o420, 0o460, 0o620, 0o660] {
            let why = refused(&write(&dir, text.as_bytes(), mode));
            assert!(why.contains("group can write"), "{mode:o}: {why}");
        }
        for mode in [0o404, 0o444, 0o602, 0o601, 0o644, 0o666] {
            let why = refused(&write(&dir, text.as_bytes(), mode));
            assert!(why.contains("other users"), "{mode:o}: {why}");
        }
    }

    #[test]
    fn a_file_of_a_user_other_than_warden_s_and_root_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let text = generate().unwrap().private_key_openssh().unwrap();
        let path = write(&dir, text.as_bytes(), 0o400);
        let mut owner = rustix::process::geteuid().as_raw();
        if owner == 0 {
            // Root's, as a scheduler leaves it for a service that runs as another user.
            load_as(&path, 65532).unwrap();
            owner = 65532;
            std::os::unix::fs::chown(&path, Some(owner), None).unwrap();
        }
        load_as(&path, owner).unwrap();
        let error = load_as(&path, owner + 1).unwrap_err().to_string();
        assert!(
            error.contains(&format!("belongs to user {owner}")),
            "{error}"
        );
        // A file of root's that every system has: it gets past the check of its owner.
        let error = load_as(Path::new("/etc/hosts"), 65532).unwrap_err();
        assert!(error.to_string().contains("other users"), "{error}");
    }

    #[test]
    fn other_key_types_encrypted_keys_and_garbage_are_refused_without_echoing() {
        let dir = tempfile::tempdir().unwrap();
        let large = "x".repeat(usize::from(MAX_FILE_BYTES) + 1);
        for (content, reason) in [
            (
                include_str!("../../tests/fixtures/throwaway-test-only-ecdsa.key"),
                "not an Ed25519 key",
            ),
            (
                include_str!("../../tests/fixtures/throwaway-test-only-ed25519-encrypted.key"),
                "is encrypted",
            ),
            (
                "not-a-key-but-a-secret-looking-string",
                "not an OpenSSH private key",
            ),
            ("", "not an OpenSSH private key"),
            (&large, "too large"),
        ] {
            let path = write(&dir, content.as_bytes(), 0o600);
            let why = refused(&path);
            assert!(why.contains(reason), "{why}");
            assert_eq!(fs::read_to_string(&path).unwrap(), content);
        }
    }

    #[test]
    fn an_rsa_key_in_the_openssh_form_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rsa");
        let made = std::process::Command::new("ssh-keygen")
            .args(["-t", "rsa", "-b", "2048", "-q", "-N", "", "-C", "", "-f"])
            .arg(&path)
            .stdin(std::process::Stdio::null())
            .status();
        assert!(made.unwrap().success());
        let why = refused(&path);
        assert!(why.contains("not an Ed25519 key"), "{why}");
    }

    #[test]
    fn a_key_that_cannot_be_made_or_written_names_its_setting() {
        for setting in [SETTING, crate::approver::SETTING] {
            let error = ssh_key::Error::Crypto;
            for error in [
                HostKeyError::Key { setting, error },
                HostKeyError::Random { setting },
            ] {
                assert!(error.to_string().contains(setting), "{error}");
            }
        }
    }

    /// Kubernetes shows a secret as a link into a directory that is a link too, which it
    /// swaps. What a link leads to is checked like any file.
    #[test]
    fn links_are_followed_to_a_file_that_is_checked() {
        let dir = tempfile::tempdir().unwrap();
        let text = generate().unwrap().private_key_openssh().unwrap();
        let real = dir.path().join("..version");
        fs::create_dir(&real).unwrap();
        fs::write(real.join("key"), text.as_bytes()).unwrap();
        fs::set_permissions(real.join("key"), Permissions::from_mode(0o440)).unwrap();
        symlink("..version", dir.path().join("..data")).unwrap();
        symlink("..data/key", dir.path().join("key")).unwrap();
        load(&dir.path().join("key")).unwrap();
        load(&dir.path().join("..data/key")).unwrap();

        for (mode, reason) in [(0o460, "group can write"), (0o444, "other users")] {
            fs::set_permissions(real.join("key"), Permissions::from_mode(mode)).unwrap();
            let why = refused(&dir.path().join("key"));
            assert!(why.contains(reason), "{mode:o}: {why}");
        }

        let dangling = dir.path().join("dangling");
        symlink(dir.path().join("absent"), &dangling).unwrap();
        let error = load(&dangling).unwrap_err();
        assert!(matches!(error, HostKeyError::Io { .. }), "{error:?}");
        assert!(!dir.path().join("absent").exists());
    }

    #[test]
    fn a_missing_file_is_an_error_and_is_not_made() {
        let dir = tempfile::tempdir().unwrap();
        let error = load(&dir.path().join("key")).unwrap_err();
        assert!(
            matches!(&error, HostKeyError::Io { source, .. }
                if source.kind() == std::io::ErrorKind::NotFound),
            "{error:?}"
        );
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    /// Opening a FIFO waits for a writer, and a device never ends.
    #[test]
    fn what_is_no_regular_file_is_refused_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo");
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        assert!(made.unwrap().success());
        for path in [fifo.as_path(), Path::new("/dev/null"), dir.path()] {
            assert!(refused(path).contains("not a regular file"));
        }
    }
}
