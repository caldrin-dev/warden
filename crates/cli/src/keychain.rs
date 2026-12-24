//! Waiting for the macOS Keychain to give the agent key.
//!
//! The Keychain item names the programs that may read it, by their exact binary. After
//! an upgrade macOS therefore asks at the Mac, and the read blocks until someone
//! answers. That read cannot be cancelled, so it runs on a thread of its own, which
//! does not keep the process alive.

use std::sync::Once;
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow};
use zeroize::Zeroizing;

/// How long a read takes before a line on stderr says what it waits for.
const NOTICE_AFTER: Duration = Duration::from_secs(2);

/// How long a read may take in all: enough for someone at the Mac to type a password.
const LIMIT: Duration = Duration::from_secs(120);

/// The way without the Keychain.
const WITHOUT: &str = "A signing key needs no Keychain: `warden login --ssh-key` \
                       (docs/agent-usage.md)";

/// Completed once this process has said that it waits.
static SAID: Once = Once::new();

/// Why the Keychain gave no key.
#[derive(Debug)]
pub(crate) enum Failure {
    /// It has no such entry.
    Missing,
    /// It has not given the entry, for this reason: someone chose Deny, or it is locked.
    Refused(String),
}

#[cfg(target_os = "macos")]
impl From<keyring_core::Error> for Failure {
    fn from(e: keyring_core::Error) -> Self {
        match e {
            keyring_core::Error::NoEntry => Self::Missing,
            e => Self::Refused(e.to_string()),
        }
    }
}

type Answer = Result<Zeroizing<String>, Failure>;

/// The key that `read` gets from the entry for `account`. Says so on stderr, once per
/// process, when that takes long, and gives up after [`LIMIT`].
///
/// # Errors
/// If there is no entry, or the Keychain refuses it or does not answer in time.
pub(crate) fn read(
    account: &str,
    read: impl FnOnce() -> Answer + Send + 'static,
) -> Result<Zeroizing<String>> {
    let (give, given) = mpsc::channel();
    std::thread::Builder::new()
        .name("keychain".to_owned())
        .spawn(move || {
            // After the limit nobody takes the key, and it is wiped here.
            let _ = give.send(read());
        })
        .context("cannot start reading the Keychain")?;
    wait(
        account,
        |limit| given.recv_timeout(limit),
        &SAID,
        |line| {
            crate::tell(line);
        },
    )
}

/// Whether a read in this process took long enough for someone to have been asked.
pub(crate) fn was_slow() -> bool {
    SAID.is_completed()
}

/// The key from `answer`, which waits for it for at most the time it is given. `say`
/// gets the notice, unless `said` is completed already.
fn wait(
    account: &str,
    mut answer: impl FnMut(Duration) -> Result<Answer, RecvTimeoutError>,
    said: &Once,
    say: impl FnOnce(&str),
) -> Result<Zeroizing<String>> {
    let mut answered = answer(NOTICE_AFTER);
    if matches!(answered, Err(RecvTimeoutError::Timeout)) {
        said.call_once(|| {
            say(&format!(
                "warden: waiting for the macOS Keychain, which holds this agent's key. Someone \
                 has to choose \"Always Allow\" in the dialog at this Mac. {WITHOUT}"
            ));
        });
        answered = answer(LIMIT.saturating_sub(NOTICE_AFTER));
    }
    match answered {
        Ok(Ok(key)) => Ok(key),
        Ok(Err(Failure::Missing)) => Err(anyhow!(
            "no agent key in the Keychain for {account}; run `warden login` or set {}",
            crate::config::AGENT_KEY_ENV
        )),
        Ok(Err(Failure::Refused(reason))) => Err(anyhow!(
            "the macOS Keychain did not let warden read the key for {account}: {reason}. Perhaps \
             someone chose Deny in the dialog at this Mac, or the Keychain is locked. Run the \
             command again and have someone choose \"Always Allow\". {WITHOUT}"
        )),
        Err(RecvTimeoutError::Timeout) => Err(anyhow!(
            "the macOS Keychain did not give the key for {account} within {} s. Run the command \
             again and have someone choose \"Always Allow\" in the dialog at this Mac. {WITHOUT}",
            LIMIT.as_secs()
        )),
        Err(RecvTimeoutError::Disconnected) => {
            Err(anyhow!("reading the Keychain stopped unexpectedly"))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::sync::Once;
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::Duration;

    use zeroize::Zeroizing;

    use super::{Answer, Failure, LIMIT, NOTICE_AFTER, read, wait, was_slow};

    /// A Keychain that answers after a time, on a clock that only it moves.
    struct Slow {
        takes: Duration,
        now: Cell<Duration>,
        said: Once,
        /// Each notice, with the time it came.
        notices: RefCell<Vec<(Duration, String)>>,
    }

    impl Slow {
        fn new(takes: Duration) -> Self {
            Self {
                takes,
                now: Cell::new(Duration::ZERO),
                said: Once::new(),
                notices: RefCell::default(),
            }
        }

        fn ask(&self, answer: Answer) -> Result<String, String> {
            self.now.set(Duration::ZERO);
            let mut answer = Some(answer);
            let waited = |limit: Duration| {
                let until = self.now.get() + limit;
                self.now.set(until.min(self.takes));
                if until < self.takes {
                    return Err(RecvTimeoutError::Timeout);
                }
                answer.take().ok_or(RecvTimeoutError::Disconnected)
            };
            wait("bot", waited, &self.said, |line| {
                self.notices
                    .borrow_mut()
                    .push((self.now.get(), line.to_owned()));
            })
            .map(|key| key.to_string())
            .map_err(|e| format!("{e:#}"))
        }
    }

    fn key() -> Zeroizing<String> {
        Zeroizing::new("wdn_x".to_owned())
    }

    #[test]
    fn a_quick_key_comes_without_a_notice() {
        let keychain = Slow::new(NOTICE_AFTER);
        assert_eq!(keychain.ask(Ok(key())).unwrap(), "wdn_x");
        assert!(keychain.notices.borrow().is_empty());
        // Through the thread too.
        assert_eq!(read("bot", || Ok(key())).unwrap().as_str(), "wdn_x");
        assert!(!was_slow());
    }

    #[test]
    fn a_slow_key_is_announced_once() {
        let keychain = Slow::new(LIMIT);
        for _ in 0..2 {
            assert_eq!(keychain.ask(Ok(key())).unwrap(), "wdn_x");
        }
        let notices = keychain.notices.borrow();
        let [(at, line)] = notices.as_slice() else {
            panic!("{notices:?}");
        };
        assert_eq!(*at, NOTICE_AFTER);
        assert_eq!(line.lines().count(), 1);
        for part in ["macOS Keychain", "Always Allow", "warden login --ssh-key"] {
            assert!(line.contains(part), "{line}");
        }
    }

    #[test]
    fn a_key_that_never_comes_is_given_up() {
        let keychain = Slow::new(Duration::MAX);
        let error = keychain.ask(Ok(key())).unwrap_err();
        assert_eq!(keychain.now.get(), LIMIT);
        for part in ["within 120 s", "Always Allow", "warden login --ssh-key"] {
            assert!(error.contains(part), "{error}");
        }
    }

    #[test]
    fn a_refusal_is_not_a_missing_key() {
        let refused = || Err(Failure::Refused("cancelled".to_owned()));
        for takes in [Duration::ZERO, LIMIT] {
            let error = Slow::new(takes).ask(refused()).unwrap_err();
            for part in ["cancelled", "Deny", "Always Allow"] {
                assert!(error.contains(part), "{error}");
            }
            assert!(!error.contains("no agent key"), "{error}");
        }
        let error = Slow::new(Duration::ZERO)
            .ask(Err(Failure::Missing))
            .unwrap_err();
        assert!(error.contains("no agent key"), "{error}");
        assert!(!error.contains("Deny"), "{error}");
    }

    #[test]
    fn a_reader_that_dies_is_an_error() {
        let error = read("bot", || panic!("on purpose")).unwrap_err();
        assert!(error.to_string().contains("unexpectedly"), "{error}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_store_tells_a_missing_entry_from_a_refusal() {
        use keyring_core::Error;
        assert!(matches!(Failure::from(Error::NoEntry), Failure::Missing));
        for error in [
            Error::PlatformFailure("denied".into()),
            Error::NoStorageAccess("denied".into()),
        ] {
            let Failure::Refused(reason) = error.into() else {
                panic!("a refusal was taken for a missing entry");
            };
            assert!(reason.contains("denied"), "{reason}");
        }
    }
}
