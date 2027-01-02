//! What the service of this mode reports of itself: whether it runs, and if not, why.

/// Why the service does not run. The codes are fixed, and each has a sentence for people, which
/// names no path, user or database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reason {
    /// Nothing answers on the database's socket, or the login is refused.
    DatabaseUnreachable,
    /// `prepare-database` has not made the database.
    DatabaseNotPrepared,
    /// An earlier program made the database.
    DatabaseOlder,
    /// A later program made the database.
    DatabaseNewer,
    /// Its directory is not safe, what is in it is not a whole database of this mode, or the
    /// service's role has too many or too few rights there.
    DatabaseRefused,
    /// Another process holds the lease.
    AnotherService,
    /// The audit log cannot be read.
    AuditUnreadable,
    /// The audit log does not verify, so it takes no entry.
    AuditRefused,
    /// The service's keys are lost, damaged, not its alone, or those of a deployment that the
    /// database does not know. Or its state directory is missing or not its alone, or has something
    /// that it has to delete and does not.
    KeysRefused,
    /// As [`Self::DatabaseNotPrepared`], but the service has keys: it had a database before.
    DatabaseLost,
    /// Reading or writing in the state directory failed.
    StateUnwritable,
    /// The database lacks something that the service saw in it, as after a restore from an older
    /// copy.
    DatabaseRestored,
}

impl Reason {
    /// What the control socket and the log call it.
    pub(crate) const fn code(self) -> &'static str {
        match self {
            Self::DatabaseUnreachable => "database_unreachable",
            Self::DatabaseNotPrepared => "database_not_prepared",
            Self::DatabaseOlder => "database_older",
            Self::DatabaseNewer => "database_newer",
            Self::DatabaseRefused => "database_refused",
            Self::AnotherService => "another_service",
            Self::AuditUnreadable => "audit_unreadable",
            Self::AuditRefused => "audit_refused",
            Self::KeysRefused => "keys_refused",
            Self::DatabaseLost => "database_lost",
            Self::StateUnwritable => "state_unwritable",
            Self::DatabaseRestored => "database_restored",
        }
    }

    /// The sentence for people.
    pub(crate) const fn says(self) -> &'static str {
        match self {
            Self::DatabaseUnreachable => {
                "Warden has not reached its database, or may not log in to it. It keeps trying."
            }
            Self::DatabaseNotPrepared => {
                "The database has not been prepared for warden yet. Warden starts by itself once \
                 it is."
            }
            Self::DatabaseOlder => {
                "An earlier version of warden made the database, and it has not been updated yet. \
                 Warden starts by itself once it is."
            }
            Self::DatabaseNewer => {
                "A later version of warden made the database, so this version does not use it. \
                 Start that version, or a later one."
            }
            Self::DatabaseRefused => {
                "Warden does not trust the database that it found, or cannot use it. Its log says \
                 why. Once that is corrected, start warden again."
            }
            Self::AnotherService => {
                "Another warden service uses the database. This one starts by itself once the \
                 other has stopped."
            }
            Self::AuditUnreadable => {
                "Warden cannot read its audit log, or its database runs with fsync off. The \
                 service's log says which. It keeps trying."
            }
            Self::KeysRefused => {
                "Warden cannot use its keys, or the directory where it keeps them. It never makes \
                 new keys in place of lost ones. Its log says what is wrong and what helps. Once \
                 that is corrected, start warden again. To start over forgets every phone and \
                 agent, so do that only if the log says so."
            }
            Self::DatabaseLost => {
                "The database is empty, and warden had another one before. Bring that one back, or \
                 its backup. If it is lost, prepare this one and then start warden over. Warden \
                 keeps looking."
            }
            Self::StateUnwritable => {
                "Warden cannot read or write in the directory where it keeps its keys, as when the \
                 disk is full. It keeps trying."
            }
            Self::DatabaseRestored => {
                "The database lacks something that warden saw in it, as after a restore from an \
                 older backup. What was ended since may work again in it, so warden does not run. \
                 Its log says what helps."
            }
            Self::AuditRefused => {
                "The audit log does not verify: something in it was changed, removed or damaged. \
                 Warden adds nothing to it and does not run. What the service logged says what is \
                 wrong. Once that is corrected, start warden again."
            }
        }
    }

    /// Whether it can pass without a new start, so that trying again helps.
    pub(crate) const fn can_pass(self) -> bool {
        match self {
            Self::DatabaseUnreachable
            | Self::DatabaseNotPrepared
            | Self::DatabaseOlder
            | Self::AnotherService
            | Self::AuditUnreadable
            | Self::DatabaseLost
            | Self::StateUnwritable => true,
            Self::DatabaseNewer
            | Self::DatabaseRefused
            | Self::AuditRefused
            | Self::KeysRefused
            | Self::DatabaseRestored => false,
        }
    }
}

/// What the service does now. Only `Running` means that it is ready.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ServiceState {
    /// A step of the start failed, and is tried again.
    Waiting(Reason),
    /// A step of the start failed, and only a new start tries again.
    Refused(Reason),
    /// Every step of the start passed.
    Running,
}

impl ServiceState {
    /// The state of a service that `reason` keeps from running.
    pub(crate) const fn kept_by(reason: Reason) -> Self {
        if reason.can_pass() {
            Self::Waiting(reason)
        } else {
            Self::Refused(reason)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{Reason, ServiceState};

    const ALL: [Reason; 12] = [
        Reason::DatabaseUnreachable,
        Reason::DatabaseNotPrepared,
        Reason::DatabaseOlder,
        Reason::DatabaseNewer,
        Reason::DatabaseRefused,
        Reason::AnotherService,
        Reason::AuditUnreadable,
        Reason::AuditRefused,
        Reason::KeysRefused,
        Reason::DatabaseLost,
        Reason::StateUnwritable,
        Reason::DatabaseRestored,
    ];

    #[test]
    fn every_reason_has_a_code_and_a_sentence_without_a_name() {
        // The table of the design, and the state of each.
        let table = [
            ("database_unreachable", true),
            ("database_not_prepared", true),
            ("database_older", true),
            ("database_newer", false),
            ("database_refused", false),
            ("another_service", true),
            ("audit_unreadable", true),
            ("audit_refused", false),
            ("keys_refused", false),
            ("database_lost", true),
            ("state_unwritable", true),
            ("database_restored", false),
        ];
        assert_eq!(ALL.map(|reason| (reason.code(), reason.can_pass())), table);
        let sentences: HashSet<_> = ALL.map(Reason::says).into();
        assert_eq!(sentences.len(), ALL.len());
        for sentence in sentences {
            assert!(sentence.ends_with('.'), "{sentence}");
            for name in ["/", "WARDEN_", "PG"] {
                assert!(!sentence.contains(name), "{sentence}");
            }
        }
    }

    #[test]
    fn a_reason_that_cannot_pass_refuses() {
        for reason in ALL {
            let state = ServiceState::kept_by(reason);
            if reason.can_pass() {
                assert_eq!(state, ServiceState::Waiting(reason));
            } else {
                assert_eq!(state, ServiceState::Refused(reason));
            }
        }
    }
}
