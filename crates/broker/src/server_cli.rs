//! Steps of `warden-server`'s commands.

use std::io::IsTerminal as _;
use std::path::Path;
use std::pin::pin;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use sqlx::SqlitePool;
use tracing_subscriber::EnvFilter;
use warden_broker_proto::AgentName;
use warden_broker_proto::output::{self, Log, Stream, eprintln, println};

use crate::audit::{AuditError, AuditLog, Standing};
use crate::config::{Config, UrlTransport};
use crate::private_files::{self, DirectoryState};
use crate::requests::{
    self, AuditOutcome, Clock, NotStarted, StoredEntries, SystemClock, TRY_AGAIN, Teller, Trouble,
};
use crate::store;

/// Longest a revocation command waits to open the audit log, which verifies
/// all of it.
const AUDIT_OPEN_WAIT: Duration = Duration::from_secs(30);

/// How long the server cannot open its database before the owner is told.
const DATABASE_PATIENCE: Duration = Duration::from_mins(5);

/// How long after a notice about the database that a channel took the owner is told again.
const DATABASE_TOLD_AGAIN: Duration = Duration::from_hours(24);

/// How long after a notice about the database that no channel took it is tried again.
const DATABASE_RETRY: Duration = Duration::from_hours(1);

const DATABASE_UNAVAILABLE: &str = "\
    warden has not started, because it cannot open its database. This began at least 5 \
    minutes ago. Nothing works until it can, revoking included. SSH certificates and GitHub \
    tokens already issued work until they end. The disk may be full, or the file may be \
    missing, damaged, locked or unreadable. Look at the server's log, and follow \"If the database \
    cannot be opened\" in docs/deployment.md.";

/// What [`open_audit_or_tell`] and [`open_database_or_tell`] wait for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wait {
    /// The log to open. Cut short when it does, or fails to.
    ForOpening(Duration),
    /// The time to open the log or the database again.
    ToTryAgain(Duration),
}

impl Wait {
    /// How long.
    #[must_use]
    pub const fn duration(self) -> Duration {
        match self {
            Self::ForOpening(wait) | Self::ToTryAgain(wait) => wait,
        }
    }
}

/// Prints what the command line parser has to say and gives the exit code: 0 for the
/// help and version output it reports as errors, and otherwise 2.
pub fn parse_failure_exit(e: &clap::Error) -> ExitCode {
    let (stream, code) = if e.use_stderr() {
        (Stream::Stderr, 2)
    } else {
        (Stream::Stdout, 0)
    };
    stream.check(e.print());
    ExitCode::from(output::exit_code(code))
}

/// Sends the server's log to stdout, at the level `RUST_LOG` says.
pub fn start_logging() {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        // Colour only for a person at a terminal: under Docker/systemd the
        // lines go to a log pipeline, where escape codes are noise.
        .with_ansi(std::io::stdout().is_terminal())
        // A line that cannot be written must not end the server or fail its stop.
        .with_writer(|| Log(Stream::Stdout))
        .init();
}

/// Say at startup which service URLs send tokens and secrets without TLS. Only
/// the variable, because a URL can hold a secret.
pub fn log_plain_http(config: &Config) {
    for (variable, transport) in config.plain_http_urls() {
        if transport == UrlTransport::PlainRemote {
            tracing::warn!(
                variable,
                "plain http to a host that is not clearly local or private: tokens and secrets \
                 cross that path in clear"
            );
        } else {
            tracing::info!(variable, "plain http to a local or private host");
        }
    }
}

/// Prints the bearer `key` of the new agent `name`, the only time it can be.
///
/// # Errors
/// If it cannot be written, saying how to go on: a revoked name stays taken, so
/// giving the agent a signing key comes first.
pub fn show_key(name: &AgentName, key: &str) -> Result<()> {
    eprintln!("warning: this key is shown once and cannot be recovered; store it now.");
    output::result(format_args!("{key}")).with_context(|| {
        format!(
            "cannot write the key of agent {name}: the agent exists and its key cannot be shown \
             again. Give it a signing key with `warden-server agent set-key {name} '<public \
             key>'`, or else revoke it with `warden-server agent revoke {name}` and add it under \
             a new name, as a revoked name stays taken"
        )
    })
}

/// Open the audit log at `path`, which must hold the last entry `pool` knows.
///
/// # Errors
/// The log cannot be opened, does not verify or does not hold that entry.
pub async fn open_audit(path: &Path, pool: &SqlitePool) -> Result<AuditLog> {
    AuditLog::open_with_database(path, pool)
        .await
        .with_context(|| format!("opening audit log {}", path.display()))
}

/// Make the data directory private if it is clearly warden's, and say what
/// happened if not. Refuses to go on if someone else can replace the files in it,
/// or in another directory that holds a file warden uses.
///
/// `before` is what the check before this one found, if any: a warning that would only
/// say the same again is not logged. Returns what this one found.
async fn check_directories(
    config: &Config,
    before: Option<&DirectoryState>,
) -> Result<DirectoryState> {
    let directory = private_files::directory_of(&config.db_path);
    let audit = config.audit_path.as_path();
    let audience = config.audience_path.as_path();
    let relay_key = config.relay.host_key_path.as_path();
    let others = [audit, audience, relay_key];
    let state = private_files::tighten_data_directory(&config.db_path, &others).await?;
    match &state {
        // Each time, as it is something warden did.
        DirectoryState::Tightened => {
            tracing::info!(path = %directory.display(), "data directory set to mode 0700");
        }
        same if before == Some(same) => {}
        DirectoryState::Readable { reason } => tracing::warn!(
            path = %directory.display(),
            %reason,
            "others can list the data directory, and warden did not change it: they can see \
             its files' names and sizes, not their contents. warden-server doctor fails it"
        ),
        DirectoryState::Unchecked { reason } => tracing::warn!(
            path = %directory.display(),
            %reason,
            "warden could not check the data directory's mode"
        ),
        DirectoryState::Private => {}
    }
    // The audit log's is checked when the log is opened, so that the owner is told.
    private_files::check_directories(&[audience]).await?;
    if config.relay.public_addr.is_some() {
        private_files::check_directories(&[relay_key]).await?;
    }
    Ok(state)
}

/// Open the database for the server. While it cannot be opened, the server stays up,
/// tries again every few seconds and starts once it can. The owner is told through
/// `teller` once that has lasted some minutes, and once a day after that.
///
/// It does not exit, because only this process knows when the owner was told: a
/// supervisor would start another, which would tell them again.
///
/// Every try checks what a new start would. Only the first may create a database: a file
/// that is missing later was moved away, or is on a volume that is not mounted, and a new
/// one would have no agents, passkeys or grants.
///
/// Every wait goes through `pause`. `elapsed` says how long ago the start began, by a
/// clock that nobody can set.
///
/// # Errors
/// At once, without telling anyone, if someone else can replace the files in warden's
/// directories, or if waiting does not help, as with the database of a later version or a
/// path that is no file.
pub async fn open_database_or_tell(
    config: &Config,
    teller: Teller<'_>,
    pause: impl AsyncFn(Wait),
    elapsed: impl Fn() -> Duration,
) -> Result<SqlitePool> {
    let mut tell_at = DATABASE_PATIENCE;
    let mut first = true;
    let mut directory = None;
    loop {
        directory = Some(check_directories(config, directory.as_ref()).await?);
        let opened = if first {
            store::open(&config.db_path).await
        } else {
            store::open_existing(&config.db_path).await
        };
        first = false;
        let e = match opened {
            Err(e) if store::may_open_later(&e) => e,
            done => return done,
        };
        tracing::error!(
            error = %format_args!("{e:#}"),
            seconds = TRY_AGAIN.as_secs(),
            "warden has not started: it cannot open its database. It stays up and tries again"
        );
        let waited = elapsed();
        if waited >= tell_at {
            let title = "warden: not started, database unavailable".to_owned();
            let again = match teller.ring(title, DATABASE_UNAVAILABLE).await {
                Ok(channel) => {
                    tracing::warn!(channel, "told the owner of the database");
                    DATABASE_TOLD_AGAIN
                }
                Err(e) => {
                    tracing::error!(error = %e, "could not tell the owner of the database");
                    DATABASE_RETRY
                }
            };
            tell_at = waited + again;
        }
        pause(Wait::ToTryAgain(TRY_AGAIN)).await;
    }
}

/// [`open_audit`] for the server, which does not start without its log, nor if someone
/// else can replace the files in the log's directory. The owner is told first, through
/// `teller`: at once if the log was cut, replaced or changed, and once it has lasted some
/// minutes, over several starts, if it could not be opened for another reason. That is
/// once a day at most, however often the server is started. An opening that takes some
/// minutes, as on a disk that no longer answers, is told too, and goes on.
///
/// If the database cannot store what the next start has to know, this opens the log again
/// every few seconds instead of returning, until an hour after the owner was last told:
/// a supervisor would otherwise start a server that tells the owner each time.
///
/// Every wait goes through `pause`.
///
/// # Errors
/// As for [`open_audit`], or the directory cannot be used.
pub async fn open_audit_or_tell(
    path: &Path,
    pool: &SqlitePool,
    teller: Teller<'_>,
    pause: impl AsyncFn(Wait),
) -> Result<AuditLog> {
    let mut not_started = NotStarted::new(pool, teller);
    loop {
        let began = teller.clock.now();
        let mut opening = pin!(open_audit_for_server(path, pool));
        let opened = loop {
            tokio::select! {
                biased;
                opened = &mut opening => break opened,
                () = pause(Wait::ForOpening(TRY_AGAIN)) => not_started.still_opening(began).await,
            }
        };
        let e = match opened {
            Ok(audit) => return Ok(audit),
            Err(e) => e,
        };
        let trouble = e
            .downcast_ref::<AuditError>()
            .map_or(Trouble::Unavailable, Trouble::from);
        let Some(wait) = not_started.failed(trouble, began).await else {
            return Err(e);
        };
        tracing::error!(
            error = %format_args!("{e:#}"),
            seconds = wait.as_secs(),
            "warden has not started: it cannot open the audit log, and the database cannot store \
             what it told the owner. It stays up, as each restart could tell them again, and \
             tries again"
        );
        pause(Wait::ToTryAgain(wait)).await;
    }
}

async fn open_audit_for_server(path: &Path, pool: &SqlitePool) -> Result<AuditLog> {
    private_files::check_directories(&[path]).await?;
    open_audit(path, pool).await
}

/// `warden-server audit accept`: take the log at `path` although it does not hold
/// the last entry `pool` knows. Without that entry's number as `last_entry`, only say
/// what is missing.
///
/// # Errors
/// Nothing was accepted, for the reason given.
pub async fn accept_audit(path: &Path, pool: &SqlitePool, last_entry: Option<u64>) -> Result<()> {
    let standing = AuditLog::standing(path, pool).await.with_context(|| {
        format!(
            "checking {}: a log that does not verify cannot be accepted, so move it away, keep \
             it and run this again",
            path.display()
        )
    })?;
    let (known, entries) = match standing {
        Standing::NothingKnown => {
            println!("the database knows no audit entry yet: nothing to accept");
            return Ok(());
        }
        Standing::Holds(known) => {
            println!(
                "the audit log holds entry {}, the last one the database knows: nothing to accept",
                known.seq
            );
            return Ok(());
        }
        Standing::Missing { known, entries } => (known, entries),
    };
    match entries {
        Some(n) => eprintln!("the audit log {} has {n} entries.", path.display()),
        None => eprintln!("there is no audit log at {}.", path.display()),
    }
    eprintln!(
        "entry {} (hash {}), the last one the database knows, is not in it. If you archived the \
         log, the archive must hold that entry. If the log was cut, the entries after its last \
         one, up to that number at least, are lost from it.",
        known.seq, known.hash
    );
    match last_entry {
        Some(n) if n == known.seq => {}
        Some(n) => bail!(
            "nothing changed: the last entry the database knows is {}, not {n}",
            known.seq
        ),
        None => bail!(
            "nothing changed. To go on without what is missing, stop warden and run \
             `warden-server audit accept --last-entry {}`",
            known.seq
        ),
    }
    AuditLog::accept(path, pool, &known)
        .await
        .with_context(|| format!("accepting {}", path.display()))?;
    println!("audit log accepted: it now has an entry naming the missing one");
    Ok(())
}

/// Write `entries`, those of a revocation of `subject` (such as `agent build-agent`)
/// that has taken effect to the audit log at `audit_path`. If that fails, print
/// what is missing, as an operator command has no server log, and end the
/// process with status 1. A running server writes those entries once the log
/// works.
pub async fn record_revocation(
    pool: &SqlitePool,
    audit_path: Result<std::path::PathBuf>,
    entries: &StoredEntries,
    subject: &str,
) {
    let open = async { open_audit(&audit_path?, pool).await };
    let cause = match tokio::time::timeout(AUDIT_OPEN_WAIT, open).await {
        Ok(Ok(audit)) => {
            let clock: Arc<dyn Clock> = Arc::new(SystemClock);
            let written = requests::write_entries(pool, &Arc::new(audit), entries, &clock).await;
            if let Some(stuck) = &written.stuck {
                eprintln!("warning: an earlier entry cannot be written to the audit log: {stuck}");
            }
            if written.outcome == AuditOutcome::Recorded {
                return;
            }
            written
                .cause
                .unwrap_or_else(|| "entries are still waiting".to_owned())
        }
        Ok(Err(e)) => format!("{e:#}"),
        Err(_) => format!("opening it took over {} s", AUDIT_OPEN_WAIT.as_secs()),
    };
    eprintln!("error: {subject} is revoked, but this is NOT in the audit log: {cause}");
    match requests::unwritten_entries(pool).await {
        Ok(entries) => {
            eprintln!("these entries are waiting in the database for the log to work:");
            for entry in entries {
                match serde_json::to_string(&entry) {
                    Ok(line) => eprintln!("{line}"),
                    Err(e) => eprintln!("(an entry cannot be shown: {e})"),
                }
            }
        }
        Err(e) => eprintln!("the waiting entries cannot be read: {e}"),
    }
    // Not by returning: the runtime waits for blocking work when it shuts down,
    // so an audit volume that has stalled would keep this process from ending.
    std::process::exit(1);
}
