//! Steps of `warden-server`'s commands.

use std::io::IsTerminal as _;
use std::path::Path;
use std::pin::pin;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context as _, Result, bail};
use sqlx::PgPool;
use tracing_subscriber::EnvFilter;
use warden_broker_proto::AgentName;
use warden_broker_proto::output::{self, Log, Stream, eprintln, println};

use crate::audit::{self, AuditLog};
use crate::config::{Config, UrlTransport};
use crate::private_files::{self, DirectoryState};
use crate::requests::{self, AuditOutcome, Clock, StoredEntries, SystemClock, Teller};
use crate::store;

/// Longest a revocation command waits to open the audit log, which verifies
/// all of it.
const AUDIT_OPEN_WAIT: Duration = Duration::from_secs(30);

/// How long a server that stays up without its database or its log waits before it opens
/// it again, and how often one that is still opening its log looks at how long that takes.
const TRY_AGAIN: Duration = Duration::from_secs(15);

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

const LOG_UNAVAILABLE: &str = "\
    warden has not started, because it cannot read the audit log in its database. This began \
    at least 5 minutes ago. Nothing works until it can, revoking included. SSH certificates \
    and GitHub tokens already issued work until they end. The database may be down or slow, a \
    migration or a grant on the log's table may be missing, the log of an earlier version may \
    not be imported yet, or the database server may run with fsync off. Look at the server's log, and follow \"If the audit log cannot be \
    written\" in docs/deployment.md.";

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

/// Open the audit log in `pool`. One that does not verify opens and takes no entry.
///
/// # Errors
/// The log cannot be read.
pub async fn open_audit(pool: &PgPool) -> Result<AuditLog> {
    AuditLog::open(pool).await.context("opening the audit log")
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
    let audience = config.audience_path.as_path();
    let relay_key = config.relay.host_key_path.as_path();
    let others = [audience, relay_key];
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
    private_files::check_directories(&[audience]).await?;
    if config.relay.public_addr.is_some() {
        private_files::check_directories(&[relay_key]).await?;
    }
    Ok(state)
}

/// Tells the owner, once it has lasted some minutes and then once a day, that the server
/// does not start.
struct NotStarted<'a> {
    teller: Teller<'a>,
    title: &'static str,
    message: &'static str,
    /// How long it has to last before the owner is told next.
    tell_at: Duration,
}

impl<'a> NotStarted<'a> {
    const fn new(teller: Teller<'a>, title: &'static str, message: &'static str) -> Self {
        Self {
            teller,
            title,
            message,
            tell_at: DATABASE_PATIENCE,
        }
    }

    /// It has lasted for `waited`: tell the owner if that is due.
    async fn lasted(&mut self, waited: Duration) {
        if waited < self.tell_at {
            return;
        }
        let again = match self.teller.ring(self.title.to_owned(), self.message).await {
            Ok(channel) => {
                tracing::warn!(channel, title = self.title, "told the owner");
                DATABASE_TOLD_AGAIN
            }
            Err(e) => {
                tracing::error!(error = %e, title = self.title, "could not tell the owner");
                DATABASE_RETRY
            }
        };
        self.tell_at = waited + again;
    }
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
) -> Result<PgPool> {
    let title = "warden: not started, database unavailable";
    let mut not_started = NotStarted::new(teller, title, DATABASE_UNAVAILABLE);
    let mut directory = None;
    loop {
        directory = Some(check_directories(config, directory.as_ref()).await?);
        let opened = store::open_existing(&config.db_path).await;
        let e = match opened {
            Err(e) if store::may_open_later(&e) => e,
            done => return done,
        };
        tracing::error!(
            error = %format_args!("{e:#}"),
            seconds = TRY_AGAIN.as_secs(),
            "warden has not started: it cannot open its database. It stays up and tries again"
        );
        not_started.lasted(elapsed()).await;
        pause(Wait::ToTryAgain(TRY_AGAIN)).await;
    }
}

/// [`open_audit`] for the server. A log that was cut, replaced or changed opens: the
/// server starts, serves what ends access, and tells the owner at its first sweep. While
/// the log cannot be read at all, the server stays up and tries again every few seconds,
/// as [`open_database_or_tell`] does and for the same reason. The owner is told through
/// `teller` once that has lasted some minutes, and once a day after that. So they are when
/// opening it just takes that long, which goes on: a database that no longer answers gives
/// no error.
///
/// Every wait goes through `pause`. `elapsed` says how long ago the start began, by a
/// clock that nobody can set.
pub async fn open_audit_or_tell(
    pool: &PgPool,
    teller: Teller<'_>,
    pause: impl AsyncFn(Wait),
    elapsed: impl Fn() -> Duration,
) -> AuditLog {
    let title = "warden: not started, audit log unavailable";
    let mut not_started = NotStarted::new(teller, title, LOG_UNAVAILABLE);
    let began = elapsed();
    loop {
        let mut opening = pin!(AuditLog::open(pool));
        let opened = loop {
            tokio::select! {
                biased;
                opened = &mut opening => break opened,
                () = pause(Wait::ForOpening(TRY_AGAIN)) => {
                    not_started.lasted(elapsed().saturating_sub(began)).await;
                }
            }
        };
        let e = match opened {
            Ok(audit) => return audit,
            Err(e) => e,
        };
        tracing::error!(
            error = %e,
            seconds = TRY_AGAIN.as_secs(),
            "warden has not started: it cannot read the audit log. It stays up and tries again"
        );
        not_started.lasted(elapsed().saturating_sub(began)).await;
        pause(Wait::ToTryAgain(TRY_AGAIN)).await;
    }
}

/// `warden-server audit accept`: start a new log in `pool` in place of one that does not
/// verify. Without the number of the last entry recorded as `last_entry`, only say what is
/// wrong and what is missing.
///
/// # Errors
/// Nothing was accepted, for the reason given.
pub async fn accept_audit(pool: &PgPool, last_entry: Option<u64>) -> Result<()> {
    let why = match audit::verify(pool).await {
        Ok(end) => {
            println!(
                "the audit log verifies and ends with entry {}, the last one recorded: nothing \
                 to accept",
                end.seq
            );
            return Ok(());
        }
        Err(e) if e.is_refusal() => e,
        Err(e) => return Err(e).context("checking the audit log"),
    };
    let recorded = audit::last_recorded(pool)
        .await
        .context("reading the last entry recorded")?;
    eprintln!("the audit log is refused: {why}.");
    eprintln!(
        "the last entry warden recorded is {} (hash {}). A whole copy of the log ends with it: \
         look for one in the backups of the database first. If this database had its log in a \
         file until now, import that instead with `warden-server audit import`.",
        recorded.seq, recorded.hash
    );
    let Some(last_entry) = last_entry else {
        bail!(
            "nothing changed. To start a new log and keep the damaged one in a table of its own, \
             stop warden and run `warden-server audit accept --last-entry {}`",
            recorded.seq
        );
    };
    AuditLog::accept(pool, last_entry)
        .await
        .context("nothing changed")?;
    println!(
        "audit log accepted: a new one starts with an entry naming the old one's last entry, and \
         the old one is in a table audit_entries_archive_<time>"
    );
    Ok(())
}

/// `warden-server audit verify`: verify the log in the database that the marker `db` names,
/// and say if entries wait there to be written to it. Changes nothing.
///
/// # Errors
/// The log does not verify, or the database cannot be read.
pub async fn verify_audit(db: &Path) -> Result<()> {
    let pool = store::open_read_only(db).await?;
    let end = audit::verify(&pool)
        .await
        .context("verifying the audit log")?;
    println!("audit log ok: {} entries, last hash {}", end.seq, end.hash);
    let waiting = requests::unwritten_entries(&pool)
        .await
        .context("the chain is intact, but the entries waiting for it cannot be read")?;
    if !waiting.is_empty() {
        eprintln!(
            "warning: {} entries are waiting in the database and are not in the log yet: a \
             running server writes them once the log works",
            waiting.len()
        );
    }
    Ok(())
}

/// `warden-server audit verify --from`: verify the log exported to, or once written to, the
/// file at `path`.
///
/// # Errors
/// The file cannot be read or does not verify.
pub fn verify_audit_file(path: &Path) -> Result<()> {
    let end = audit::verify_file(path).with_context(|| format!("verifying {}", path.display()))?;
    println!("audit log ok: {} entries, last hash {}", end.seq, end.hash);
    eprintln!(
        "note: a file cut at the end of an entry verifies too: compare that hash with the one \
         expected"
    );
    Ok(())
}

/// `warden-server audit import`: move the log in the file at `path` into `pool`.
///
/// # Errors
/// Nothing was imported, for the reason given.
pub async fn import_audit(pool: &PgPool, path: &Path) -> Result<()> {
    let end = audit::import(pool, path)
        .await
        .with_context(|| format!("importing {}: nothing was imported", path.display()))?;
    println!("imported {} entries, last hash {}", end.seq, end.hash);
    // The log is in place, so this fails nothing.
    let why = match audit::analyze(pool).await {
        Ok(true) => return Ok(()),
        Ok(false) => "this role may not".to_owned(),
        Err(e) => e.to_string(),
    };
    eprintln!(
        "warning: the database has no statistics of the imported entries ({why}), so a check of a \
         large log can be slow. Run `ANALYZE audit_entries` as the owner of the table"
    );
    Ok(())
}

/// `warden-server audit export`: write the log in the database that the marker `db` names to
/// standard output, as JSON lines.
///
/// # Errors
/// The log does not verify, or it cannot be read or written: the output is then not whole.
pub async fn export_audit(db: &Path) -> Result<()> {
    let pool = store::open_read_only(db).await?;
    let mut out = tokio::io::BufWriter::new(tokio::io::stdout());
    let end = audit::export(&pool, &mut out)
        .await
        .context("exporting the audit log: the output is not whole")?;
    eprintln!("exported {} entries, last hash {}", end.seq, end.hash);
    Ok(())
}

/// Write `entries`, those of a revocation of `subject` (such as `agent build-agent`)
/// that has taken effect to the audit log in `pool`. If that fails, print
/// what is missing, as an operator command has no server log, and end the
/// process with status 1. A running server writes those entries once the log
/// works.
pub async fn record_revocation(pool: &PgPool, entries: &StoredEntries, subject: &str) {
    let cause = match tokio::time::timeout(AUDIT_OPEN_WAIT, open_audit(pool)).await {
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
    // Not by returning, so that every command that revokes reports this the same way.
    std::process::exit(1);
}
