//! `warden request app`: ask the owner to trust an app for a role, with a proof that the app
//! signed. An approval gives this agent nothing, so there is nothing to set up here.

use std::fs;
use std::path::PathBuf;

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use clap::Args;
use ssh_key::{HashAlg, PublicKey};
use warden_broker_proto::doctor::sanitize;
use warden_broker_proto::output::{self, print};
use warden_broker_proto::signing::Audience;
use warden_broker_proto::{
    Access, AppName, AppRole, CreateRequest, Goal, TrustedAppAccess, Window, enrolment_message,
};

use super::{Approval, Pending, decision, resolve_context, subject};
use crate::client::fetch_info;
use crate::config::Config;
use crate::request_context::RequestContext;
use crate::sign::read_signing_key;
use crate::{EXIT_ERROR, EXIT_USAGE, Exit, client, guidance, http, local_time};

const TOO_OLD: &str = "this broker is too old to trust an app. The owner can upgrade it";

/// The first and last line of what `ssh-keygen -Y sign` writes.
const ARMOR: (&str, &str) = (
    "-----BEGIN SSH SIGNATURE-----",
    "-----END SSH SIGNATURE-----",
);

/// How the binary form of an SSH signature begins.
const MAGIC: &[u8] = b"SSHSIG";

/// An app, the role that it is to have, and the proof that it has its key.
#[derive(Debug, Args)]
pub(crate) struct AppNeed {
    /// The name of the app: lowercase letters, digits and hyphens. No agent has it.
    name: AppName,
    /// What the app may do: `launcher` or `approval_screen`.
    #[arg(long)]
    role: AppRole,
    /// The app's SSH public key (.pub), `ed25519` or ECDSA P-256. The app signs nothing else
    /// with it.
    #[arg(long, value_name = "FILE")]
    public_key: PathBuf,
    /// How long the app has the role, 1m to 365d (for example 30d).
    #[arg(long = "for", required_unless_present = "print_message")]
    window: Option<Window>,
    /// The message of --print-message, signed by the app's key: what `ssh-keygen -Y sign -n
    /// warden-app-enrolment-v1` writes, or the base64 in it on one line. `-` is standard input.
    #[arg(long, value_name = "FILE", required_unless_present = "print_message")]
    proof: Option<String>,
    /// Print the message that the app has to sign for this broker, name, role and key, and
    /// nothing else. Asks the owner nothing: it reads the broker's public information, to name
    /// the broker in the message.
    #[arg(long, conflicts_with_all = ["proof", "window", "goal", "session", "link"])]
    print_message: bool,
    /// What the app is for, shown to the owner.
    #[arg(long, required_unless_present = "print_message")]
    goal: Option<Goal>,
}

/// Ask the owner to trust the app of `need`, or print what the app has to sign first.
///
/// # Errors
/// If a file cannot be used or the broker is too old, before the owner is asked; those of any
/// request.
pub(crate) async fn request_app(need: AppNeed, context: RequestContext) -> Result<()> {
    let key = read_signing_key(&need.public_key)?;
    if need.print_message {
        let audience = audience(&crate::config::load()?).await?;
        let fingerprint = key.fingerprint(HashAlg::Sha256).to_string();
        let message = enrolment_message(&audience, &need.name, need.role, &fingerprint);
        print!("{message}");
        return Ok(());
    }
    let (Some(window), Some(proof), Some(goal)) = (need.window, need.proof, need.goal) else {
        bail!(Exit::new(
            EXIT_USAGE,
            "--for, --proof and --goal are needed to ask the owner"
        ));
    };
    let access = Access::TrustedApp(Box::new(TrustedAppAccess {
        app: need.name,
        role: need.role,
        public_key: line(&key)?,
        proof: read_proof(&proof)?,
    }));
    let (session, link) = resolve_context(context)?;
    let (config, client) = client()?;
    audience(&config).await?;
    let subject = subject(&access);
    let what = crate::needs::describe(&access);
    let req = CreateRequest {
        goal,
        access,
        window,
        session,
        link,
    };
    match decision(&config, &client, &req, &subject, Pending::Same).await? {
        Approval::Allowed { until } => tell(&match until {
            Some(until) => format!("approved: {what}, until {}", local_time(until)),
            None => format!("approved: {what}"),
        }),
        Approval::Grant(..) => bail!("the broker returned a grant for a trusted app"),
    }
}

fn line(key: &PublicKey) -> Result<String> {
    key.to_openssh()
        .map_err(|e| anyhow!("cannot encode the public key: {e}"))
}

/// The audience of the broker of `config`, which knows trusted apps.
///
/// # Errors
/// If it cannot be asked, does not know them, or is not the broker that `warden login` pinned.
async fn audience(config: &Config) -> Result<Audience> {
    let info = fetch_info(&config.server, config.server_key.as_ref()).await?;
    if !info.trusted_apps {
        bail!(Exit::new(EXIT_ERROR, TOO_OLD));
    }
    if let Some(pinned) = &config.ssh_key {
        ensure!(
            pinned.audience == info.audience,
            "the broker reports another audience than the one pinned at login: `warden doctor` \
             says what to do"
        );
    }
    Ok(info.audience)
}

/// The proof in `file`, as a request sends it: the base64 of an SSH signature, on one line.
///
/// # Errors
/// If it holds anything else, which is not repeated: it may be a private key by mistake.
fn read_proof(file: &str) -> Result<String> {
    let bytes = if file == "-" {
        http::read_limited(std::io::stdin().lock(), "the proof on standard input")?
    } else {
        let name = format!("proof file {}", sanitize(file));
        let opened = fs::File::open(file).with_context(|| format!("cannot open {name}"))?;
        http::read_limited(opened, &name)?
    };
    signature_in(&bytes).with_context(|| {
        format!(
            "{} holds no SSH signature: give the file that `ssh-keygen -Y sign` wrote, or the \
             base64 in it",
            sanitize(file)
        )
    })
}

fn signature_in(bytes: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(bytes).ok()?.trim();
    let body = match text.strip_prefix(ARMOR.0) {
        Some(rest) => rest.strip_suffix(ARMOR.1)?,
        None => text,
    };
    let blob: String = body.split_ascii_whitespace().collect();
    let is_signature = STANDARD
        .decode(&blob)
        .is_ok_and(|binary| binary.starts_with(MAGIC));
    is_signature.then_some(blob)
}

/// Print `report`, which says that the app is trusted.
///
/// # Errors
/// If it cannot be written, with the report.
fn tell(report: &str) -> Result<()> {
    let report = sanitize(report);
    output::report(format_args!("{report}"))
        .map_err(|e| anyhow!(guidance::app_trusted_but_not_written(&report, &e)))
}
