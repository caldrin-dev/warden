//! Trusted host entry point. Only a signed, registered generation can launch.
//! No profile, signing socket or broker route enters the client sandbox.

use std::{
    io::Read,
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use futures_util::{StreamExt as _, stream::FuturesUnordered};
use serde::Deserialize;
use tokio::{net::TcpStream, time::timeout};
use warden_broker_proto::{
    Goal, Id, TargetName,
    launch::{Reference, Register, Request},
    release::RepoName,
};

use crate::{config, unix_now};

use super::{Launch, broker::Broker, tls::Route};

pub(super) mod controller;
mod http;

#[derive(Debug, clap::Args)]
pub(crate) struct Options {
    /// Allow bounded input to one approved interactive exec session.
    #[arg(long, conflicts_with = "managed")]
    stdin: bool,
    /// Require an enrolled controller and its private launch channel on stdin.
    #[arg(long)]
    managed: bool,
    /// The operation's purpose, shown to the owner.
    #[arg(long)]
    goal: Goal,
    /// One readable regular file in the enrolled checkout. Use its absolute path in the command.
    #[arg(long)]
    input: Option<PathBuf>,
    /// Enrolled tool name followed by its ordinary arguments.
    #[arg(last = true, required = true, num_args = 1..)]
    command: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    project: Id,
    repository: RepoName,
    checkout: PathBuf,
    target: TargetName,
    broker_ca: Option<PathBuf>,
    controller: Option<PathBuf>,
    tools: std::collections::BTreeMap<String, PathBuf>,
}

fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    ensure!(path.is_file(), "expected a regular file");
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(limit + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        u64::try_from(bytes.len())? <= limit,
        "launch file too large"
    );
    Ok(bytes)
}

impl Profile {
    fn load() -> Result<Self> {
        let path = config::config_path()?.with_file_name("launch.toml");
        let data = read(&path, 16384)?;
        let value: Self = toml::from_str(std::str::from_utf8(&data)?)
            .map_err(|_| anyhow::anyhow!("invalid launch enrollment"))?;
        ensure!(
            value.checkout.is_absolute()
                && value.checkout.canonicalize()? == value.checkout
                && std::env::current_dir()?.canonicalize()? == value.checkout
                && !path.canonicalize()?.starts_with(&value.checkout),
            "wrong launch checkout"
        );
        let root = std::process::Command::new("/usr/bin/git")
            .env_clear()
            .current_dir(&value.checkout)
            .args(["rev-parse", "--show-toplevel"])
            .output()?;
        ensure!(
            root.status.success()
                && root.stdout.strip_suffix(b"\n")
                    == Some(value.checkout.as_os_str().as_encoded_bytes()),
            "enrollment must match the Git root"
        );
        let output = std::process::Command::new("/usr/bin/git")
            .env_clear()
            .current_dir(&value.checkout)
            .args([
                "config",
                "--local",
                "--no-includes",
                "--null",
                "--get-all",
                "remote.origin.url",
            ])
            .output()?;
        let origin = output.stdout.strip_suffix(&[0]).context("missing origin")?;
        ensure!(
            output.status.success()
                && !origin.contains(&0)
                && crate::github_repo::from_remote_url(std::str::from_utf8(origin)?).as_ref()
                    == Some(&value.repository),
            "checkout does not match enrolled repository"
        );
        Ok(value)
    }

    fn paths(&self, tool: &str, input: Option<&Path>) -> Result<(PathBuf, PathBuf)> {
        let executable = self.tools.get(tool).context("tool not enrolled")?;
        ensure!(
            executable.is_absolute()
                && executable.is_file()
                && !executable.canonicalize()?.starts_with(&self.checkout),
            "invalid enrolled tool"
        );
        let input = if let Some(path) = input {
            let path = path.canonicalize()?;
            ensure!(
                path.starts_with(&self.checkout)
                    && path.is_file()
                    && !path.starts_with(self.checkout.join(".git")),
                "input outside checkout"
            );
            path
        } else {
            PathBuf::from("/dev/null")
        };
        Ok((executable.clone(), input))
    }
}

pub(crate) async fn run(options: Options, operation: Option<PathBuf>) -> Result<()> {
    let profile = Profile::load()?;
    let (tool, args) = options.command.split_first().context("missing tool")?;
    let (client, input) = profile.paths(tool, options.input.as_deref())?;
    let mut control = controller::Channel::connect(&profile, options.managed).await?;
    ensure!(
        control.is_none() || operation.is_none(),
        "managed requests come from the controller"
    );
    let upfront = operation
        .map(|path| -> Result<Request> {
            let request = serde_json::from_slice(&read(&path, 2 * 1024 * 1024)?)
                .map_err(|_| anyhow::anyhow!("invalid upfront request"))?;
            super::broker::canonical(request)
        })
        .transpose()?
        .or_else(|| control.as_mut().and_then(|peer| peer.upfront.take()));
    let registration = Register {
        session: control
            .as_ref()
            .map_or_else(Id::random, |peer| peer.session.clone()),
        generation: Id::random(),
        project: profile.project,
        repository: profile.repository,
        target: profile.target,
        goal: options.goal,
    };
    let ca = profile
        .broker_ca
        .as_ref()
        .map(|path| {
            ensure!(
                path.is_absolute() && !path.canonicalize()?.starts_with(&profile.checkout),
                "invalid broker CA path"
            );
            read(path, 16384)
        })
        .transpose()?;
    let broker = Broker::new(&config::load()?, registration, ca.as_deref(), control)?;
    let mut termination =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let sending = AtomicUsize::new(0);
    let result = tokio::select! {
        biased;
        () = broker.disconnected() => Err(anyhow::anyhow!("controller disconnected")),
        _ = termination.recv() => Err(anyhow::anyhow!("launch terminated")),
        _ = hangup.recv() => Err(anyhow::anyhow!("launch disconnected")),
        _ = tokio::signal::ctrl_c() => Err(anyhow::anyhow!("launch interrupted")),
        result = supervise(&broker, client, input, args, upfront, &sending,options.stdin) => result,
    };
    let closed = timeout(Duration::from_secs(5), broker.close())
        .await
        .context("generation close unconfirmed")
        .and_then(std::convert::identity);
    let result = match (result, closed) {
        (Err(primary), Err(_)) => Err(primary.context("generation close unconfirmed")),
        (outcome, close) => outcome.and(close),
    };
    if sending.load(Ordering::Acquire) != 0 {
        return result
            .and_then(|()| anyhow::bail!("incomplete stream"))
            .context("dispatch outcome uncertain, reconcile before retrying");
    }
    result
}

struct Generation<'a> {
    broker: &'a Broker,
    end: i64,
    upfront: Option<Reference>,
    started: AtomicBool,
    sending: &'a AtomicUsize,
    pending: AtomicUsize,
    stdin: Mutex<Option<tokio::process::ChildStdin>>,
}

async fn supervise(
    broker: &Broker,
    client: PathBuf,
    input: PathBuf,
    args: &[String],
    upfront: Option<Request>,
    sending: &AtomicUsize,
    interactive: bool,
) -> Result<()> {
    let registration = broker.register().await?;
    let origin = registration.origin.parse()?;
    let end = registration.end_before;
    let duration = u64::try_from(end.saturating_sub(unix_now()))?;
    ensure!((1..=900).contains(&duration), "invalid launch deadline");
    timeout(Duration::from_secs(duration), async {
        let upfront = match upfront {
            Some(request) => Some(broker.approve(&request, end).await?),
            None => None,
        };
        let mut launch =
            Launch::spawn(&client, &origin, &input, interactive, |_| args.to_vec()).await?;
        let generation = Generation {
            broker,
            end,
            upfront,
            started: AtomicBool::new(false),
            sending,
            pending: AtomicUsize::new(0),
            stdin: Mutex::new(launch.child.stdin.take()),
        };
        let mut out = launch.child.stdout.take().context("missing stdout")?;
        let mut err = launch.child.stderr.take().context("missing stderr")?;
        let mut stdout = tokio::io::stdout();
        let mut stderr = tokio::io::stderr();
        let drive = async {
            let tls = launch.tls.clone();
            let mut active = FuturesUnordered::new();
            let status = loop {
                let socket = tokio::select! {
                    biased;
                    Some(result)=active.next(),if !active.is_empty()=>{result?;continue;},
                    exit = launch.child.wait() => break exit?,
                    result = launch.listener.accept(),if active.len()<8 => result?.0,
                };
                if !launch.owns(&socket).await? {
                    continue;
                }
                active.push(serve(&tls, &generation, socket));
            };
            ensure!(
                status.success() && generation.pending.load(Ordering::Acquire) == 0,
                "tool failed"
            );
            ensure!(
                generation.started.load(Ordering::Acquire),
                "tool did not use its launch"
            );
            Ok::<_, anyhow::Error>(())
        };
        tokio::try_join!(
            drive,
            async { Ok(tokio::io::copy(&mut out, &mut stdout).await?) },
            async { Ok(tokio::io::copy(&mut err, &mut stderr).await?) }
        )?;
        Ok(())
    })
    .await
    .context("launch expired")?
}

async fn serve(
    endpoint: &super::tls::Endpoint,
    generation: &Generation<'_>,
    socket: TcpStream,
) -> Result<()> {
    let channel = timeout(Duration::from_secs(5), async {
        let mut first = [0];
        ensure!(socket.peek(&mut first).await? == 1, "client left");
        let route = if first[0] == 22 {
            Route::Direct
        } else {
            Route::Tunnel
        };
        endpoint.open(socket, route).await
    })
    .await??;
    http::serve(channel, generation).await
}
