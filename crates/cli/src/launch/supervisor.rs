//! Trusted host entry point. Only an authenticated, registered generation can launch.
//! No profile, signing socket or broker route enters the client sandbox.

use std::{
    io::Read,
    path::{Path, PathBuf},
    process::ExitStatus,
    sync::{
        Mutex, PoisonError,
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
    launch::{LAUNCH_PROTOCOL, Reference, Register, Request},
    release::RepoName,
};

use crate::{config, unix_now};

use super::{
    Launch,
    broker::Broker,
    caller::Caller,
    lease::{self, Periods},
    tls::Route,
};

pub(super) mod controller;
mod deploy;
mod http;

#[derive(Debug, clap::Args)]
pub(crate) struct Options {
    #[command(flatten)]
    deployment: deploy::Options,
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
    let deployment = options
        .deployment
        .validate(tool, args, operation.is_some())?;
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
        protocol: Some(LAUNCH_PROTOCOL),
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
    let broker = Broker::new(&config::load()?, registration, ca.as_deref(), control).await?;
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
        result = supervise(&broker, Tool { client,input,args,interactive:options.stdin,nomad:tool=="nomad" }, upfront, &sending,deployment) => result,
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
    step: Step<'a>,
    started: AtomicBool,
    sending: &'a AtomicUsize,
    /// Calls that the tool made and that did not end well, or not yet.
    pending: AtomicUsize,
    /// Why the first call that the tool left unanswered was.
    unanswered: Mutex<Option<anyhow::Error>>,
    stdin: Mutex<Option<tokio::process::ChildStdin>>,
}

impl Generation<'_> {
    /// Keep `why` a call has no answer until the tool ends, which decides whether it matters.
    fn leave(&self, why: anyhow::Error) {
        let mut slot = self
            .unanswered
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        slot.get_or_insert(why);
    }

    /// How the launch ended with a tool that ended with `status`.
    fn outcome(&self, status: ExitStatus) -> Result<()> {
        let done =
            status.success() || (matches!(self.step, Step::Plan(_)) && status.code() == Some(1));
        if done && self.pending.load(Ordering::Acquire) == 0 {
            ensure!(
                self.started.load(Ordering::Acquire),
                "tool did not use its launch"
            );
            return Ok(());
        }
        let failed = if done {
            "tool ended without an answer to one of its calls".to_owned()
        } else {
            format!("tool failed ({status})")
        };
        let mut slot = self
            .unanswered
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Err(match slot.take() {
            Some(why) => why.context(failed),
            None => anyhow::anyhow!(failed),
        })
    }
}

enum Step<'a> {
    Ordinary(Option<Reference>),
    Plan(Reference),
    Run(&'a deploy::Monitor),
    Logs(&'a warden_broker_proto::operation::Digest),
    Cleanup(&'a str, &'a warden_broker_proto::operation::Digest),
}

struct Tool<'a> {
    nomad: bool,
    client: PathBuf,
    input: PathBuf,
    args: &'a [String],
    interactive: bool,
}

struct Session<'a> {
    broker: &'a Broker,
    tool: Tool<'a>,
    origin: url::Url,
    sending: &'a AtomicUsize,
}

async fn supervise(
    broker: &Broker,
    tool: Tool<'_>,
    upfront: Option<Request>,
    sending: &AtomicUsize,
    deployment: Option<deploy::Workflow>,
) -> Result<()> {
    let registration = broker.register().await?;
    let origin = registration.origin.parse()?;
    let end = registration.end_before;
    let lease = end.saturating_sub(unix_now());
    ensure!((1..=900).contains(&lease), "invalid launch deadline");
    let work = async {
        let session = Session {
            broker,
            tool,
            origin,
            sending,
        };
        if let Some(workflow) = deployment {
            return workflow.run(&session).await;
        }
        let upfront = match upfront {
            Some(request) => Some(broker.approve(&request, None).await?),
            None => None,
        };
        session
            .command(session.tool.args, Step::Ordinary(upfront))
            .await
    };
    let renew = async || broker.renew().await;
    lease::hold(end, Periods::default(), unix_now, renew, Box::pin(work)).await
}

impl Session<'_> {
    async fn spawn(&self, original: &[String]) -> Result<Launch> {
        use rustix::fs::{Mode, OFlags, getpath, open};
        use std::{fs::File, process::Stdio};
        let mut argv = original.to_vec();
        let mut input = self.tool.input.as_path();
        let stdin = if self.tool.nomad
            && input != Path::new("/dev/null")
            && matches!(argv.as_slice(),[group,action,..,file] if group=="job" && matches!(action.as_str(),"plan"|"run") && Path::new(file)==input)
        {
            // File arguments make Nomad write a temporary copy. Pass the
            // checked descriptor directly and grant no directory writes.
            ensure!(
                !self.tool.interactive,
                "job input conflicts with interactive input"
            );
            let file = File::from(open(
                input,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
                Mode::empty(),
            )?);
            let meta = file.metadata()?;
            ensure!(
                meta.is_file()
                    && meta.len() <= 1024 * 1024
                    && getpath(&file)?.as_bytes() == input.as_os_str().as_encoded_bytes(),
                "invalid job input"
            );
            argv.pop();
            argv.push("-".into());
            input = Path::new("/dev/null");
            Stdio::from(file)
        } else if self.tool.interactive {
            Stdio::piped()
        } else {
            Stdio::null()
        };
        Launch::spawn(&self.tool.client, &self.origin, input, stdin, |_| argv).await
    }

    async fn command(&self, args: &[String], step: Step<'_>) -> Result<()> {
        let mut launch = self.spawn(args).await?;
        let generation = Generation {
            broker: self.broker,
            step,
            started: AtomicBool::new(false),
            sending: self.sending,
            pending: AtomicUsize::new(0),
            unanswered: Mutex::default(),
            stdin: Mutex::new(launch.child.stdin.take()),
        };
        let mut out = launch.child.stdout.take().context("missing stdout")?;
        let mut err = launch.child.stderr.take().context("missing stderr")?;
        let mut stdout = tokio::io::stdout();
        let mut stderr = tokio::io::stderr();
        let drive = async {
            let tls = launch.tls.clone();
            let mut active = FuturesUnordered::new();
            let mut exited = None;
            // The calls outlive the tool: one that was not sent is ended, and the outcome of
            // one that was is recorded.
            while exited.is_none() || !active.is_empty() {
                let socket = tokio::select! {
                    biased;
                    Some(result) = active.next(), if !active.is_empty() => {
                        match result {
                            Err(why) if exited.is_some() => generation.leave(why),
                            result => result?,
                        }
                        continue;
                    }
                    exit = launch.child.wait(), if exited.is_none() => {
                        exited = Some(exit?);
                        continue;
                    }
                    result = launch.listener.accept(), if exited.is_none() && active.len() < 8 => {
                        result?.0
                    }
                };
                match launch.owns(&socket).await {
                    Ok(true) => {
                        let pid = launch.child.id().context("client ended")?;
                        let caller = Caller::new(&socket, pid)?;
                        active.push(serve(&tls, &generation, socket, caller));
                    }
                    Ok(false) => {}
                    // It cannot be inspected once it exited, which is seen next.
                    Err(_) if !launch.is_live().unwrap_or(false) => {}
                    Err(why) => return Err(why),
                }
            }
            generation.outcome(exited.context("missing exit status")?)
        };
        tokio::try_join!(
            drive,
            async { Ok(tokio::io::copy(&mut out, &mut stdout).await?) },
            async { Ok(tokio::io::copy(&mut err, &mut stderr).await?) }
        )?;
        Ok(())
    }
}

async fn serve(
    endpoint: &super::tls::Endpoint,
    generation: &Generation<'_>,
    socket: TcpStream,
    caller: Caller,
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
    http::serve(channel, &caller, generation).await
}
