//! Trusted host entry point. Only an authenticated, registered generation can launch.
//! No profile, signing socket or broker route enters the client sandbox.

use std::{
    io::Read,
    path::{Path, PathBuf},
    process::ExitStatus,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use futures_util::{StreamExt as _, stream::FuturesUnordered};
use serde::Deserialize;
use tokio::{net::TcpStream, sync::watch, time::timeout};
use warden_broker_proto::{
    Goal, Id, TargetName,
    launch::{LAUNCH_PROTOCOL, Reference, Register, Request},
    offers::OfferPart,
    release::RepoName,
};

use crate::{config, needs::Launches, pause::Pause, unix_now};

use super::{
    Launch, To, aws,
    broker::{Broker, USE},
    caller::{Caller, Gone, Sent},
    lease::{self, Periods},
    tls::Route,
};

pub(super) mod controller;
mod deploy;
mod http;
mod nomad_node;
#[cfg(test)]
mod tests;

/// How long the calls of a tool that ended may take before the launcher says what it waits for.
const QUIET: Pause = Pause::new(Duration::from_secs(2));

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
    /// Where the calls go: one of the targets that this checkout is enrolled for (default: the
    /// `target` of its launch.toml).
    #[arg(long)]
    target: Option<TargetName>,
    /// The operation's purpose, shown to the owner.
    #[arg(long)]
    goal: Goal,
    /// One readable regular file in the enrolled checkout. Use its absolute path in the command.
    #[arg(long)]
    input: Option<PathBuf>,
    /// Private Wrangler project snapshot, with arguments relative to this directory.
    #[arg(long, conflicts_with = "input")]
    input_dir: Option<PathBuf>,
    /// Enrolled tool name followed by its ordinary arguments. For one Nomad worker,
    /// use `nomad worker <status|enable|disable|drain|cancel-drain> <full-uuid>`.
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
    /// Those that a launch can name instead of `target`.
    #[serde(default)]
    targets: Vec<TargetName>,
    tools: std::collections::BTreeMap<String, aws::Tool>,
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
        let git = || {
            let mut git = std::process::Command::new("/usr/bin/git");
            git.env_clear().current_dir(&value.checkout);
            git
        };
        // Both at once, as neither needs the other.
        let root = git()
            .args(["rev-parse", "--show-toplevel"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()?;
        let output = git()
            .args([
                "config",
                "--local",
                "--no-includes",
                "--null",
                "--get-all",
                "remote.origin.url",
            ])
            .output();
        let root = root.wait_with_output()?;
        ensure!(
            root.status.success()
                && root.stdout.strip_suffix(b"\n")
                    == Some(value.checkout.as_os_str().as_encoded_bytes()),
            "enrollment must match the Git root"
        );
        let output = output?;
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

    /// The target that `asked` names, or that of a launch which names none.
    ///
    /// # Errors
    /// One that this checkout is not enrolled for.
    fn target(&self, asked: Option<&TargetName>) -> Result<TargetName> {
        let asked = asked.unwrap_or(&self.target);
        ensure!(
            self.enrolled().any(|target| target == asked),
            "this checkout is not enrolled for the target {asked}. It is for: {}",
            self.enrolled()
                .map(TargetName::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        );
        Ok(asked.clone())
    }

    fn enrolled(&self) -> impl Iterator<Item = &TargetName> {
        std::iter::once(&self.target).chain(&self.targets)
    }

    /// The executable of `tool`, the arguments that it always has, and the input file.
    fn paths(&self, tool: &str, input: Option<&Path>) -> Result<(PathBuf, &[String], PathBuf)> {
        let tool = self.tools.get(tool).context("tool not enrolled")?;
        let executable = tool.path();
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
        Ok((executable.to_owned(), tool.args(), input))
    }
}

/// What the current directory is enrolled to launch.
///
/// # Errors
/// If it is not the root of an enrolled checkout.
pub(crate) fn enrolled() -> Result<Launches> {
    let Profile {
        target,
        targets,
        project,
        repository,
        ..
    } = Profile::load()?;
    Ok(Launches {
        target,
        others: targets,
        project,
        repository,
    })
}

/// The names of the tools that the current directory is enrolled for.
///
/// # Errors
/// If it is not the root of an enrolled checkout.
pub(crate) fn enrolled_tools() -> Result<Vec<String>> {
    Ok(Profile::load()?.tools.into_keys().collect())
}

/// The certificates in the file at `path`, which is not in `checkout`.
fn broker_ca(path: Option<&Path>, checkout: &Path) -> Result<Option<Vec<u8>>> {
    path.map(|path| {
        ensure!(
            path.is_absolute() && !path.canonicalize()?.starts_with(checkout),
            "invalid broker CA path"
        );
        read(path, 16384)
    })
    .transpose()
}

const UNREAD: &str = "the broker did not say which targets are of AWS, so the one that this command \
                      means is not known: the launch did not start, and nothing was sent for it";

/// Have `broker` register the target that the AWS CLI with `args` names, and give the arguments that
/// it gets. `target` is that of the launch, if it names one. The CLI is `tool` if it is enrolled as
/// that, and under any other name it is a tool whose launch goes to AWS and that names a profile.
///
/// With the arguments comes why that could not be told of a tool with another name. A launch that
/// turns out to go to AWS fails for it.
///
/// # Errors
/// If the command does not name one target, or the broker does not say which of them are of AWS and
/// that decides.
async fn aim(
    broker: &mut Broker,
    tool: &str,
    target: Option<&TargetName>,
    enrolled: &[TargetName],
    args: &[String],
) -> Result<(Vec<String>, Option<anyhow::Error>)> {
    let session = std::env::var("AWS_PROFILE").ok();
    let is_named = tool == aws::TOOL;
    if !is_named && !aws::names_profile(args, session.as_deref()) {
        return Ok((args.to_vec(), None));
    }
    let (at_aws, unread) = match broker.offers().await {
        Ok(offers) => (offers.aws_launches, None),
        Err(why) => (Vec::new(), Some(why.context(UNREAD))),
    };
    if !is_named && !at_aws.contains(&broker.registration.target) {
        return Ok((args.to_vec(), unread));
    }
    let choice = aws::Choice {
        target,
        profile: session.as_deref(),
        enrolled: &enrolled.iter().collect::<Vec<_>>(),
        at_aws: &at_aws,
    };
    // The same tool calls R2, for which the broker need not answer this.
    if let Some(why) = unread
        && !choice.is_certain(args)?
    {
        return Err(why);
    }
    let (chosen, rest) = choice.of(args)?;
    if let Some(chosen) = chosen {
        broker.registration.target = chosen;
    }
    Ok((rest, None))
}

/// What a launch of `tool` to AWS knows of its target, or `None` if it goes elsewhere.
async fn at_aws(broker: &Broker, tool: &Tool<'_>) -> Result<Option<aws::Session>> {
    if !broker.is_aws() {
        return Ok(None);
    }
    aws::check_folder(&tool.client, &aws::private_folders(&tool.checkout)?)?;
    aws::check_source(tool.args)?;
    let target = &broker.registration.target;
    let offers = broker.offers().await;
    let offers = offers.context("the launch did not start, and nothing was sent for it")?;
    ensure!(
        !offers.unavailable.contains(&OfferPart::Aws),
        "the broker cannot read its AWS targets now: nothing was sent, so try again"
    );
    let mut offers = offers.aws.into_iter();
    let offer = offers.find(|offer| offer.name == *target);
    let shown = offer.and_then(|offer| offer.destination);
    let region = shown.and_then(|shown| shown.regions.into_iter().next());
    Ok(Some(aws::Session { region }))
}

/// Seed the random generator of TLS on a thread of its own. Its first use in a process measures
/// the jitter of the processor for some 20 ms, which the first call to the broker would wait for.
fn seed_early() {
    std::thread::spawn(|| {
        // Whoever needs randomness gets the error, if there is one: nothing uses this byte.
        let _ = aws_lc_rs::rand::fill(&mut [0]);
    });
}

pub(crate) async fn run(options: Options, operation: Option<PathBuf>) -> Result<()> {
    seed_early();
    let profile = Profile::load()?;
    let target = profile.target(options.target.as_ref())?;
    let (tool, args) = options.command.split_first().context("missing tool")?;
    let (client, fixed, input) = profile.paths(tool, options.input.as_deref())?;
    let fixed = fixed.to_vec();
    let enrolled: Vec<TargetName> = profile.enrolled().cloned().collect();
    let node = nomad_node::Command::parse(tool, args, &options, operation.is_some())?;
    let project = options
        .input_dir
        .as_deref()
        .map(|dir| super::node::project_path(&profile.checkout, dir))
        .transpose()?;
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
        target,
        goal: options.goal,
    };
    let ca = broker_ca(profile.broker_ca.as_deref(), &profile.checkout)?;
    let mut broker = Broker::new(&config::load()?, registration, ca.as_deref(), control).await?;
    let (args, unread) = aim(&mut broker, tool, options.target.as_ref(), &enrolled, args).await?;
    let tool = Tool {
        client,
        checkout: profile.checkout,
        fixed,
        input,
        project,
        args: &args,
        node,
        unread,
        interactive: options.stdin,
        nomad: tool == "nomad",
    };
    let mut termination =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let sent = Sent::default();
    let result = tokio::select! {
        biased;
        () = broker.disconnected() => Err(anyhow::anyhow!("controller disconnected")),
        _ = termination.recv() => Err(anyhow::anyhow!("launch terminated")),
        _ = hangup.recv() => Err(anyhow::anyhow!("launch disconnected")),
        _ = tokio::signal::ctrl_c() => Err(anyhow::anyhow!("launch interrupted")),
        result = supervise(&broker, tool, upfront, &sent, deployment) => result,
    };
    let closed = timeout(Duration::from_secs(5), broker.close())
        .await
        .context("generation close unconfirmed")
        .and_then(std::convert::identity);
    let result = match (result, closed) {
        (Err(primary), Err(_)) => Err(primary.context("generation close unconfirmed")),
        (outcome, close) => outcome.and(close),
    };
    // Whatever ended the launch: a call without its answer may have taken effect.
    let is_open = sent.is_open();
    let result = if is_open || sent.has_left_any() {
        result.and_then(|()| anyhow::bail!("incomplete call"))
    } else {
        result
    };
    // An agent that reads only why it failed runs the command again, with its earlier changes.
    let result = result.map_err(|why| match sent.to_check() {
        Some(check) => why.context(check),
        None => why,
    });
    if is_open {
        return result.context("dispatch outcome uncertain, reconcile before retrying");
    }
    result
}

struct Generation<'a> {
    broker: &'a Broker,
    wrangler: bool,
    step: Step<'a>,
    started: AtomicBool,
    sent: &'a Sent,
    /// Calls that the tool made and that did not end well, or not yet.
    pending: AtomicUsize,
    /// Why the first call that the tool left unanswered was.
    unanswered: Mutex<Option<anyhow::Error>>,
    stdin: Mutex<Option<tokio::process::ChildStdin>>,
}

impl Generation<'_> {
    /// Keep `why` a call has no answer until the tool ends, which decides whether it matters.
    /// The first counts, but one that the tool did not cause by leaving counts before those.
    fn leave(&self, why: anyhow::Error) {
        let mut slot = self
            .unanswered
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if slot
            .as_ref()
            .is_none_or(|kept| kept.is::<Gone>() && !why.is::<Gone>())
        {
            *slot = Some(why);
        }
    }

    /// How the launch ended with a tool that ended with `status`, or that is stopped because it
    /// left a call that was sent. That call fails the launch, and [`run`] says what became of it.
    fn outcome(&self, status: Option<ExitStatus>) -> Result<()> {
        let has_left = self.sent.has_left_any();
        let done = status.is_some_and(|status| {
            status.success() || (matches!(self.step, Step::Plan(_)) && status.code() == Some(1))
        });
        let why = self
            .unanswered
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
            // Why another call was not sent would read as if the one that was left was not.
            .filter(|why| !(has_left && why.is::<Gone>()));
        let failed = match status {
            Some(status) if !done => format!("tool failed ({status})"),
            Some(_) => "tool ended without an answer to one of its calls".to_owned(),
            None => "tool stopped".to_owned(),
        };
        if done && !has_left && self.pending.load(Ordering::Acquire) == 0 {
            ensure!(
                self.started.load(Ordering::Acquire),
                "tool did not use its launch"
            );
            return Ok(());
        }
        Err(match why {
            Some(why) => why.context(failed),
            None => anyhow::anyhow!(failed),
        })
    }
}

enum Step<'a> {
    Ordinary(Option<Reference>),
    Node(&'a nomad_node::Command),
    Plan(Reference),
    Run(&'a deploy::Monitor),
    Logs(&'a warden_broker_proto::operation::Digest),
    Cleanup(&'a str, &'a warden_broker_proto::operation::Digest),
}

struct Tool<'a> {
    nomad: bool,
    node: Option<nomad_node::Command>,
    client: PathBuf,
    checkout: PathBuf,
    /// The arguments that come before those of the session.
    fixed: Vec<String>,
    input: PathBuf,
    project: Option<PathBuf>,
    args: &'a [String],
    /// Why it is not known which target `args` mean, if they go to AWS.
    unread: Option<anyhow::Error>,
    interactive: bool,
}

struct Session<'a> {
    broker: &'a Broker,
    tool: Tool<'a>,
    origin: url::Url,
    aws: Option<aws::Session>,
    sent: &'a Sent,
}

async fn supervise(
    broker: &Broker,
    mut tool: Tool<'_>,
    upfront: Option<Request>,
    sent: &Sent,
    deployment: Option<deploy::Workflow>,
) -> Result<()> {
    let registration = broker.register().await;
    let registration =
        registration.context("the launch did not start, and nothing was sent for it")?;
    ensure!(
        tool.node.is_none()
            || (registration.tailnet.is_none() && registration.cloudflare_account.is_none()),
        "a worker command requires a Nomad cluster"
    );
    ensure!(
        registration.tailnet.is_none() || deployment.is_none(),
        "only a Nomad cluster takes a deployment, and this target is a tailnet"
    );
    // Only a stream takes the input, and a tool that reads it would wait for ever.
    ensure!(
        registration.tailnet.is_none() || !tool.interactive,
        "--stdin is for an exec session of Nomad, and this target is a tailnet"
    );
    ensure!(
        registration.cloudflare_account.is_none() || (deployment.is_none() && !tool.interactive),
        "Cloudflare does not take Nomad deployment or exec flags"
    );
    ensure!(
        !broker.is_aws() || (deployment.is_none() && !tool.interactive),
        "AWS does not take Nomad deployment or exec flags"
    );
    ensure!(
        !broker.is_aws() || tool.node.is_none(),
        "a worker command requires a Nomad cluster"
    );
    if let Some(why) = tool.unread.take_if(|_| broker.is_aws()) {
        return Err(why);
    }
    let aws = at_aws(broker, &tool).await?;
    let origin = registration.origin.parse()?;
    let end = registration.end_before;
    let lease = end.saturating_sub(unix_now());
    ensure!((1..=900).contains(&lease), "invalid launch deadline");
    let work = async {
        let session = Session {
            broker,
            tool,
            origin,
            aws,
            sent,
        };
        if let Some(workflow) = deployment {
            return workflow.run(&session).await;
        }
        if let Some(node) = &session.tool.node {
            return session.command(&node.arguments(), Step::Node(node)).await;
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
        let stdin = if let Some(node) = &self.tool.node {
            node.stdin()?
        } else if self.tool.nomad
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
        // Last, so that the job of a Nomad command is still found by its own arguments.
        argv.splice(..0, self.tool.fixed.iter().cloned());
        let to = To {
            origin: &self.origin,
            tailnet: self.broker.tailnet(),
            account: self.broker.cloudflare_account(),
            aws: self.aws.as_ref(),
        };
        Launch::spawn(
            &self.tool.client,
            to,
            input,
            self.tool.project.as_deref(),
            stdin,
            |_| argv,
        )
        .await
    }

    async fn command(&self, args: &[String], step: Step<'_>) -> Result<()> {
        let mut launch = self.spawn(args).await?;
        let generation = Generation {
            broker: self.broker,
            // Only the enrolled Wrangler runtime gets a staged build directory.
            wrangler: launch.workspace.is_some(),
            step,
            started: AtomicBool::new(false),
            sent: self.sent,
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
            let (exit, exited) = watch::channel(false);
            let mut active = FuturesUnordered::new();
            let mut status = None;
            // A tool that left a call that was sent may only finish its other calls.
            while !(self.sent.has_left_any() && active.is_empty()) {
                let is_over = self.sent.has_left_any() && !self.sent.is_open();
                let socket = tokio::select! {
                    biased;
                    Some(result) = active.next(), if !active.is_empty() => {
                        match result {
                            // The outcome of the call that the tool left is still waited for.
                            Err(why) if self.sent.has_left_any() => generation.leave(why),
                            result => result?,
                        }
                        continue;
                    }
                    ended = launch.child.wait() => {
                        status = Some(ended?);
                        break;
                    }
                    result = launch.listener.accept(), if !is_over && active.len() < 8 => result?.0,
                };
                match launch.owns(&socket).await {
                    Ok(true) => {
                        let pid = launch.child.id().context("client ended")?;
                        let caller = Caller::new(&socket, pid, exited.clone())?;
                        active.push(serve(&tls, &generation, socket, caller.into()));
                    }
                    Ok(false) => {}
                    // It cannot be inspected once it exited, which is seen next.
                    Err(_) if !launch.is_live().unwrap_or(false) => {}
                    Err(why) => return Err(why),
                }
            }
            // The calls outlive the tool: one that was not sent is ended, and the outcome of
            // one that was is recorded.
            exit.send_replace(true);
            let rest = async {
                while let Some(result) = active.next().await {
                    if let Err(why) = result {
                        generation.leave(why);
                    }
                }
            };
            let notice = || {
                if self.sent.is_open() {
                    crate::tell(&format!(
                        "warden: the command ended, but its call was sent and has no answer yet. \
                         Waiting for the outcome, for at most {} seconds. If you stop this \
                         before, the outcome stays unknown",
                        USE.as_secs()
                    ));
                }
            };
            patiently(rest, notice).await;
            generation.outcome(status)
        };
        tokio::try_join!(
            drive,
            async { Ok(tokio::io::copy(&mut out, &mut stdout).await?) },
            async { Ok(tokio::io::copy(&mut err, &mut stderr).await?) }
        )?;
        Ok(())
    }
}

/// Finish `rest`, and call `notice` once if that takes longer than [`QUIET`].
async fn patiently<T>(rest: impl Future<Output = T>, notice: impl FnOnce()) -> T {
    tokio::pin!(rest);
    if let Ok(done) = timeout(QUIET.length(), &mut rest).await {
        return done;
    }
    notice();
    rest.await
}

async fn serve(
    endpoint: &super::tls::Endpoint,
    generation: &Generation<'_>,
    socket: TcpStream,
    caller: Arc<Caller>,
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
