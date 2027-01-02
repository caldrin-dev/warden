//! No local authorization. Preview the stock client's exact requests in
//! two throwaway sandboxes, then use fresh sandboxes for each live command.
use super::{Route, Session, Step, http, timeout};
use anyhow::{Context, Result, ensure};
use std::{sync::Mutex, time::Duration};
use warden_broker_proto::launch::{Deploy, Log, Request};

#[derive(Debug, clap::Args)]
#[group(id = "deployment")]
pub(super) struct Options {
    /// Plan and register a Nomad JSON job using this check index. Zero creates.
    #[arg(long,requires="input",conflicts_with_all=["managed","stdin"])]
    deploy_index: Option<u64>,
    /// Read bounded logs for this task after successful monitoring.
    #[arg(long, requires = "deploy_index")]
    logs: Option<String>,
    /// Read stderr instead of stdout.
    #[arg(long, requires = "logs")]
    stderr: bool,
    /// Request separate approval to purge this job after success.
    #[arg(long, requires = "deploy_index")]
    cleanup: bool,
}

pub(super) struct Workflow {
    index: u64,
    logs: Option<Log>,
    cleanup: bool,
}

fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_-.".contains(&c))
        && !matches!(value, "." | "..")
}

impl Options {
    pub(super) fn validate(
        self,
        tool: &str,
        args: &[String],
        upfront: bool,
    ) -> Result<Option<Workflow>> {
        let Some(index) = self.deploy_index else {
            return Ok(None);
        };
        ensure!(
            !upfront && tool == "nomad" && args.is_empty(),
            "deployment requires only the enrolled nomad tool"
        );
        ensure!(self.logs.as_deref().is_none_or(identifier), "invalid task");
        Ok(Some(Workflow {
            index,
            cleanup: self.cleanup,
            logs: self.logs.map(|task| Log {
                task,
                stream: if self.stderr { "stderr" } else { "stdout" }.into(),
            }),
        }))
    }
}

async fn preview(session: &Session<'_>, args: &[String]) -> Result<Request> {
    timeout(Duration::from_secs(15), async {
        let mut client = session.spawn(args).await?;
        let socket = client.accept_authenticated().await?;
        let channel = client.tls.open(socket, Route::Direct).await?;
        let result = http::preview(channel).await?;
        // Never return an upstream response, nor leave a preview running.
        client.child.kill().await?;
        Ok::<_, anyhow::Error>(result)
    })
    .await
    .context("deployment preview timed out")?
}

impl Workflow {
    pub(super) async fn run(self, session: &Session<'_>) -> Result<()> {
        let file = session
            .tool
            .input
            .to_str()
            .context("expected UTF-8 job path")?
            .to_owned();
        let plan_args = ["job".into(), "plan".into(), "-json".into(), file.clone()];
        let run_args = [
            "job".into(),
            "run".into(),
            format!("-check-index={}", self.index),
            "-json".into(),
            file,
        ];
        // Both at once, as neither needs the other.
        let (plan, run) = tokio::join!(preview(session, &plan_args), preview(session, &run_args));
        let plan = plan.context("cannot capture job plan")?;
        let run = run.context("cannot capture job run")?;
        let job = plan
            .path_and_query
            .strip_prefix("/v1/job/")
            .and_then(|s| s.strip_suffix("/plan"))
            .filter(|s| identifier(s))
            .context("invalid deployment plan path")?
            .to_owned();
        ensure!(
            plan.method == "PUT" && run.method == "PUT" && run.path_and_query == "/v1/jobs",
            "unexpected deployment requests"
        );
        let descriptor = Deploy {
            generation: session.broker.registration.generation.clone(),
            plan,
            run,
            logs: self.logs,
            cleanup: self.cleanup,
        };
        let (approved, root) = session.broker.deploy(&descriptor).await?;
        session
            .command(&plan_args, Step::Plan(approved))
            .await
            .context("job plan failed")?;
        let monitor = Monitor {
            root,
            expected: descriptor.run,
            job,
            state: Mutex::default(),
        };
        session
            .command(&run_args, Step::Run(&monitor))
            .await
            .context("job run or monitoring failed")?;
        let state = monitor
            .state
            .into_inner()
            .map_err(|_| anyhow::anyhow!("monitor unavailable"))?;
        ensure!(state.observed, "deployment monitor incomplete");
        if let Some(log) = descriptor.logs {
            let id = state.allocation.context("no matching allocation")?;
            let mut args = vec!["alloc".into(), "logs".into()];
            if log.stream == "stderr" {
                args.push("-stderr".into());
            }
            args.extend([id, log.task]);
            session
                .command(&args, Step::Logs(&monitor.root))
                .await
                .context("job logs failed")?;
        }
        if self.cleanup {
            session
                .command(
                    &[
                        "job".into(),
                        "stop".into(),
                        "-purge".into(),
                        "-detach".into(),
                        monitor.job.clone(),
                    ],
                    Step::Cleanup(&monitor.job, &monitor.root),
                )
                .await
                .context("job cleanup failed")?;
        }
        Ok(())
    }
}

#[derive(Default)]
struct State {
    evaluations: std::collections::BTreeSet<String>,
    allocation: Option<String>,
    observed: bool,
}

pub(super) fn uuid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

pub(super) struct Monitor {
    pub(super) root: warden_broker_proto::operation::Digest,
    pub(super) expected: Request,
    job: String,
    state: Mutex<State>,
}

impl Monitor {
    pub(super) fn observe(&self, path: &str, body: &[u8]) -> Result<()> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| anyhow::anyhow!("monitor unavailable"))?;
        if path == "/v1/jobs" {
            let value: serde_json::Value = serde_json::from_slice(body)?;
            let id = value["EvalID"]
                .as_str()
                .filter(|id| uuid(id))
                .context("missing evaluation")?;
            state.evaluations.insert(id.to_owned());
            return Ok(());
        }
        let endpoint = path.split('?').next().unwrap_or_default();
        let Some(target) = endpoint.strip_prefix("/v1/evaluation/") else {
            return Ok(());
        };
        let eval = target.strip_suffix("/allocations").unwrap_or(target);
        ensure!(state.evaluations.contains(eval), "unrelated evaluation");
        let same =
            |item: &serde_json::Value| item["JobID"] == self.job && item["Namespace"] == "default";
        if target == eval {
            let item: serde_json::Value = serde_json::from_slice(body)?;
            ensure!(
                item["ID"] == eval && same(&item),
                "unrelated evaluation response"
            );
            if let Some(next) = item["NextEval"].as_str().filter(|id| uuid(id)) {
                state.evaluations.insert(next.to_owned());
            }
            state.observed = true;
        } else {
            let rows: Vec<serde_json::Value> = serde_json::from_slice(body)?;
            ensure!(
                rows.iter().all(|row| same(row) && row["EvalID"] == eval),
                "unrelated allocation"
            );
            // The broker only admits the first row of each response.
            // Keep the first eligible selection across follow-up evaluations.
            if let Some(id) = rows
                .first()
                .and_then(|row| row["ID"].as_str())
                .filter(|id| uuid(id))
            {
                state.allocation.get_or_insert_with(|| id.to_owned());
            }
        }
        Ok(())
    }
}
