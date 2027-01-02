//! What a tool writes, which the launcher passes on while it serves the tool's calls.

use std::{io, pin::pin, time::Duration};

use anyhow::Result;
use futures_util::{FutureExt as _, future::FusedFuture};
use tokio::time::timeout;

/// How long a launch that failed still passes on what its tool wrote. The pipes end with the tool,
/// so only one that something else holds open, or a stdout of the launcher that nothing reads, lasts
/// this long. It does not bound a stderr that nothing reads: the failure is printed there next.
const LAST: Duration = Duration::from_secs(2);

/// Have `drive` serve `tool`, whose two outputs `out` and `err` copy to their end. If any of them
/// fails, `end` ends the tool, and what it wrote until then is passed on before this returns.
///
/// # Errors
/// The first failure. One of a copy after that changes nothing.
pub(super) async fn alongside<T>(
    tool: &mut T,
    drive: impl AsyncFnOnce(&mut T) -> Result<()>,
    end: impl FnOnce(&mut T),
    out: impl Future<Output = io::Result<u64>>,
    err: impl Future<Output = io::Result<u64>>,
) -> Result<()> {
    let mut out = pin!(out.fuse());
    let mut err = pin!(err.fuse());
    let done = tokio::try_join!(drive(tool), async { Ok(out.as_mut().await?) }, async {
        Ok(err.as_mut().await?)
    });
    let Err(why) = done else {
        return Ok(());
    };
    end(tool);
    // Each on its own: the reader of one can be gone while the other has the tool's error.
    let rest = async { tokio::join!(finish(out), finish(err)) };
    // What is not passed on by then is given up, as `why` has to be said.
    let _ = timeout(LAST, rest).await;
    Err(why)
}

/// Wait for a copy that may have ended before, well or not.
async fn finish(copy: impl FusedFuture<Output = io::Result<u64>>) {
    if !copy.is_terminated() {
        // Its failure comes after the one that the launch reports.
        let _ = copy.await;
    }
}

#[cfg(test)]
mod tests {
    use anyhow::{anyhow, bail};
    use tokio::{
        io::{AsyncWriteExt as _, DuplexStream, copy, duplex, sink},
        time::Instant,
    };

    use super::*;

    /// More than a copy reads at once.
    const MUCH: usize = 16_000;

    /// The ends of both pipes that a tool writes to. It ends once both are gone.
    type Tool = Option<[DuplexStream; 2]>;

    /// A tool that wrote its last lines to both pipes, and the launcher's ends of them.
    async fn tool() -> (Tool, [DuplexStream; 2]) {
        let (mut out, read_out) = duplex(MUCH);
        let (mut err, read_err) = duplex(MUCH);
        out.write_all(&[b'o'; MUCH]).await.unwrap();
        err.write_all(&[b'e'; MUCH]).await.unwrap();
        (Some([out, err]), [read_out, read_err])
    }

    /// A launch that fails before anything was copied.
    async fn failed(_: &mut Tool) -> Result<()> {
        bail!("tool failed")
    }

    fn end(tool: &mut Tool) {
        *tool = None;
    }

    #[tokio::test(start_paused = true)]
    async fn a_failed_launch_ends_its_tool_and_passes_on_all_it_wrote() {
        let (mut tool, [mut out, mut err]) = tool().await;
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let start = Instant::now();
        let (out, err) = (copy(&mut out, &mut stdout), copy(&mut err, &mut stderr));
        let done = alongside(&mut tool, failed, end, out, err).await;
        assert_eq!(done.unwrap_err().to_string(), "tool failed");
        assert_eq!(start.elapsed(), Duration::ZERO);
        assert!(stdout == [b'o'; MUCH], "{} bytes", stdout.len());
        assert!(stderr == [b'e'; MUCH], "{} bytes", stderr.len());
    }

    #[tokio::test(start_paused = true)]
    async fn a_pipe_that_stays_open_or_is_not_read_delays_the_failure_only_so_long() {
        // The tool's output is held by something else, or the launcher's own is full.
        for is_held in [true, false] {
            let (mut tool, [mut out, mut err]) = tool().await;
            let (mut full, _unread) = duplex(1);
            let mut stderr = Vec::new();
            let mut held = None;
            let end = |tool: &mut Tool| {
                let [out, _] = tool.take().unwrap();
                held = is_held.then_some(out);
            };
            let start = Instant::now();
            let out = async {
                if is_held {
                    copy(&mut out, &mut sink()).await
                } else {
                    copy(&mut out, &mut full).await
                }
            };
            let done = alongside(&mut tool, failed, end, out, copy(&mut err, &mut stderr)).await;
            assert_eq!(done.unwrap_err().to_string(), "tool failed");
            assert_eq!(start.elapsed(), LAST, "{is_held}");
            assert!(stderr == [b'e'; MUCH], "{} bytes", stderr.len());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn an_output_without_a_reader_ends_the_tool_and_loses_nothing_of_the_other() {
        // Before the launch failed, which is then why it does, and after.
        for is_first in [true, false] {
            let (mut tool, [mut out, mut err]) = tool().await;
            let (mut gone, _) = duplex(1);
            let mut stderr = Vec::new();
            let drive = async |_: &mut Tool| {
                if is_first {
                    std::future::pending::<()>().await;
                }
                Err(anyhow!("tool failed"))
            };
            let start = Instant::now();
            let (out, err) = (copy(&mut out, &mut gone), copy(&mut err, &mut stderr));
            let why = alongside(&mut tool, drive, end, out, err).await;
            let why = why.unwrap_err();
            assert_eq!(why.is::<io::Error>(), is_first, "{why}");
            assert_eq!(start.elapsed(), Duration::ZERO);
            assert!(tool.is_none());
            assert!(stderr == [b'e'; MUCH], "{} bytes", stderr.len());
        }
    }
}
