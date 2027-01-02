//! What a tool prints, on its way to the output of the launcher.

use std::os::fd::AsFd;

use anyhow::Result;
use rustix::io::{Errno, ioctl_fionread, read};
use tokio::{
    io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _},
    sync::watch,
};

const PART: usize = 8 * 1024;

/// Pass on what is written to the pipe `from`, until it is closed.
///
/// Once the launch `failed`, which is after the tool ended, only what the pipe has by then is passed
/// on. That has the last words of the tool. What the tool started can keep the pipe open and
/// write on, and a failed launch does not wait for that.
pub(super) async fn pass_on(
    mut from: impl AsyncRead + AsFd + Unpin,
    mut to: impl AsyncWrite + Unpin,
    mut failed: watch::Receiver<bool>,
) -> Result<()> {
    let mut part = vec![0; PART];
    loop {
        let size = tokio::select! {
            biased;
            _ = failed.wait_for(|failed| *failed) => break,
            size = from.read(&mut part) => size?,
        };
        if size == 0 {
            return Ok(());
        }
        to.write_all(&part[..size]).await?;
        to.flush().await?;
    }
    let mut left = usize::try_from(ioctl_fionread(&from)?)?;
    while left > 0 {
        let most = left.min(PART);
        // Nothing else reads from the pipe, so this much is there.
        let size = match read(&from, &mut part[..most]) {
            Ok(0) => break,
            Err(Errno::INTR) => continue,
            size => size?,
        };
        to.write_all(&part[..size]).await?;
        left -= size;
    }
    Ok(to.flush().await?)
}

#[cfg(test)]
mod tests {
    use tokio::net::unix::pipe;

    use super::*;

    #[tokio::test]
    async fn a_failed_launch_still_passes_on_the_last_words_of_the_tool() {
        // More than is read at once.
        let words = vec![b'w'; 3 * PART + 5];
        let (mut tool, from) = pipe::pipe().unwrap();
        tool.write_all(&words).await.unwrap();
        let (_failed, is_failed) = watch::channel(true);
        let mut said = Vec::new();
        // The pipe stays open, as if the tool had left a process behind.
        pass_on(from, &mut said, is_failed).await.unwrap();
        assert!(said == words, "{} of {} bytes", said.len(), words.len());
        drop(tool);
    }

    #[tokio::test]
    async fn everything_is_passed_on_until_the_pipe_is_closed() {
        let (mut tool, from) = pipe::pipe().unwrap();
        let (_failed, is_failed) = watch::channel(false);
        let mut said = Vec::new();
        let printing = async move {
            for word in ["one ", "two ", "three"] {
                tool.write_all(word.as_bytes()).await.unwrap();
                tokio::task::yield_now().await;
            }
        };
        let (passed, ()) = tokio::join!(pass_on(from, &mut said, is_failed), printing);
        passed.unwrap();
        assert_eq!(said, b"one two three");
    }
}
