//! Stops a grant's `ssh-agent` that its socket no longer leads to, such as when
//! a cleanup of temporary files or a logout took the socket. Only the recorded
//! pid is left then, and another process may have it by now, so the process has
//! to show that it is that agent before it is signalled.

use std::path::Path;

use anyhow::{Context as _, Result, bail};
use rustix::io::Errno;
use rustix::process::{Pid, Signal, test_kill_process};

/// Ask the agent that [`super::start`] ran as `pid` on `socket` to end, and return
/// whether `pid` was that agent. Does nothing if it was not, whoever has the pid now.
///
/// # Errors
/// If a process has the pid and it cannot be told which, or the agent cannot be
/// signalled.
pub(super) fn stop(pid: u32, socket: &Path) -> Result<bool> {
    let Some(pid) = i32::try_from(pid).ok().and_then(Pid::from_raw) else {
        return Ok(false);
    };
    if !is_agent(pid, socket)? {
        return Ok(false);
    }
    match terminate(pid, socket) {
        Ok(()) | Err(Errno::SRCH) => Ok(true),
        Err(e) => Err(std::io::Error::from(e))
            .with_context(|| format!("cannot stop the grant's ssh-agent (process {pid})")),
    }
}

/// Signal the agent through a pidfd, which stays with one process: checking
/// again once it is open leaves no moment for another process to take the pid.
#[cfg(target_os = "linux")]
fn terminate(pid: Pid, socket: &Path) -> rustix::io::Result<()> {
    use rustix::process::{PidfdFlags, pidfd_open, pidfd_send_signal};
    let process = pidfd_open(pid, PidfdFlags::empty())?;
    if !command_line(pid).is_some_and(|line| is_agent_command(&line, socket)) {
        return Err(Errno::SRCH);
    }
    pidfd_send_signal(&process, Signal::TERM)
}

/// Signal the agent by its pid, checked just before: macOS has nothing that
/// stays with one process.
#[cfg(not(target_os = "linux"))]
fn terminate(pid: Pid, _socket: &Path) -> rustix::io::Result<()> {
    rustix::process::kill_process(pid, Signal::TERM)
}

/// Whether the process `pid` is the agent of `socket`.
///
/// # Errors
/// If a process this user could signal has the pid, but its command line cannot
/// be read.
fn is_agent(pid: Pid, socket: &Path) -> Result<bool> {
    match command_line(pid) {
        Some(line) => Ok(is_agent_command(&line, socket)),
        None if test_kill_process(pid).is_ok() => {
            bail!("cannot tell whether process {pid} is the grant's ssh-agent")
        }
        None => Ok(false),
    }
}

/// Whether `line`, a command line with its arguments joined by spaces, is the
/// one [`super::start`] runs for `socket`. The socket is known by its file name,
/// which comes from the grant's random id: `ps` can show the rest of a path
/// differently, by the locale.
pub(super) fn is_agent_command(line: &str, socket: &Path) -> bool {
    let Some(name) = socket.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    line.strip_prefix("ssh-agent -s -a ")
        .is_some_and(|rest| rest.contains(&format!("/{name} -t ")))
}

/// The command line of the process `pid`, its arguments joined by spaces.
/// `None` when there is no such process or it cannot be read.
#[cfg(target_os = "linux")]
fn command_line(pid: Pid) -> Option<String> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    Some(String::from_utf8_lossy(&raw).replace('\0', " "))
}

/// The command line of the process `pid`, its arguments joined by spaces.
/// `None` when there is no such process or it cannot be read.
#[cfg(not(target_os = "linux"))]
fn command_line(pid: Pid) -> Option<String> {
    use std::process::{Command, Stdio};
    let out = Command::new("/bin/ps")
        .args(["-ww", "-o", "args=", "-p", &pid.to_string()])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}
