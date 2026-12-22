//! How every warden command writes to stdout and stderr, so that none panics
//! when it cannot (the standard `println!` does).
//!
//! A pipe whose reader has left ends the output quietly: the command goes on
//! and exits as if it had printed. Any other failed write, as on a full disk,
//! is said on stderr and turns a success into a failure, see [`exit_code`]. A
//! command whose output is the result the caller needs, as a key or a token,
//! uses [`result`] or writes itself, and fails for either. One that has done
//! what cannot be undone, or should not be repeated, says so with [`report`]. A
//! program's log goes through [`Log`] and never changes the exit code.
//!
//! An output that was closed before the program started (`>&-`) is not seen as
//! one: Rust's standard library opens `/dev/null` in its place, which takes
//! everything. Nothing can tell that from a deliberate `>/dev/null`, so a lost
//! result is then a success, as it is there.
//!
//! Import `println` and its siblings from here where the standard ones would be
//! used: clippy refuses those.

use std::fmt;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};

pub use crate::{
    __warden_eprint as eprint, __warden_eprintln as eprintln, __warden_print as print,
    __warden_println as println,
};

/// Whether output other than a log was lost for another reason than a reader that
/// left.
static LOST: AtomicBool = AtomicBool::new(false);

/// Whether the last write to a stream failed for another reason than a reader that
/// left.
struct Failing(AtomicBool);

impl Failing {
    const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    /// Takes note of what came of a write, and gives its error if that is to be
    /// said: the write before did not fail like this one.
    fn news<'a>(&self, written: &'a io::Result<()>) -> Option<&'a io::Error> {
        match written {
            Ok(()) => {
                self.0.store(false, Ordering::Relaxed);
                None
            }
            Err(e) if reader_left(e) => None,
            Err(e) => (!self.0.swap(true, Ordering::Relaxed)).then_some(e),
        }
    }
}

fn reader_left(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::BrokenPipe
}

/// One of the two output streams. As a [`Write`], it takes everything and never
/// fails: what cannot be written is dealt with as [`check`](Self::check) does.
/// For code that writes to a writer, and must go on when nobody reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stream {
    Stdout,
    Stderr,
}

impl Stream {
    /// Writes `text` and flushes it.
    pub fn print(self, text: fmt::Arguments<'_>) {
        self.check(self.emit(|out| out.write_fmt(text)));
    }

    /// Deals with what came of a write to this stream. A reader that left is
    /// ignored. Any other failure turns the exit code into an error, and is said
    /// on stderr unless the write before failed too.
    pub fn check(self, written: io::Result<()>) {
        self.tell(&written);
        if written.is_err_and(|e| !reader_left(&e)) {
            LOST.store(true, Ordering::Relaxed);
        }
    }

    /// Says on stderr that `written` failed, if that is news.
    fn tell(self, written: &io::Result<()>) {
        static STDOUT: Failing = Failing::new();
        static STDERR: Failing = Failing::new();
        let (name, failing) = match self {
            Self::Stdout => ("standard output", &STDOUT),
            Self::Stderr => ("standard error", &STDERR),
        };
        if let Some(e) = failing.news(written) {
            // If stderr is what failed, there is nowhere left to say so.
            let _ = writeln!(io::stderr(), "warden: cannot write to {name}: {e}");
        }
    }

    /// Does `write` to this stream and flushes it, so that a success means that all
    /// was written.
    fn emit(self, write: impl FnOnce(&mut dyn Write) -> io::Result<()>) -> io::Result<()> {
        let out: &mut dyn Write = match self {
            Self::Stdout => &mut io::stdout().lock(),
            Self::Stderr => &mut io::stderr().lock(),
        };
        write(out)?;
        out.flush()
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.check(self.emit(|out| out.write_all(buf)));
        Ok(buf.len())
    }

    /// Does nothing: each write is flushed.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Where a program's log goes. As a [`Write`], it takes everything and never
/// fails. A lost line is said on stderr as for a [`Stream`], but is no failure of
/// the program: a server whose log's disk was full still stops cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Log(pub Stream);

impl Write for Log {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.tell(&self.0.emit(|out| out.write_all(buf)));
        Ok(buf.len())
    }

    /// Does nothing: each write is flushed.
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Writes `line`, the result of a command, to stdout.
///
/// # Errors
/// If it cannot be written, also when the reader has left: the caller has not
/// got what it asked for.
pub fn result(line: fmt::Arguments<'_>) -> io::Result<()> {
    Stream::Stdout.emit(|out| writeln!(out, "{line}"))
}

/// Writes `line`, which says what a command has done, to stdout.
///
/// # Errors
/// If it cannot be written for another reason than a reader that left. The error
/// must say what was done, so that nobody does it again.
pub fn report(line: fmt::Arguments<'_>) -> io::Result<()> {
    match result(line) {
        Err(e) if reader_left(&e) => Ok(()),
        written => written,
    }
}

/// The exit code of a command that would exit with `code`: a success becomes 1
/// if some output was lost for another reason than a reader that left.
#[must_use]
pub fn exit_code(code: u8) -> u8 {
    if code == 0 && LOST.load(Ordering::Relaxed) {
        1
    } else {
        code
    }
}

/// `print!` that does not panic.
#[doc(hidden)]
#[macro_export]
macro_rules! __warden_print {
    ($($arg:tt)*) => {
        $crate::output::Stream::Stdout.print(::std::format_args!($($arg)*))
    };
}

/// `println!` that does not panic.
#[doc(hidden)]
#[macro_export]
macro_rules! __warden_println {
    ($($arg:tt)*) => {
        $crate::output::Stream::Stdout
            .print(::std::format_args!("{}\n", ::std::format_args!($($arg)*)))
    };
}

/// `eprint!` that does not panic.
#[doc(hidden)]
#[macro_export]
macro_rules! __warden_eprint {
    ($($arg:tt)*) => {
        $crate::output::Stream::Stderr.print(::std::format_args!($($arg)*))
    };
}

/// `eprintln!` that does not panic.
#[doc(hidden)]
#[macro_export]
macro_rules! __warden_eprintln {
    ($($arg:tt)*) => {
        $crate::output::Stream::Stderr
            .print(::std::format_args!("{}\n", ::std::format_args!($($arg)*)))
    };
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::Failing;

    #[test]
    fn a_failure_is_news_again_once_a_write_succeeded() {
        let failing = Failing::new();
        let full = Err(io::ErrorKind::StorageFull.into());
        let unread = Err(io::ErrorKind::BrokenPipe.into());
        assert!(failing.news(&full).is_some());
        assert!(failing.news(&full).is_none());
        // A reader that left is never said, and is no success either.
        assert!(failing.news(&unread).is_none());
        assert!(failing.news(&full).is_none());
        assert!(failing.news(&Ok(())).is_none());
        assert!(failing.news(&full).is_some());
    }
}
