//! How every warden command writes to stdout and stderr, so that none panics
//! when it cannot (the standard `println!` does).
//!
//! A pipe whose reader has left ends the output quietly: the command goes on
//! and exits as if it had printed. Any other failed write, as on a full disk,
//! is said on stderr and turns a success into a failure, see [`exit_code`]. A
//! command whose output is the result the caller needs, as a key or a token,
//! uses [`result`] or writes itself, and fails for either.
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

/// Whether a write failed for another reason than a reader that left.
static FAILED: AtomicBool = AtomicBool::new(false);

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
        self.check(match self {
            Self::Stdout => emit(&mut io::stdout().lock(), text),
            Self::Stderr => emit(&mut io::stderr().lock(), text),
        });
    }

    /// Deals with what came of a write to this stream. A reader that left is
    /// ignored; any other failure is remembered and, the first time, said on
    /// stderr.
    pub fn check(self, written: io::Result<()>) {
        let Err(e) = written else { return };
        if e.kind() == io::ErrorKind::BrokenPipe || FAILED.swap(true, Ordering::Relaxed) {
            return;
        }
        let name = match self {
            Self::Stdout => "standard output",
            Self::Stderr => "standard error",
        };
        // If stderr is what failed, there is nowhere left to say so: the exit
        // code still does.
        let _ = writeln!(io::stderr(), "warden: cannot write to {name}: {e}");
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.check(match self {
            Self::Stdout => io::stdout().write_all(buf),
            Self::Stderr => io::stderr().write_all(buf),
        });
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.check(match self {
            Self::Stdout => io::stdout().flush(),
            Self::Stderr => io::stderr().flush(),
        });
        Ok(())
    }
}

fn emit(out: &mut impl Write, text: fmt::Arguments<'_>) -> io::Result<()> {
    out.write_fmt(text)?;
    out.flush()
}

/// Writes `line`, the result of a command, to stdout.
///
/// # Errors
/// If it cannot be written, also when the reader has left: the caller has not
/// got what it asked for.
pub fn result(line: fmt::Arguments<'_>) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_fmt(line)?;
    emit(&mut out, format_args!("\n"))
}

/// The exit code of a command that would exit with `code`: a success becomes 1
/// if some output was lost for another reason than a reader that left.
#[must_use]
pub fn exit_code(code: u8) -> u8 {
    if code == 0 && FAILED.load(Ordering::Relaxed) {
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
