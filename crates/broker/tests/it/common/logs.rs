//! What the server's log says, for a test that has a process of its own, as nextest
//! gives it.

use std::io;
use std::sync::{Arc, Mutex};

/// The server's log from [`Logs::capture`] on.
#[derive(Clone, Default)]
pub(crate) struct Logs(Arc<Mutex<Vec<u8>>>);

impl io::Write for Logs {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Logs {
    /// Keep what this process logs from now on, on any of its threads.
    pub(crate) fn capture() -> Self {
        let logs = Self::default();
        let writer = logs.clone();
        tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_ansi(false)
            .init();
        logs
    }

    /// The first line logged so far that contains `text`.
    pub(crate) fn line_with(&self, text: &str) -> Option<String> {
        let logged = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        logged
            .lines()
            .find(|line| line.contains(text))
            .map(str::to_owned)
    }

    /// How many lines logged so far contain `text`.
    pub(crate) fn count(&self, text: &str) -> usize {
        let logged = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        logged.lines().filter(|line| line.contains(text)).count()
    }
}
