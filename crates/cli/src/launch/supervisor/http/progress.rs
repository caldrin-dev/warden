//! Local HTTP/1.1 progress for Wrangler. Hyper can send 100 Continue but
//! cannot send a 102 from a service. Share just the write half, only for
//! this tool. One request per connection, no Expect or upgrades, body
//! already captured and final response still waiting for the decision.
use std::{
    io,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context, Poll},
    time::Duration,
};

use hyper::{Request, Response, body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use tokio::{
    io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, WriteHalf, join, split},
    time::{sleep, timeout},
};

use super::{Body, Infallible};

const PROCESSING: &[u8] = b"HTTP/1.1 102 Processing\r\n\r\n";

pub(super) struct Writer<W>(Arc<Mutex<Option<W>>>);

impl<W: Unpin> Writer<W> {
    fn slot(&self) -> io::Result<MutexGuard<'_, Option<W>>> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("writer unavailable"))
    }

    fn poll<R>(&self, f: impl FnOnce(Pin<&mut W>) -> Poll<io::Result<R>>) -> Poll<io::Result<R>> {
        let mut slot = self.slot()?;
        let writer = slot.as_mut().ok_or(io::ErrorKind::BrokenPipe)?;
        f(Pin::new(writer))
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Writer<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.poll(|w| w.poll_write(cx, bytes))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Hyper polls flush even while the service is pending. It has no bytes
        // to flush while progress owns the writer or abandons a failed write.
        // An error here would drop the broker cancellation before it finishes.
        match self.slot()?.as_mut() {
            Some(writer) => Pin::new(writer).poll_flush(cx),
            None => Poll::Ready(Ok(())),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll(|w| w.poll_shutdown(cx))
    }
}

pub(super) async fn serve<T, F, Fut>(stream: T, wrangler: bool, dispatch: F) -> hyper::Result<()>
where
    T: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request<Incoming>, Option<Writer<WriteHalf<T>>>) -> Fut,
    Fut: Future<Output = Result<Response<Body>, Infallible>>,
{
    let mut builder = http1::Builder::new();
    builder
        .keep_alive(false)
        .half_close(true)
        .max_buf_size(32768);
    if !wrangler {
        return builder
            .serve_connection(TokioIo::new(stream), service_fn(|req| dispatch(req, None)))
            .with_upgrades()
            .await;
    }
    let (read, write) = split(stream);
    let writer = Arc::new(Mutex::new(Some(write)));
    let io = join(read, Writer(writer.clone()));
    let service = service_fn(|req: Request<Incoming>| {
        let eligible = req.version() == hyper::Version::HTTP_11
            && !req.headers().contains_key(hyper::header::EXPECT)
            && !req.headers().contains_key(hyper::header::UPGRADE);
        dispatch(req, eligible.then(|| Writer(writer.clone())))
    });
    builder
        .serve_connection(TokioIo::new(io), service)
        .with_upgrades()
        .await
}

/// Poll exactly one decision. Complete each frame before letting Hyper
/// write the final reply, even when the decision arrives during a write.
pub(super) async fn while_pending<W: AsyncWrite + Unpin, T>(
    out: Option<Writer<W>>,
    decision: impl Future<Output = T>,
) -> io::Result<T> {
    let Some(out) = out else {
        return Ok(decision.await);
    };
    tokio::pin!(decision);
    loop {
        tokio::select! {
            biased;
            result = &mut decision => return Ok(result),
            () = sleep(Duration::from_secs(60)) => {}
        }
        // Own the write half through flush. On failure leave it absent so
        // Hyper cannot append a final reply to a truncated progress frame.
        let mut writer = out.slot()?.take().ok_or(io::ErrorKind::BrokenPipe)?;
        timeout(Duration::from_secs(5), async {
            writer.write_all(PROCESSING).await?;
            writer.flush().await
        })
        .await??;
        *out.slot()? = Some(writer);
    }
}

#[cfg(test)]
mod tests;
