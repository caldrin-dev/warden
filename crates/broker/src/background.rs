//! Work the broker does on tasks of its own, which it finishes before it exits: a
//! notice nobody waits for, or a call whose agent may leave before its end.
//!
//! Only work that ends by itself belongs here. A loop that runs until the broker stops
//! would hold up every stop for the whole time allowed.

use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::task::TaskTracker;

/// The tasks under way. Clones share them.
#[derive(Debug, Clone, Default)]
pub(crate) struct Background(TaskTracker);

impl Background {
    /// Run `work` on its own task. It goes on if the handle is dropped.
    pub(crate) fn spawn<F>(&self, work: F) -> JoinHandle<F::Output>
    where
        F: Future<Output: Send + 'static> + Send + 'static,
    {
        self.0.spawn(work)
    }

    /// Wait for the tasks under way, and those they start meanwhile, until `deadline` at
    /// most. Return how many are left: they go on until the runtime ends.
    pub(crate) async fn finish(&self, deadline: Instant) -> usize {
        // Tasks can still be added: closing only lets the wait end once there are none.
        self.0.close();
        if !self.0.is_empty() {
            tracing::info!(tasks = self.0.len(), "finishing the work under way");
        }
        match tokio::time::timeout_at(deadline, self.0.wait()).await {
            Ok(()) => 0,
            Err(_) => self.0.len(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::sync::oneshot;
    use tokio::time::Instant;

    use super::Background;

    #[tokio::test(start_paused = true)]
    async fn a_task_that_never_ends_holds_up_a_stop_until_the_deadline_only() {
        let background = Background::default();
        drop(background.spawn(std::future::pending::<()>()));
        let ended = background.spawn(async {});
        let deadline = Instant::now() + Duration::from_secs(10);
        assert_eq!(background.finish(deadline).await, 1);
        // The timer's resolution is a millisecond.
        let late = Instant::now().duration_since(deadline);
        assert!(late <= Duration::from_millis(1), "{late:?}");
        ended.await.unwrap();
        // With no time left it still sees what is over, and does not wait.
        assert_eq!(background.finish(deadline).await, 1);
        assert_eq!(Background::default().finish(deadline).await, 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_task_started_by_another_during_the_wait_is_waited_for() {
        let background = Background::default();
        let (go, gone) = oneshot::channel::<()>();
        let (done, mut is_done) = oneshot::channel();
        let nested = background.clone();
        drop(background.spawn(async move {
            gone.await.unwrap();
            drop(nested.spawn(async move {
                tokio::task::yield_now().await;
                done.send(()).unwrap();
            }));
        }));
        let deadline = Instant::now() + Duration::from_secs(10);
        let (left, ()) = tokio::join!(biased; background.finish(deadline), async {
            go.send(()).unwrap();
        });
        assert_eq!(left, 0);
        is_done.try_recv().unwrap();
    }
}
