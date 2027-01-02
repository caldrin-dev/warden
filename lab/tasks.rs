//! The rows of a test that share its processors.

use std::panic::resume_unwind;

use futures_util::future::join_all;

/// Do `each` for every one of `rows` at the same time, in a task of its own, and return what they
/// come to in their order. Where `join_all` has one thread for all of them, the tasks of a test
/// with several threads share these. A row that fails fails the test.
pub(crate) async fn side_by_side<T, R, F>(
    rows: impl IntoIterator<Item = T>,
    each: impl Fn(T) -> F,
) -> Vec<R>
where
    R: Send + 'static,
    F: Future<Output = R> + Send + 'static,
{
    let tasks: Vec<_> = rows
        .into_iter()
        .map(|row| tokio::spawn(each(row)))
        .collect();
    let done = join_all(tasks).await.into_iter();
    done.map(|row| row.unwrap_or_else(|failed| resume_unwind(failed.into_panic())))
        .collect()
}
