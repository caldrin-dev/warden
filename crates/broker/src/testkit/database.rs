//! Use the same PostgreSQL initialization as a new broker.
use sqlx::PgPool;
use std::path::Path;

/// Create a private test schema and its deployment marker.
///
/// # Panics
/// If initialization fails.
pub async fn new_database(path: &Path) -> PgPool {
    crate::store::initialize(path)
        .await
        .expect("initialize test database")
}

/// Leave a new database at `path` for a program to open, as a server that has
/// started once does. Unlike [`new_database`], it needs no runtime, and it may be
/// called from inside one.
///
/// # Panics
/// As for [`new_database`].
pub fn create_database(path: &Path) {
    std::thread::scope(|scope| {
        scope.spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("start a runtime")
                .block_on(async { new_database(path).await.close().await });
        });
    });
}
