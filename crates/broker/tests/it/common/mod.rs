//! Helpers that more than one test module uses.

pub(crate) mod ahead;
pub(crate) mod automatic;
pub(crate) mod hung;
pub(crate) mod logs;
pub(crate) mod own_database;
pub(crate) mod pinned_deployment;
pub(crate) mod removal;
pub(crate) mod request_limits;
pub(crate) mod saved_rule;
pub(crate) mod still;
pub(crate) mod together;

use warden_broker::testkit::TestBroker;

/// What `made` gives, for a test that does one thing at a time: each broker that it starts has two
/// connections to its database, as each plans every statement for itself. A test whose changes
/// meet in the database has all of those that the server has.
pub(crate) async fn quiet<T>(made: impl Future<Output = T>) -> T {
    Box::pin(TestBroker::with_sessions(2, made)).await
}
