//! Looking into a [`TestBroker`]: its state, live sessions and calls, and audit log.

use serde_json::Value;
use warden_broker_proto::{AgentName, Id, TargetName, UnixUser};

use super::TestBroker;
use crate::approval::ApprovalState;
use crate::load::ApiLoad;
use crate::proxy::CallInfo;
use crate::requests::{Clock, RelayGrantRecord};

/// Keeps a session, call or reservation live while it is held.
#[derive(Debug)]
#[must_use]
pub struct LiveHold {
    _held: Box<dyn std::any::Any + Send>,
}

impl TestBroker {
    /// Shared state of the broker.
    #[must_use]
    pub const fn state(&self) -> &ApprovalState {
        &self.state
    }

    /// The directory with the broker's files, for a server started on them.
    ///
    /// # Panics
    /// Never: the files are in a directory of their own.
    #[must_use]
    pub fn directory(&self) -> &std::path::Path {
        self.db_path.parent().expect("the directory of the files")
    }

    /// The bounds the agent API counts against: hold its slots to see the
    /// broker refuse what goes beyond them.
    #[must_use]
    pub const fn api_load(&self) -> &ApiLoad {
        &self.api_load
    }

    /// Whether the broker holds the bytes of any call through `warden launch`, or what a trusted
    /// app said of one.
    #[must_use]
    pub fn holds_calls(&self) -> bool {
        let held = &self.state.requests.reviews;
        !held.agents().is_empty() || !held.app_launches().is_empty()
    }

    /// Hold all but `free` call places for both the agent and the broker.
    ///
    /// # Panics
    /// If the agent has never made a call, the count exceeds a limit or
    /// the places are still in use.
    pub fn hold_call_places(&self, agent: &str, free: usize) -> LiveHold {
        let agent = AgentName::try_from(agent.to_owned()).expect("valid agent name");
        let held = self
            .state
            .requests
            .reviews
            .hold_places(&agent, free)
            .expect("reserve available call places");
        LiveHold {
            _held: Box::new(held),
        }
    }

    /// Hold the room that `calls` calls of `agent` with `bytes` in all would take, so that few
    /// and small ones reach its limits.
    ///
    /// # Panics
    /// If the agent has never made a call or has less left.
    pub fn hold_room(&self, agent: &str, calls: u32, bytes: u32) -> LiveHold {
        let agent = AgentName::try_from(agent.to_owned()).expect("valid agent name");
        let reviews = &self.state.requests.reviews;
        let held = reviews
            .hold_room(&agent, calls, bytes)
            .expect("reserve available room");
        LiveHold {
            _held: Box::new(held),
        }
    }

    /// The bytes `(to the target, from the target)` of each live relay
    /// session, oldest first.
    #[must_use]
    pub fn live_relay_bytes(&self) -> Vec<(u64, u64)> {
        self.state
            .requests
            .live_sessions()
            .snapshot()
            .into_iter()
            .map(|s| (s.bytes_to_target, s.bytes_from_target))
            .collect()
    }

    /// When bytes last moved (Unix seconds) in each live relay session,
    /// oldest first.
    #[must_use]
    pub fn live_relay_last_activity(&self) -> Vec<i64> {
        self.state
            .requests
            .live_sessions()
            .snapshot()
            .into_iter()
            .map(|s| s.last_activity)
            .collect()
    }

    /// List a relay session of `grant_id` (held by `agent`) as live, from
    /// now, until the returned hold is dropped.
    ///
    /// The target `pi`, user `alice` and empty destination digest are
    /// placeholders: the live listing never reads them. `not_after` is
    /// `i64::MAX` so that the expiry check never ends the hold; the grant
    /// itself expires as usual, which is what drops it from the listing.
    ///
    /// # Panics
    /// If the fixed sample target or user is invalid.
    pub fn hold_live_session(&self, grant_id: &Id, agent: &str) -> LiveHold {
        let grant = RelayGrantRecord {
            grant_id: grant_id.clone(),
            agent: AgentName::try_from(agent.to_owned()).expect("valid agent name"),
            target: TargetName::try_from("pi".to_owned()).expect("valid target name"),
            user: UnixUser::try_from("alice".to_owned()).expect("valid user"),
            destination_digest: String::new(),
            not_after: i64::MAX,
        };
        let registration = self
            .state
            .requests
            .live_sessions()
            .register(&grant, self.clock.now());
        LiveHold {
            _held: Box::new(registration),
        }
    }

    /// List an in-flight proxy call of `method` to `path` of `grant_id`
    /// (held by `agent`) from now, until the returned hold is dropped. Like
    /// the proxy, [`CallInfo::new`] drops anything from a `?` or `#` on.
    ///
    /// # Panics
    /// If the agent name is invalid or the proxy call limits are reached.
    pub fn hold_live_call(&self, grant_id: &Id, agent: &str, method: &str, path: &str) -> LiveHold {
        let agent = AgentName::try_from(agent.to_owned()).expect("valid agent name");
        let call = CallInfo::new(
            grant_id.clone(),
            method.to_owned(),
            path.to_owned(),
            self.clock.now(),
        );
        let slot = self
            .state
            .requests
            .proxy_calls()
            .try_acquire(&agent, call)
            .expect("proxy call slot");
        LiveHold {
            _held: Box::new(slot),
        }
    }

    /// Every audit entry, parsed, oldest first.
    ///
    /// # Panics
    /// If the log cannot be read or a line is not JSON.
    #[must_use]
    pub async fn audit_entries(&self) -> Vec<Value> {
        crate::testkit::audit_entries(&self.state.pool).await
    }

    /// The `event` of every complete audit entry of type `kind`, oldest first.
    ///
    /// # Panics
    /// As [`TestBroker::audit_entries`].
    #[must_use]
    pub async fn audit_events(&self, kind: &str) -> Vec<Value> {
        crate::testkit::audit_events(&self.state.pool, kind).await
    }

    /// Wait until at least `count` audit entries of type `kind` are written,
    /// and return their events, oldest first. Use it for entries the broker
    /// writes after it has answered.
    ///
    /// # Panics
    /// After the hang guard in [`crate::test_wait`].
    pub async fn wait_for_audit_kind(&self, kind: &str, count: usize) -> Vec<Value> {
        crate::testkit::wait_for_audit_kind(&self.state.pool, kind, count).await
    }

    /// Wait until a client has long-polled a pending request.
    ///
    /// # Panics
    /// After the hang guard in [`crate::test_wait`], or if the database fails.
    pub async fn wait_until_listened(&self) {
        crate::test_wait::within_hang("a client waiting for a request", async {
            while !sqlx::query_scalar::<_, bool>(
                "SELECT EXISTS (SELECT 1 FROM requests WHERE status = 'pending' AND listened)",
            )
            .fetch_one(&self.state.pool)
            .await
            .expect("pending requests")
            {
                tokio::task::yield_now().await;
            }
        })
        .await;
    }

    /// Wait until `count` device calls wait for a GitHub token another call is minting.
    ///
    /// # Panics
    /// After the hang guard in [`crate::test_wait`].
    pub async fn wait_for_token_waiters(&self, count: usize) {
        crate::test_wait::within_hang("device calls waiting for a mint", async {
            while self.state.requests.device_tokens.waiting().await < count {
                tokio::task::yield_now().await;
            }
        })
        .await;
    }

    /// The `type` of every audit entry, oldest first.
    ///
    /// # Panics
    /// If the log cannot be read.
    #[must_use]
    pub async fn audit_types(&self) -> Vec<String> {
        self.audit_entries()
            .await
            .iter()
            .map(|v| v["event"]["type"].as_str().expect("event type").to_owned())
            .collect()
    }

    /// The `summary` of every `request_created` audit entry, oldest first.
    ///
    /// # Panics
    /// If the log cannot be read.
    #[must_use]
    pub async fn audit_summaries(&self) -> Vec<String> {
        self.audit_events("request_created")
            .await
            .iter()
            .map(|e| e["summary"].as_str().expect("summary").to_owned())
            .collect()
    }
}
