//! The daily budget of a grant, or of a rule for calls of `warden launch` or an app: how often it
//! may be used in a UTC day, counted in the database so that a restart does not reset it.
//! The columns are generic because each has one kind of use: an API grant counts its calls
//! through the proxy in them, a relay grant its sessions and a rule the calls it approves.

use warden_broker_proto::{AgentName, Id, SecretName, TargetName};

use super::{RequestError, Requests};
use crate::audit::{
    AuditEvent, GrantLimitNotified, GrantLimitReached, RuleLimitNotified, RuleLimitReached,
    bounded_text,
};
use crate::notify::Doorbell;

/// Proxied calls per API grant per UTC day, unless the server says otherwise. Calls
/// refused before they start are recorded one by one up to 30 a minute per
/// agent, and counted beyond that, so a looping agent cannot fill the audit
/// log's disk in the life of a grant.
pub const CALLS_PER_DAY: u32 = 10_000;

/// Relay sessions per relay grant per UTC day, unless the server says otherwise. Sessions
/// refused past it are recorded one by one up to 30 a minute per grant, and
/// counted beyond that.
pub const SESSIONS_PER_DAY: u32 = 1_000;

/// Calls of `warden launch` that one rule approves per UTC day, unless the server says
/// otherwise. The owner chose the rule, so this only keeps a runaway agent from filling the
/// disk: it is more than one call a second, all day.
pub const LAUNCH_CALLS_PER_DAY: u32 = 100_000;

const DAY_SECS: i64 = 86_400;

/// What a grant or a rule spends its daily budget on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DailyUse {
    /// A call through the proxy with `secret`.
    ProxyCall {
        /// The secret the grant injects.
        secret: SecretName,
    },
    /// A session to `target` through the relay.
    RelaySession {
        /// The target the grant opens sessions to.
        target: TargetName,
    },
    /// A call of a trusted app that a rule approves.
    AppCall,
    /// A call of `warden launch` to `target` that a rule approves.
    LaunchCall {
        /// The target of the rule.
        target: TargetName,
    },
}

/// The statement that takes one of today's (`$1`) uses of row `$2` of a table, if fewer than
/// `$3` are taken.
macro_rules! take_from {
    ($table:literal) => {
        concat!(
            "UPDATE ",
            $table,
            " SET use_day = $1, use_count = \
             CASE WHEN use_day = $1 THEN use_count + 1 ELSE 1 END \
             WHERE id = $2 AND (use_day IS DISTINCT FROM $1 OR use_count < $3)"
        )
    };
}

/// Whether [`take_from`] would take one, without taking it.
macro_rules! left_in {
    ($table:literal) => {
        concat!(
            "SELECT use_day IS DISTINCT FROM $1 OR use_count < $3 FROM ",
            $table,
            " WHERE id = $2"
        )
    };
}

/// The statement that claims today's (`$1`) one notice about row `$2` of a table.
macro_rules! claim_notice_in {
    ($table:literal) => {
        concat!(
            "UPDATE ",
            $table,
            " SET use_limit_noticed_day = $1 \
             WHERE id = $2 AND use_limit_noticed_day IS DISTINCT FROM $1"
        )
    };
}

impl DailyUse {
    const fn take(&self) -> &'static str {
        match self {
            Self::ProxyCall { .. } | Self::RelaySession { .. } => take_from!("grants"),
            Self::LaunchCall { .. } | Self::AppCall => take_from!("automatic_rules"),
        }
    }

    const fn left(&self) -> &'static str {
        match self {
            Self::ProxyCall { .. } | Self::RelaySession { .. } => left_in!("grants"),
            Self::LaunchCall { .. } | Self::AppCall => left_in!("automatic_rules"),
        }
    }

    const fn claim_notice(&self) -> &'static str {
        match self {
            Self::ProxyCall { .. } | Self::RelaySession { .. } => claim_notice_in!("grants"),
            Self::LaunchCall { .. } | Self::AppCall => claim_notice_in!("automatic_rules"),
        }
    }

    /// The entry for `holder` of `agent` having reached its `limit`.
    fn reached(&self, agent: &AgentName, holder: &Id, limit: u32) -> AuditEvent {
        let agent = agent.clone();
        match self {
            Self::ProxyCall { .. } => AuditEvent::ProxyCallLimitReached(GrantLimitReached {
                grant_id: holder.clone(),
                agent,
                limit,
            }),
            Self::RelaySession { .. } => AuditEvent::RelaySessionLimitReached(GrantLimitReached {
                grant_id: holder.clone(),
                agent,
                limit,
            }),
            Self::LaunchCall { .. } | Self::AppCall => {
                AuditEvent::LaunchCallLimitReached(RuleLimitReached {
                    rule_id: holder.clone(),
                    agent,
                    limit,
                })
            }
        }
    }

    /// The entry for the owner having been told of `holder` through `channel`.
    fn notified(&self, holder: &Id, channel: &str) -> AuditEvent {
        let channel = channel.to_owned();
        match self {
            Self::ProxyCall { .. } => AuditEvent::ProxyCallLimitNotified(GrantLimitNotified {
                grant_id: holder.clone(),
                channel,
            }),
            Self::RelaySession { .. } => {
                AuditEvent::RelaySessionLimitNotified(GrantLimitNotified {
                    grant_id: holder.clone(),
                    channel,
                })
            }
            Self::LaunchCall { .. } | Self::AppCall => {
                AuditEvent::LaunchCallLimitNotified(RuleLimitNotified {
                    rule_id: holder.clone(),
                    channel,
                })
            }
        }
    }

    /// The title of the notice about `agent`, its text and the page that it opens.
    fn notice(&self, agent: &AgentName, limit: u32) -> (String, String, &'static str) {
        match self {
            Self::ProxyCall { secret } => (
                format!("warden: {agent} reached its API call limit"),
                format!(
                    "It made {limit} calls with {secret} today, so its calls fail until 00:00 \
                     UTC. If you do not expect this many, revoke its grant."
                ),
                "grants",
            ),
            Self::RelaySession { target } => (
                format!("warden: {agent} reached its relay session limit"),
                format!(
                    "It opened {limit} sessions to {target} today, so new sessions fail until \
                     00:00 UTC. If you do not expect this many, revoke its grant."
                ),
                "grants",
            ),
            Self::LaunchCall { target } => (
                format!("warden: {agent} reached the daily limit of a rule"),
                format!(
                    "An automatic approval rule was used for {limit} of its calls to {target} \
                     today, so further calls of that type fail until 00:00 UTC. If you do not \
                     expect this many, remove the rule, or pause it to be asked about each call. \
                     If you do, raise WARDEN_LAUNCH_MAX_CALLS_PER_DAY on the server."
                ),
                "automatic",
            ),
            Self::AppCall => (
                format!("warden: {agent} reached the daily limit of a rule"),
                format!(
                    "An automatic approval rule was used for {limit} of its calls today, so you \
                                 are asked about each further one until 00:00 UTC. If you do not expect this \
                                 many, remove the rule. If you do, raise WARDEN_LAUNCH_MAX_CALLS_PER_DAY on the \
                                 server."
                ),
                "automatic",
            ),
        }
    }

    /// What failed when the owner could not be told, and what `holder` is.
    const fn untold(&self) -> (&'static str, &'static str) {
        match self {
            Self::ProxyCall { .. } => ("API call limit notice", "grant"),
            Self::RelaySession { .. } => ("relay session limit notice", "grant"),
            Self::LaunchCall { .. } | Self::AppCall => ("launch call limit notice", "rule"),
        }
    }
}

impl Requests {
    /// Allow each API grant `limit` proxied calls per UTC day, instead of
    /// [`CALLS_PER_DAY`].
    #[must_use]
    pub const fn with_proxy_calls_per_day(mut self, limit: u32) -> Self {
        self.proxy_calls_per_day = limit;
        self
    }

    /// Allow each relay grant `limit` sessions per UTC day, instead of
    /// [`SESSIONS_PER_DAY`].
    #[must_use]
    pub const fn with_relay_sessions_per_day(mut self, limit: u32) -> Self {
        self.relay_sessions_per_day = limit;
        self
    }

    /// Let each rule approve `limit` calls of `warden launch` per UTC day, instead of
    /// [`LAUNCH_CALLS_PER_DAY`].
    #[must_use]
    pub const fn with_launch_calls_per_day(mut self, limit: u32) -> Self {
        self.launch_calls_per_day = limit;
        self
    }

    /// Write the entry of a call that was refused before it started, if `agent`'s
    /// allowance for the minute has room, and count it otherwise: a looping agent
    /// cannot fill the log with refusals. Cannot change the outcome, which is
    /// decided already, so a failure to write is logged.
    pub(crate) async fn record_proxy_refusal(&self, agent: &AgentName, event: AuditEvent) {
        self.proxy_refusals
            .record(&self.audit, agent, self.clock.now(), 1, event)
            .await;
    }

    /// The limit of a day's uses of `kind`.
    pub(crate) const fn daily_limit(&self, kind: &DailyUse) -> u32 {
        match kind {
            DailyUse::ProxyCall { .. } => self.proxy_calls_per_day,
            DailyUse::RelaySession { .. } => self.relay_sessions_per_day,
            DailyUse::LaunchCall { .. } | DailyUse::AppCall => self.launch_calls_per_day,
        }
    }

    /// Seconds until the daily budgets are whole again, at 00:00 UTC.
    pub(super) fn secs_to_next_day(&self) -> u32 {
        let left = DAY_SECS - self.clock.now().rem_euclid(DAY_SECS);
        u32::try_from(left).unwrap_or(u32::MAX)
    }

    /// Take one of the uses that `holder`, a grant or a rule, has for today, or say there are
    /// none left. In one statement, so that concurrent calls cannot pass the limit, and in
    /// the database, so that a restart does not reset it.
    ///
    /// # Errors
    /// Storage failures: the caller refuses.
    pub(crate) async fn take_daily_use(
        &self,
        holder: &Id,
        kind: &DailyUse,
    ) -> Result<bool, RequestError> {
        let taken = sqlx::query(kind.take())
            .bind(self.clock.now().div_euclid(DAY_SECS))
            .bind(holder.as_str())
            .bind(i64::from(self.daily_limit(kind)))
            .execute(&self.pool)
            .await?
            .rows_affected();
        Ok(taken > 0)
    }

    /// Whether [`Self::take_daily_use`] would take one now. A read.
    pub(crate) async fn has_daily_use(
        &self,
        holder: &Id,
        kind: &DailyUse,
    ) -> Result<bool, RequestError> {
        let left: Option<bool> = sqlx::query_scalar(kind.left())
            .bind(self.clock.now().div_euclid(DAY_SECS))
            .bind(holder.as_str())
            .bind(i64::from(self.daily_limit(kind)))
            .fetch_optional(&self.pool)
            .await?;
        Ok(left.unwrap_or(false))
    }

    /// Record that `holder`, a grant of `agent` or a rule for it, reached its limit and tell
    /// the owner, once a day for each, without holding up the refusal. One try: a failure is
    /// logged and recorded, and changes nothing about the refusals.
    pub(crate) async fn daily_limit_reached(
        &self,
        agent: &AgentName,
        holder: &Id,
        kind: &DailyUse,
    ) {
        let claimed = sqlx::query(kind.claim_notice())
            .bind(self.clock.now().div_euclid(DAY_SECS))
            .bind(holder.as_str())
            .execute(&self.pool)
            .await;
        match claimed {
            Ok(done) if done.rows_affected() == 0 => return,
            Ok(_) => {}
            Err(e) => {
                tracing::error!(%holder, error = %e, "could not record a daily limit");
                return;
            }
        }
        let reached = kind.reached(agent, holder, self.daily_limit(kind));
        self.audit.append_late(reached).await;
        let this = self.clone();
        let (agent, holder, kind) = (agent.clone(), holder.clone(), kind.clone());
        self.background
            .spawn(async move { this.notify_daily_limit(&agent, &holder, &kind).await });
    }

    async fn notify_daily_limit(&self, agent: &AgentName, holder: &Id, kind: &DailyUse) {
        let (title, message, page) = kind.notice(agent, self.daily_limit(kind));
        let mut url = self.public_url.clone();
        let Ok(mut path) = url.path_segments_mut() else {
            tracing::error!("public URL cannot be a base; not sending a daily limit notice");
            return;
        };
        path.pop_if_empty().push(page);
        drop(path);
        let bell = Doorbell {
            title,
            message,
            url,
        };
        let event = match self.notifier.ring(&bell).await {
            Ok(channel) => kind.notified(holder, channel),
            Err(e) => {
                tracing::warn!(%holder, error = %e, "daily limit notice failed");
                let (context, what) = kind.untold();
                AuditEvent::Error {
                    context: context.to_owned(),
                    message: bounded_text(format!("{what} {holder}: {e}")),
                }
            }
        };
        self.audit.append_late(event).await;
    }
}

#[cfg(test)]
mod tests;
