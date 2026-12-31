//! The requests of a trusted app as its launcher reads them: by the statement of History, so that
//! both say the same of each.

use warden_broker_proto::Id;

use super::read_entry;
use crate::operation::{ended_unsent, is_over};
use crate::requests::app_call::asker;
use crate::requests::automatic::asks_permission;
use crate::requests::{HistoryEntry, RequestError, Requests, given_roles, over_by};

/// History's statement over the requests of the app `$10` only. It goes by `launcher_app`, never by
/// a name. The other parameters are those of History, where its filters are left empty.
const OF_APP: &str = select_history!(
    "(SELECT * FROM requests WHERE launcher_app = $10)",
    "$2::text IS NULL"
);

/// Some of the requests of an app, the newest first.
pub(crate) struct AppRequests {
    pub entries: Vec<HistoryEntry>,
    /// Whether there are older ones.
    pub more: bool,
}

impl Requests {
    /// The requests of the trusted app `app`, at most `limit` of them, only those older than
    /// `before` if that is given.
    ///
    /// # Errors
    /// [`RequestError::NotFound`] if `before` is no request of this app, storage failures, and a
    /// request that cannot be read: a list without it would look complete.
    pub(crate) async fn app_requests(
        &self,
        app: &Id,
        before: Option<&Id>,
        limit: u32,
    ) -> Result<AppRequests, RequestError> {
        if let Some(id) = before {
            sqlx::query("SELECT 1 FROM requests WHERE id = $1 AND launcher_app = $2")
                .bind(id.as_str())
                .bind(app.as_str())
                .fetch_optional(&self.pool)
                .await?
                .ok_or(RequestError::NotFound)?;
        }
        let now = over_by(self.clock.now());
        let rows = sqlx::query(OF_APP)
            // As in `history_rows`.
            .persistent(false)
            .bind(None::<&str>)
            .bind(None::<&str>)
            .bind(None::<&str>)
            .bind(before.map(Id::as_str))
            .bind("")
            .bind(now)
            // One more, to tell whether there are older ones.
            .bind(i64::from(limit) + 1)
            .bind(None::<&str>)
            .bind(None::<Vec<String>>)
            .bind(app.as_str())
            .fetch_all(&self.pool)
            .await?;
        let wanted = usize::try_from(limit).unwrap_or(usize::MAX);
        let entries = rows
            .iter()
            .take(wanted)
            .map(|row| read_entry(row, now))
            .collect::<Result<_, _>>()?;
        Ok(AppRequests {
            entries,
            more: rows.len() > wanted,
        })
    }
}
