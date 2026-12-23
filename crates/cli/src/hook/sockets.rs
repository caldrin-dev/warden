//! The agent sockets that this machine's own grant records name. The CLI's
//! socket directory depends on its version and the environment, so a live grant
//! can have its socket in another one than the hook would use now.

use std::cell::OnceCell;
use std::collections::HashSet;
use std::path::PathBuf;

use super::files::read_small;
use crate::agent::{self, GRANT_FILE, GrantRecord};

/// How many entries of the grants directory are looked at. Every other command
/// removes ended grants, so there are far fewer; the bound keeps the hook far
/// from its timeout, which would let the command through.
const MAX_ENTRIES: usize = 256;

/// The sockets of live grants, read when first asked for: most commands name no
/// socket at all.
pub(crate) struct RecordedSockets {
    grants: Option<PathBuf>,
    now: i64,
    sockets: OnceCell<HashSet<String>>,
}

impl RecordedSockets {
    /// The sockets that the records under `grants` name for grants still valid
    /// at `now` (Unix seconds); none without a directory.
    #[must_use]
    pub(crate) const fn new(grants: Option<PathBuf>, now: i64) -> Self {
        Self {
            grants,
            now,
            sockets: OnceCell::new(),
        }
    }

    /// Whether `path` is exactly one of them, as it is or with `%` doubled, as
    /// `warden ssh-config` writes it.
    #[must_use]
    pub(crate) fn contains(&self, path: &str) -> bool {
        self.sockets.get_or_init(|| self.read()).contains(path)
    }

    /// Nothing is read from a directory that another user could write to.
    fn read(&self) -> HashSet<String> {
        let Some(grants) = self.grants.as_deref().filter(|dir| agent::is_own_dir(dir)) else {
            return HashSet::new();
        };
        let Ok(entries) = std::fs::read_dir(grants) else {
            return HashSet::new();
        };
        entries
            .take(MAX_ENTRIES)
            .flatten()
            .filter_map(|entry| {
                let text = read_small(&entry.path().join(GRANT_FILE))?;
                let record: GrantRecord = serde_json::from_str(&text).ok()?;
                let live = record.not_after > self.now && record.socket.is_absolute();
                live.then(|| record.socket.to_str().map(str::to_owned))?
            })
            .flat_map(|socket| [socket.replace('%', "%%"), socket])
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    use serde_json::json;
    use warden_broker_proto::Id;

    use super::{MAX_ENTRIES, RecordedSockets};

    fn write_record(grants: &Path, socket: &str, not_after: i64) {
        let id = Id::random();
        let dir = grants.join(id.as_str());
        std::fs::create_dir(&dir).unwrap();
        let record = json!({
            "grant_id": id, "target": "pi", "host": "192.0.2.1", "port": 22, "user": "alice",
            "not_after": not_after, "socket": socket, "pid": 1,
        });
        std::fs::write(dir.join("grant.json"), record.to_string()).unwrap();
    }

    #[test]
    fn only_the_exact_sockets_of_live_records_are_known() {
        let grants = tempfile::tempdir().unwrap();
        write_record(grants.path(), "/tmp/warden-501/live.sock", 101);
        write_record(grants.path(), "/tmp/50%/live.sock", 101);
        write_record(grants.path(), "/tmp/warden-501/ended.sock", 100);
        write_record(grants.path(), "relative.sock", 101);
        let junk = grants.path().join("junk");
        std::fs::create_dir(&junk).unwrap();
        std::fs::write(junk.join("grant.json"), "{").unwrap();

        let known = RecordedSockets::new(Some(grants.path().to_owned()), 100);
        for socket in [
            "/tmp/warden-501/live.sock",
            "/tmp/50%/live.sock",
            "/tmp/50%%/live.sock",
        ] {
            assert!(known.contains(socket), "{socket}");
        }
        for other in [
            "",
            "/tmp/warden-501",
            "/tmp/warden-501/other.sock",
            "/tmp/warden-501/../warden-501/live.sock",
            "/tmp/warden-501/ended.sock",
            "relative.sock",
        ] {
            assert!(!known.contains(other), "{other}");
        }
    }

    #[test]
    fn records_others_could_write_and_a_missing_directory_name_nothing() {
        let grants = tempfile::tempdir().unwrap();
        write_record(grants.path(), "/s/live.sock", 101);
        std::fs::set_permissions(grants.path(), std::fs::Permissions::from_mode(0o770)).unwrap();
        let missing = grants.path().join("missing");
        for dir in [Some(grants.path().to_owned()), Some(missing), None] {
            assert!(!RecordedSockets::new(dir, 100).contains("/s/live.sock"));
        }
    }

    #[test]
    fn reading_the_records_is_bounded() {
        let grants = tempfile::tempdir().unwrap();
        for i in 0..MAX_ENTRIES + 10 {
            write_record(grants.path(), &format!("/s/{i}.sock"), 101);
        }
        let known = RecordedSockets::new(Some(grants.path().to_owned()), 100);
        assert_eq!(known.read().len(), MAX_ENTRIES);
    }
}
