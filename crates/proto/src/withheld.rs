//! What the owner left out of a request when approving the rest of it.

use serde::{Deserialize, Serialize};

use crate::release::RepoName;

/// What was asked for and not granted, because the owner left it out. The access of
/// the grant holds what was granted, whether or not a client reads this.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Withheld {
    /// Repositories, as the agent named them in its request.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub repositories: Vec<RepoName>,
    /// GitHub permissions, `name:level` joined with `,`. Plain text and not a
    /// [`PermissionSet`](crate::github_permissions::PermissionSet), which always
    /// holds `metadata:read`: that is never left out. Not safe to print as it is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permissions: Option<String>,
    /// HTTP methods of an API request, uppercase. Not safe to print as they are.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<String>,
}

impl Withheld {
    /// Whether `repository` is among those left out, ignoring case.
    #[must_use]
    pub fn names(&self, repository: &RepoName) -> bool {
        self.repositories.iter().any(|r| r.matches(repository))
    }

    /// What was left out, on one line: the items of a kind joined with `, `, and the
    /// kinds with `; `. `None` when nothing was. Text from the broker is in it as it
    /// came, so make it safe before printing it.
    #[must_use]
    pub fn summary(&self) -> Option<String> {
        let repositories: Vec<&str> = self.repositories.iter().map(RepoName::as_str).collect();
        let permissions: Vec<&str> = self
            .permissions
            .iter()
            .flat_map(|set| set.split(','))
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .collect();
        let kinds: Vec<String> = [repositories.join(", "), permissions.join(", ")]
            .into_iter()
            .chain([self.methods.join(", ")])
            .filter(|kind| !kind.is_empty())
            .collect();
        (!kinds.is_empty()).then(|| kinds.join("; "))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::Withheld;
    use crate::release::RepoName;
    use crate::{GrantAccess, GrantView, Id, ListedGrant, RequestStatus};

    fn repo(name: &str) -> RepoName {
        name.to_owned().try_into().unwrap()
    }

    /// A grant as a broker without `withheld` sends it.
    const OLD: &str = r#"{"grant_id":"5e1c5e1c5e1c5e1c5e1c5e1c5e1c5e1c","not_before":1,"not_after":2,"access":{"kind":"commit_signing","key_fingerprint":"SHA256:abc","digest":"d"}}"#;

    /// [`GrantView`] as the versions before `withheld` declare it.
    #[derive(Debug, serde::Deserialize)]
    struct OldGrantView {
        grant_id: Id,
        not_before: i64,
        not_after: i64,
        access: GrantAccess,
    }

    fn partial() -> GrantView {
        let mut grant: GrantView = serde_json::from_str(OLD).unwrap();
        grant.withheld = Some(Box::new(Withheld {
            repositories: vec![repo("example-owner/repo-b")],
            permissions: Some("workflows:write".to_owned()),
            methods: vec!["DELETE".to_owned()],
        }));
        grant
    }

    #[test]
    fn a_grant_from_an_older_broker_withholds_nothing_and_is_written_the_same() {
        let grant: GrantView = serde_json::from_str(OLD).unwrap();
        assert_eq!(grant.withheld, None);
        assert_eq!(serde_json::to_string(&grant).unwrap(), OLD);
    }

    #[test]
    fn withheld_is_written_after_the_access_without_its_empty_kinds() {
        let mut grant = partial();
        let written = serde_json::to_value(&grant).unwrap();
        assert_eq!(
            written.get("withheld"),
            Some(&json!({
                "repositories": ["example-owner/repo-b"],
                "permissions": "workflows:write",
                "methods": ["DELETE"],
            }))
        );
        grant.withheld = Some(Box::new(Withheld {
            methods: vec!["DELETE".to_owned()],
            ..Withheld::default()
        }));
        let text = serde_json::to_string(&grant).unwrap();
        assert!(
            text.ends_with(r#"},"withheld":{"methods":["DELETE"]}}"#),
            "{text}"
        );
    }

    #[test]
    fn withheld_is_read_in_a_status_and_in_the_list_of_grants() {
        let grant = partial();
        let status = RequestStatus::Approved(grant.clone());
        let text = serde_json::to_string(&status).unwrap();
        assert_eq!(
            serde_json::from_str::<RequestStatus>(&text).unwrap(),
            status
        );

        let listed = ListedGrant {
            grant,
            goal: None,
            session: None,
        };
        let text = serde_json::to_string(&listed).unwrap();
        assert_eq!(serde_json::from_str::<ListedGrant>(&text).unwrap(), listed);
    }

    /// Versions before the field read what was granted, and a later broker may name
    /// a kind this version does not know.
    #[test]
    fn a_version_that_does_not_know_a_field_reads_the_rest() {
        let grant = partial();
        let text = serde_json::to_string(&grant).unwrap();
        let old: OldGrantView = serde_json::from_str(&text).unwrap();
        assert_eq!(old.grant_id, grant.grant_id);
        assert_eq!((old.not_before, old.not_after), (1, 2));
        assert_eq!(old.access, grant.access);

        let later: Withheld =
            serde_json::from_value(json!({"methods": ["PUT"], "paths": ["/admin"]})).unwrap();
        assert_eq!(later.methods, ["PUT"]);
    }

    #[test]
    fn a_withheld_repository_is_named_whatever_its_case() {
        let withheld = partial().withheld.unwrap();
        assert!(withheld.names(&repo("Example-Owner/Repo-B")));
        assert!(!withheld.names(&repo("example-owner/repo-a")));
    }

    #[test]
    fn the_summary_names_each_kind_that_was_left_out() {
        assert_eq!(Withheld::default().summary(), None);
        assert_eq!(
            partial().withheld.unwrap().summary().as_deref(),
            Some("example-owner/repo-b; workflows:write; DELETE")
        );
        let several = Withheld {
            repositories: vec![repo("example-owner/a"), repo("example-owner/b")],
            permissions: Some("issues:write,workflows:write".to_owned()),
            methods: Vec::new(),
        };
        assert_eq!(
            several.summary().as_deref(),
            Some("example-owner/a, example-owner/b; issues:write, workflows:write")
        );
        let nothing = Withheld {
            permissions: Some(String::new()),
            ..Withheld::default()
        };
        assert_eq!(nothing.summary(), None);
    }
}
