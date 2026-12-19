//! Public GitHub reference data. Only bounded identifiers, category tags
//! and access levels leave this module. No App or installation credentials
//! are sent, and no entry here can establish that a permission is held.
use super::{GithubApi, MintError};
use crate::github_http;
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
    time::Duration,
};
use warden_broker_proto::github_permissions::{Level, valid_name};

const SCHEMA: &str =
    "repos/github/rest-api-description/contents/descriptions/api.github.com/api.github.com.json";
const MAX_NAMES: usize = 512;
const HOUR: i64 = 3600;

#[derive(Default, Debug)]
pub(super) struct Cache {
    at: Option<i64>,
    current: Arc<Reference>,
}

#[derive(Default, Debug)]
pub(super) struct Reference {
    pub(super) entries: BTreeMap<String, Entry>,
    pub(super) complete: bool,
}

#[derive(Default, Debug)]
pub(super) struct Entry {
    pub(super) scope: Option<&'static str>,
    pub(super) levels: BTreeSet<Level>,
    pub(super) exact: bool,
}

#[derive(Deserialize)]
struct Documentation {
    #[serde(rename = "displayTitle")]
    title: String,
    permissions: Vec<Endpoint>,
}

#[derive(Deserialize)]
struct Endpoint {
    access: String,
}

#[derive(Deserialize)]
struct OpenApi {
    components: Components,
}

#[derive(Deserialize)]
struct Components {
    schemas: Schemas,
}

#[derive(Deserialize)]
struct Schemas {
    #[serde(rename = "app-permissions")]
    app: AppPermissions,
}

#[derive(Deserialize)]
struct AppPermissions {
    properties: BTreeMap<String, Property>,
}

#[derive(Deserialize)]
struct Property {
    #[serde(rename = "enum", default)]
    levels: Vec<String>,
}

impl GithubApi {
    pub(super) async fn reference(&self, now: i64) -> Arc<Reference> {
        // One shared fetch at a time, per configured origin. Only the public
        // inventory is cached. A failed refresh is retried after two minutes.
        let mut cache = self.reference.lock().await;
        let ttl = if cache.current.complete { HOUR } else { 120 };
        if cache
            .at
            .is_some_and(|then| (0..ttl).contains(&now.saturating_sub(then)))
        {
            return Arc::clone(&cache.current);
        }
        let docs = format!(
            "repos/github/docs/contents/src/github-apps/data/fpt-{}/server-to-server-permissions.json",
            github_http::API_VERSION
        );
        let mut result = Reference::default();
        let matrix = self.public_data(&docs, 2 * 1024 * 1024).await;
        let matrix_ok = if let Ok(raw) = matrix {
            tokio::task::spawn_blocking(move || parse_matrix(&raw))
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        let schema = self.public_data(SCHEMA, 32 * 1024 * 1024).await;
        let schema_ok = if let Ok(raw) = schema {
            tokio::task::spawn_blocking(move || parse_schema(&raw))
                .await
                .ok()
                .flatten()
        } else {
            None
        };
        result.complete = matrix_ok.is_some() && schema_ok.is_some();
        if let Some(matrix) = matrix_ok {
            result.entries = matrix;
        }
        // An API accepting a level on an installation token is a better
        // description of its levels than a list of individual REST calls.
        if let Some(schema) = schema_ok {
            for (name, levels) in schema {
                if !levels.is_empty() {
                    let entry = result.entries.entry(name).or_default();
                    entry.levels = levels;
                    entry.exact = true;
                }
            }
        }
        if result.entries.len() > MAX_NAMES {
            result = Reference::default();
        }
        cache.at = Some(now);
        cache.current = Arc::new(result);
        Arc::clone(&cache.current)
    }

    async fn public_data(
        &self,
        path: &str,
        max: usize,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>, MintError> {
        // The paths originate only in reference(). Never follow a download
        // link or a redirect and never attach a bearer header.
        let url = self.base.join(path).map_err(|_| MintError::Malformed)?;
        let request = self
            .client()?
            .get(url)
            .timeout(Duration::from_secs(10))
            .header("accept", "application/vnd.github.raw+json")
            .header("accept-encoding", "identity")
            .header("x-github-api-version", github_http::API_VERSION)
            .header(
                "user-agent",
                concat!("warden-broker/", env!("CARGO_PKG_VERSION")),
            );
        let response = github_http::send(request).await?;
        if response.status() != http::StatusCode::OK {
            return Err(MintError::Refused(response.status().as_u16()));
        }
        Ok(github_http::read_body(response, max).await?)
    }
}

fn parse_matrix(raw: &[u8]) -> Option<BTreeMap<String, Entry>> {
    let docs: BTreeMap<String, Documentation> = serde_json::from_slice(raw).ok()?;
    if docs.is_empty() || docs.len() > MAX_NAMES {
        return None;
    }
    let mut entries = BTreeMap::new();
    for (name, doc) in docs {
        if !valid_name(&name) {
            return None;
        }
        let scope = match doc.title.split_ascii_whitespace().next() {
            Some("Repository") => Some("repository"),
            Some("Organization") => Some("organization"),
            Some("Enterprise") => Some("enterprise"),
            Some("User") => Some("account"),
            _ => None,
        };
        let levels = doc
            .permissions
            .into_iter()
            .filter_map(|p| p.access.parse().ok())
            .collect();
        entries.insert(
            name,
            Entry {
                scope,
                levels,
                exact: false,
            },
        );
    }
    Some(entries)
}

fn parse_schema(raw: &[u8]) -> Option<BTreeMap<String, BTreeSet<Level>>> {
    let schema: OpenApi = serde_json::from_slice(raw).ok()?;
    let properties = schema.components.schemas.app.properties;
    if properties.is_empty() || properties.len() > MAX_NAMES {
        return None;
    }
    let mut entries = BTreeMap::new();
    for (name, property) in properties {
        if !valid_name(&name) {
            return None;
        }
        let levels = property
            .levels
            .into_iter()
            .filter_map(|level| level.parse().ok())
            .collect();
        entries.insert(name, levels);
    }
    Some(entries)
}
