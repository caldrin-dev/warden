//! Nomad 2.1.1's `apiJobAndRequestToStructs` uses both `WriteRequest` and
//! `Job`. Never let precedence silently discard a conflicting approval scope.
use super::{Error, Request, identity};
use serde::de::{self, Deserialize, Deserializer, IgnoredAny, MapAccess, Visitor};
use std::fmt;

#[derive(Default)]
struct Fields {
    id: Option<String>,
    enforce_index: Option<bool>,
    job_modify_index: Option<u64>,
    namespace: Option<String>,
    region: Option<String>,
    job: Option<Box<Fields>>,
}

impl<'de> Deserialize<'de> for Fields {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Routing;
        impl<'de> Visitor<'de> for Routing {
            type Value = Fields;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("Nomad job object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Fields, A::Error> {
                let mut fields = Fields::default();
                let mut seen = std::collections::BTreeSet::new();
                while let Some(mut key) = map.next_key::<String>()? {
                    // Go decodes struct fields case-insensitively, including
                    // Unicode folds. Reject non-ASCII aliases at these levels.
                    key.make_ascii_lowercase();
                    if !key.is_ascii() || !seen.insert(key.clone()) {
                        return Err(de::Error::custom("ambiguous job field"));
                    }
                    match key.as_str() {
                        "id" => fields.id = map.next_value()?,
                        "enforceindex" => fields.enforce_index = map.next_value()?,
                        "jobmodifyindex" => fields.job_modify_index = map.next_value()?,
                        "namespace" => fields.namespace = map.next_value()?,
                        "region" => fields.region = map.next_value()?,
                        "job" => fields.job = map.next_value()?,
                        // A non-null multiregion spec can change the forwarding
                        // region and deploy to additional regions.
                        "multiregion" => map.next_value::<()>()?,
                        "secretid" | "authtoken" => {
                            if map
                                .next_value::<Option<String>>()?
                                .is_some_and(|s| !s.is_empty())
                            {
                                return Err(de::Error::custom("unexpected credential"));
                            }
                        }
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
                    }
                }
                Ok(fields)
            }
        }
        d.deserialize_map(Routing)
    }
}

fn merge(slot: &mut Option<String>, value: Option<String>) -> Result<(), Error> {
    if let Some(value) = value.filter(|s| !s.is_empty()) {
        if !identity(&value) || slot.as_ref().is_some_and(|existing| existing != &value) {
            return Err(Error::Refused);
        }
        *slot = Some(value);
    }
    Ok(())
}

/// What the body of a call says about the job that it registers or plans.
#[derive(Default)]
pub(super) struct Routed {
    /// The ID of that job, which is also the one in the path if that names one.
    pub(super) job: Option<String>,
    /// The same for the owner, to follow the effects.
    pub(super) note: String,
}

/// Take the namespace and the region that the body of `request` names into `namespace` and
/// `region`, and refuse a body that contradicts them.
pub(super) fn merge_job_scope(
    request: Request<'_>,
    namespace: &mut Option<String>,
    region: &mut Option<String>,
) -> Result<Routed, Error> {
    let path = request.path_and_query.path();
    if request.body.is_empty() {
        return Ok(Routed::default());
    }
    // No encoded route aliases or dot segments on a body-bearing call.
    if path.contains('%') || path.contains("//") || path.split('/').any(|s| matches!(s, "." | ".."))
    {
        return Err(Error::Refused);
    }
    if !matches!(*request.method, http::Method::PUT | http::Method::POST) {
        return Ok(Routed::default());
    }
    // A variable is written to the namespace in its body, whatever the query says. Only a
    // renewal of its lock goes by the query.
    if path.starts_with("/v1/var/") {
        if !renews_lock(request) {
            let fields: Fields =
                serde_json::from_slice(request.body).map_err(|_| Error::Refused)?;
            merge(namespace, fields.namespace)?;
        }
        return Ok(Routed::default());
    }
    let job_path = path.strip_prefix("/v1/job/");
    if !matches!(path, "/v1/jobs" | "/v1/validate/job") && job_path.is_none() {
        return Ok(Routed::default());
    }
    // Nomad 2.1.1 dispatch/payload reads arbitrary bytes. Scale, tag and
    // periodic force also construct their write scope from the URL alone.
    if job_path.is_some_and(|suffix| {
        ["/dispatch/payload", "/scale", "/tag", "/periodic/force"]
            .iter()
            .any(|end| suffix.ends_with(end))
    }) {
        return Ok(Routed::default());
    }
    let fields: Fields = serde_json::from_slice(request.body).map_err(|_| Error::Refused)?;
    // Validation takes the namespace from the job and the region from the
    // outer request. A job's own region cannot redirect validation.
    if path == "/v1/validate/job" {
        let job = fields.job.ok_or(Error::Refused)?;
        merge(
            namespace,
            Some(
                job.namespace
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| "default".into()),
            ),
        )?;
        merge(region, fields.region)?;
        return Ok(Routed::default());
    }
    merge(namespace, fields.namespace)?;
    merge(region, fields.region)?;
    if job_path.is_some_and(|suffix| {
        ["/dispatch", "/evaluate", "/revert", "/stable"]
            .iter()
            .any(|end| suffix.ends_with(end))
    }) {
        return Ok(Routed::default());
    }
    if let Some(job) = fields.job {
        if job.job.is_some() {
            return Err(Error::Refused);
        }
        merge(namespace, job.namespace)?;
        merge(region, job.region)?;
        if let Some(id) = job.id {
            let registration = path == "/v1/jobs" || job_path.is_some_and(identity);
            let plan = job_path.and_then(|suffix| suffix.strip_suffix("/plan"));
            if registration || plan.is_some() {
                if !identity(&id) || plan.or(job_path).is_some_and(|target| target != id) {
                    return Err(Error::Refused);
                }
                let mut note = format!(" Job ID {id}.");
                if registration && fields.enforce_index == Some(true) {
                    let index = fields.job_modify_index.unwrap_or_default();
                    note = format!("{note} Requires modify index {index}.");
                }
                return Ok(Routed {
                    job: Some(id),
                    note,
                });
            }
        }
    }
    Ok(Routed::default())
}

/// Whether the query makes a call on a variable renew a lock.
fn renews_lock(request: Request<'_>) -> bool {
    let query = request.path_and_query.query().unwrap_or_default();
    url::form_urlencoded::parse(query.as_bytes()).any(|(name, _)| name == "lock-renew")
}
