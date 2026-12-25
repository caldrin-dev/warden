//! Decisions made before executing a native action. The request lifecycle
//! owns enforcement. Adding a service must choose every field explicitly.
use super::intent::Action;

pub(super) enum Admission {
    Proxy,
    Relay,
    NoExtraSlot,
}

pub(super) enum Budget {
    Github,
    Api,
    Ssh,
    Commit,
}

pub(super) enum Outcome {
    Http,
    Ssh,
    Signature,
    GitStream,
}

pub(super) struct Profile {
    pub(super) body_limit: usize,
    pub(super) admission: Admission,
    pub(super) budget: Budget,
    pub(super) outcome: Outcome,
}

impl Action {
    pub(super) fn profile(&self) -> Profile {
        match self {
            Self::GithubRest { .. } | Self::Github { .. } => Profile {
                body_limit: 2 * 1024 * 1024,
                admission: Admission::NoExtraSlot,
                budget: Budget::Github,
                outcome: Outcome::Http,
            },
            Self::Fetch {} | Self::Push {} => Profile {
                body_limit: 16 * 1024 * 1024,
                admission: Admission::NoExtraSlot,
                budget: Budget::Github,
                outcome: Outcome::GitStream,
            },
            Self::Nomad { .. } => Profile {
                body_limit: 2,
                admission: Admission::Proxy,
                budget: Budget::Api,
                outcome: Outcome::Http,
            },
            Self::Aws { .. } | Self::NomadApi { .. } | Self::Api { .. } => Profile {
                body_limit: 2 * 1024 * 1024,
                admission: Admission::Proxy,
                budget: Budget::Api,
                outcome: Outcome::Http,
            },
            Self::Ssh { .. } => Profile {
                body_limit: 2 * 1024 * 1024,
                admission: Admission::Relay,
                budget: Budget::Ssh,
                outcome: Outcome::Ssh,
            },
            Self::Commit {} => Profile {
                body_limit: 256 * 1024,
                admission: Admission::NoExtraSlot,
                budget: Budget::Commit,
                outcome: Outcome::Signature,
            },
        }
    }
}

impl Outcome {
    pub(super) fn label(self, reply: &super::dispatch::Reply) -> Result<String, super::Failure> {
        use super::dispatch::Reply;
        match (self, reply) {
            (Self::GitStream, Reply::Git(_)) => Ok("stream_started".into()),
            (Self::Http, Reply::Data(data)) => Ok(data["status"]
                .as_u64()
                .map_or_else(|| "completed".into(), |code| format!("http_{code}"))),
            (Self::Ssh, Reply::Data(data)) => Ok(data["status"]
                .as_u64()
                .map_or_else(|| "completed".into(), |code| format!("ssh_exit_{code}"))),
            (Self::Signature, Reply::Data(_)) => Ok("completed".into()),
            _ => Err(super::Failure::Unavailable),
        }
    }
}
