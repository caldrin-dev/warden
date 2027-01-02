//! What a [`FakeBackend`] has for the calls of an app, for the next scene of a test.

use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use ssh_key::PrivateKey;
use zeroize::Zeroizing;

use super::FakeBackend;
use crate::policy::{ApiSecretPolicy, GithubAppKey, GithubPermissionPolicy};

/// The GitHub App, the services and the key that signs commits, with their outages.
#[derive(Clone)]
pub(in crate::testkit) struct KeptItems {
    github_app: Vec<GithubAppKey>,
    github_app_outage: Option<String>,
    github_permissions: Option<GithubPermissionPolicy>,
    github_permissions_outage: Option<String>,
    api_secrets: HashMap<String, (ApiSecretPolicy, Zeroizing<String>)>,
    api_outage: Option<String>,
    commit_signing: Option<PrivateKey>,
    commit_signing_outage: Option<String>,
}

fn locked<T>(item: &Mutex<T>) -> MutexGuard<'_, T> {
    item.lock().expect("fake backend lock poisoned")
}

impl FakeBackend {
    pub(in crate::testkit) fn kept_items(&self) -> KeptItems {
        KeptItems {
            github_app: locked(&self.github_app).clone(),
            github_app_outage: locked(&self.github_app_outage).clone(),
            github_permissions: locked(&self.github_permissions).clone(),
            github_permissions_outage: locked(&self.github_permissions_outage).clone(),
            api_secrets: locked(&self.api_secrets).clone(),
            api_outage: locked(&self.api_outage).clone(),
            commit_signing: locked(&self.commit_signing).clone(),
            commit_signing_outage: locked(&self.commit_signing_outage).clone(),
        }
    }

    pub(in crate::testkit) fn put_back(&self, kept: KeptItems) {
        *locked(&self.github_app) = kept.github_app;
        *locked(&self.github_app_outage) = kept.github_app_outage;
        *locked(&self.github_permissions) = kept.github_permissions;
        *locked(&self.github_permissions_outage) = kept.github_permissions_outage;
        *locked(&self.api_secrets) = kept.api_secrets;
        *locked(&self.api_outage) = kept.api_outage;
        *locked(&self.commit_signing) = kept.commit_signing;
        *locked(&self.commit_signing_outage) = kept.commit_signing_outage;
    }
}
