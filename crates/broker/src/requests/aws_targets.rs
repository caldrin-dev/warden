//! The AWS targets as the broker last read them for a call, and the rules of one that changed.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use warden_broker_proto::TargetName;

use super::{RequestError, Requests};
use crate::policy::AwsTarget;

/// Each target that a call was proposed to, by its name.
#[derive(Default)]
pub(super) struct KnownTargets(Mutex<BTreeMap<String, AwsTarget>>);

impl KnownTargets {
    fn lock(&self) -> MutexGuard<'_, BTreeMap<String, AwsTarget>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Requests {
    /// The target `name` as [`Self::aws_target_for_call`] last read it. It can have changed since,
    /// so it tells what a call would be, and never where one goes or as whom.
    pub(crate) fn known_aws_target(&self, name: &TargetName) -> Option<AwsTarget> {
        self.aws_targets.lock().get(name.as_str()).cloned()
    }

    /// Read the target `name` for a call that is being proposed. If it is not what it was at the
    /// last call, or this is the first one, every rule for calls to it that was saved for something
    /// else is put in review first. So one stays in review if the target changes back. Such a rule
    /// is not always found by the next call: a call has another type with another role or limit.
    ///
    /// Not for a caller that holds a transaction: this can need one.
    ///
    /// # Errors
    /// The target cannot be read, or its rules could not be put in review. It is then read again
    /// at the next call.
    pub(crate) async fn aws_target_for_call(
        &self,
        name: &TargetName,
    ) -> Result<AwsTarget, RequestError> {
        let target = self.backend.aws_target(name).await?;
        let known = self.known_aws_target(name);
        if known.is_none_or(|known| known.destination != target.destination) {
            self.review_rules_of_aws_target(&target).await?;
            let kept = target.clone();
            self.aws_targets
                .lock()
                .insert(name.as_str().to_owned(), kept);
        }
        Ok(target)
    }
}
