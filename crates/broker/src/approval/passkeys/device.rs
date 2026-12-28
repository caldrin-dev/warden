//! The ceremony that confirms the key of an approver device.

use warden_broker_proto::Id;
use webauthn_rs::prelude::{PasskeyAuthentication, PublicKeyCredential, RequestChallengeResponse};

use super::{Assertion, Ceremony, PasskeyError, Passkeys};
use crate::approver::enrolment::DeviceBinding;

/// A ceremony of an approver device taken out for finishing. It cannot be finished again.
pub(in crate::approval) struct DeviceCeremony {
    pub(in crate::approval) binding: DeviceBinding,
    state: PasskeyAuthentication,
}

impl Passkeys {
    /// Start a ceremony bound to `binding`, as [`Passkeys::begin_approval`] does for one
    /// request.
    pub(in crate::approval) async fn begin_device(
        &self,
        binding: DeviceBinding,
    ) -> Result<(Id, RequestChallengeResponse), PasskeyError> {
        self.begin_authentication(|state| Ceremony::Device { binding, state })
            .await
    }

    /// As [`Passkeys::take_approval`], for an approver device.
    pub(in crate::approval) fn take_device(
        &self,
        ceremony: &Id,
    ) -> Result<DeviceCeremony, PasskeyError> {
        match self.take(ceremony)? {
            Ceremony::Device { binding, state } => Ok(DeviceCeremony { binding, state }),
            _ => Err(PasskeyError::WrongCeremony),
        }
    }

    /// As [`Passkeys::finish_approval`], for an approver device.
    pub(in crate::approval) async fn finish_device(
        &self,
        ceremony: DeviceCeremony,
        cred: &PublicKeyCredential,
    ) -> Result<Assertion, PasskeyError> {
        self.finish_authentication(ceremony.state, cred).await
    }
}
