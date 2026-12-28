//! The public key of an approver device as the broker may store and use it: checked to be a
//! point on P-256.

#[cfg(any(test, feature = "fuzzing"))]
use base64::{Engine as _, engine::general_purpose::STANDARD};
use p256::ecdsa::VerifyingKey;
#[cfg(any(test, feature = "fuzzing"))]
use p256::ecdsa::{Signature, signature::Verifier as _};
use warden_broker_proto::approver::DeviceKey;

/// The public key of an approver device, which is a point on P-256 and not the identity. Only
/// this type may be stored, or used to verify a decision: a [`DeviceKey`] from the wire may be
/// no point at all.
///
/// The broker verifies no decision yet, so `verifies` and `signature_in` are built only for the
/// tests below, which pin what they take, and for the fuzz target `approver_signature`. The change
/// that verifies a decision builds them always.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CheckedDeviceKey {
    wire: DeviceKey,
    point: VerifyingKey,
}

/// The bytes are no point on P-256.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the approver device's key is not a point on P-256")]
pub(crate) struct NotOnTheCurve;

impl TryFrom<DeviceKey> for CheckedDeviceKey {
    type Error = NotOnTheCurve;

    fn try_from(wire: DeviceKey) -> Result<Self, Self::Error> {
        // This solves the curve's equation for the two coordinates. The identity has none, so
        // no 65 bytes stand for it.
        let point = VerifyingKey::from_sec1_bytes(wire.sec1()).map_err(|_| NotOnTheCurve)?;
        Ok(Self { wire, point })
    }
}

impl CheckedDeviceKey {
    /// The key as it is stored and sent.
    pub(crate) const fn wire(&self) -> &DeviceKey {
        &self.wire
    }

    /// Whether `signature`, `r || s`, is this key's ECDSA signature of the SHA-256 of `message`.
    /// A high `s` is accepted, as a secure chip does not normalize it: a challenge serves once,
    /// and that is what prevents a replay.
    #[cfg(any(test, feature = "fuzzing"))]
    pub(crate) fn verifies(&self, message: &str, signature: &[u8; 64]) -> bool {
        Signature::from_slice(signature)
            .is_ok_and(|signature| self.point.verify(message.as_bytes(), &signature).is_ok())
    }
}

/// The 64 bytes that `text`, a signature as an approver device sends it, is in base64. There is
/// one text for them.
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) fn signature_in(text: &str) -> Option<[u8; 64]> {
    STANDARD.decode(text).ok()?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::Signature;
    use warden_broker_proto::approver::DeviceKey;

    use super::super::tests::{DECISION_SIGNATURE, SIGNER, documented};
    use super::{CheckedDeviceKey, NotOnTheCurve, signature_in};

    fn signer() -> CheckedDeviceKey {
        let wire: DeviceKey = SIGNER.parse().unwrap();
        CheckedDeviceKey::try_from(wire).unwrap()
    }

    fn documented_signature() -> [u8; 64] {
        signature_in(DECISION_SIGNATURE).unwrap()
    }

    #[test]
    fn a_signature_has_one_text() {
        let cut = DECISION_SIGNATURE.strip_suffix("==").unwrap();
        // The last character before the padding has bits that no byte takes.
        let loose = format!("{}x==", cut.strip_suffix('w').unwrap());
        let longer = format!("{DECISION_SIGNATURE}\n");
        for text in ["", cut, &loose, &longer, SIGNER] {
            assert!(signature_in(text).is_none(), "{text:?}");
        }
    }

    #[test]
    fn a_point_on_the_curve_is_taken_as_it_was_sent() {
        assert_eq!(signer().wire().to_string(), SIGNER);
    }

    #[test]
    fn what_is_no_point_on_the_curve_is_refused() {
        let good = *signer().wire().sec1();
        let mut other_y = good;
        other_y[64] ^= 1;
        let mut other_x = good;
        other_x[32] ^= 1;
        let mut zeros = [0; 65];
        zeros[0] = 0x04;
        let mut too_large = [0xff; 65];
        too_large[0] = 0x04;
        for bytes in [other_y, other_x, zeros, too_large] {
            // The length and the first byte are right, so the wire type takes it.
            let wire = DeviceKey::try_from(bytes.as_slice()).unwrap();
            assert_eq!(CheckedDeviceKey::try_from(wire), Err(NotOnTheCurve));
        }
    }

    #[test]
    fn a_wrong_first_byte_never_gets_as_far_as_the_curve() {
        for first in [0x00, 0x02, 0x03, 0x05, 0x06, 0x07] {
            let mut bytes = *signer().wire().sec1();
            bytes[0] = first;
            assert!(DeviceKey::try_from(bytes.as_slice()).is_err(), "{first}");
        }
    }

    #[test]
    fn a_signature_verifies_with_a_high_s_and_with_a_low_one() {
        let message = documented("warden-device-decision-v1");
        let given = Signature::from_slice(&documented_signature()).unwrap();
        let (r, s) = given.split_scalars();
        let other = Signature::from_scalars(r, -s).unwrap();
        let low = given.normalize_s();
        let high = if low == given { other } else { given };
        assert_eq!(high.normalize_s(), low);
        assert_ne!(high, low);
        for signature in [high, low] {
            let bytes: [u8; 64] = signature.to_bytes().into();
            assert!(signer().verifies(message, &bytes));
            let changed = message.replace("window: 15m", "window: 1h");
            assert!(!signer().verifies(&changed, &bytes));
        }
    }

    #[test]
    fn what_is_no_signature_does_not_verify() {
        let message = documented("warden-device-decision-v1");
        for bytes in [[0; 64], [0xff; 64]] {
            assert!(!signer().verifies(message, &bytes));
        }
    }
}
