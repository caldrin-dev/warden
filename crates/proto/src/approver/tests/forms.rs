//! What the values of a message can be: nothing that ends a line, and one form for each.

use super::*;
use crate::signing::parse_timestamp;

/// `message` is `first` and one line for each of `names`, in that order, each with one value.
fn has_only_the_lines(message: &str, first: &str, names: &str) {
    let body = message.strip_suffix('\n').unwrap();
    let mut lines = body.split('\n');
    assert_eq!(lines.next(), Some(first));
    let mut found = Vec::new();
    for line in lines {
        let (name, value) = line.split_once(": ").unwrap();
        assert!(!value.is_empty() && !value.contains(": "), "{line:?}");
        assert_eq!(value, value.trim(), "{line:?}");
        found.push(name);
    }
    assert_eq!(found.join(" "), names);
}

/// Of what a message holds, only these three types are made from text, and each refuses what
/// could end a line or start another. The rest are bytes written as hex, times, windows and
/// words of this module.
#[test]
fn no_text_in_a_message_can_hold_a_line_end_or_a_separator() {
    for forged in ["\n", "\r", ": ", " ", "\naccess: x", "\u{2028}"] {
        for text in [AUDIENCE, DEVICE, FINGERPRINT] {
            for place in [0, 4, text.len()] {
                let (before, after) = text.split_at(place);
                let rest: String = after.chars().skip(forged.len()).collect();
                // Longer than it was, and as long.
                for text in [
                    format!("{before}{forged}{after}"),
                    format!("{before}{forged}{rest}"),
                ] {
                    assert!(Audience::try_from(text.clone()).is_err(), "{text:?}");
                    assert!(Id::try_from(text.clone()).is_err(), "{text:?}");
                    assert!(Fingerprint::try_from(text.clone()).is_err(), "{text:?}");
                }
            }
        }
    }
}

#[test]
fn every_message_has_only_its_own_lines() {
    let (audience, device, request) = (audience(), id(DEVICE), id(REQUEST));
    let fingerprint = fingerprint();
    let longest = DecidedWindow::For(Window::MAX);
    // The bytes of a line end, a colon and a space are hex like any others.
    for bytes in [[b'\n'; 32], [b':'; 32], [b' '; 32], [0xff; 32]] {
        for time in [at(0), at(i64::MAX)] {
            let statement = Statement {
                audience: &audience,
                request: &request,
                fingerprint: &fingerprint,
                destination: bytes,
                windows: &windows(&[M15, longest, DecidedWindow::None]),
                scopes: &once(),
                display_sha256: bytes,
                expires_at: time,
            };
            has_only_the_lines(
                &statement.message(),
                "warden-device-display-v1",
                "audience request fingerprint destination windows scopes display expires-at",
            );
            let decision = Decision {
                audience: &audience,
                device: &device,
                request: &request,
                fingerprint: &fingerprint,
                destination: bytes,
                window: longest,
                scope: DecisionScope::Once,
                display_sha256: bytes,
                challenge: bytes,
                signed_at: time,
            };
            has_only_the_lines(
                &decision.message(),
                "warden-device-decision-v1",
                "audience device decision request fingerprint destination window scope display \
                 challenge signed-at",
            );
            let outcome = Outcome {
                audience: &audience,
                device: &device,
                request: &request,
                challenge: bytes,
                outcome: OutcomeKind::Approved,
                scope: DecisionScope::Once,
                rule: Some(&request),
                until: Some(time),
                at: time,
            };
            has_only_the_lines(
                &outcome.message(),
                "warden-device-outcome-v1",
                "audience device request challenge outcome scope rule until at",
            );
            let enrolled = Enrolled {
                audience: &audience,
                device: &device,
                key_sha256: bytes,
                at: time,
            };
            has_only_the_lines(
                &enrolled.message(),
                "warden-device-enrolled-v1",
                "audience device key at",
            );
        }
    }
}

/// The rule of `Warden-Timestamp`.
#[test]
fn a_time_is_plain_decimal_and_never_negative() {
    for seconds in [0, 1, 1_800_000_000, i64::MAX] {
        let written = at(seconds).to_string();
        assert_eq!(written, seconds.to_string());
        assert_eq!(parse_timestamp(&written).unwrap(), seconds);
    }
    for seconds in [-1, i64::MIN] {
        assert!(UnixSeconds::try_from(seconds).is_err(), "{seconds}");
    }
}

#[test]
fn choices_are_in_order_and_neither_empty_nor_repeated() {
    let day = DecidedWindow::For("24h".parse().unwrap());
    let unordered = [DecidedWindow::None, day, H1, M15];
    assert_eq!(windows(&unordered).to_string(), "15m,1h,1d,none");
    assert_eq!(once().to_string(), "once");
    // One window has one spelling.
    let same = DecidedWindow::For("60m".parse().unwrap());
    for refused in [
        vec![],
        vec![M15, M15],
        vec![H1, M15, same],
        vec![DecidedWindow::None, DecidedWindow::None],
    ] {
        assert!(Choices::try_from(refused.clone()).is_err(), "{refused:?}");
    }
    assert!(Choices::<DecisionScope>::try_from(vec![]).is_err());
    assert!(Choices::try_from(vec![DecisionScope::Once; 2]).is_err());
}
