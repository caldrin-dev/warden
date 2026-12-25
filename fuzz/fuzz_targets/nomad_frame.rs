//! Accepted frames have a stable spelling. Without interactive permission
//! the only input is heartbeat or EOF.
#![no_main]
use libfuzzer_sys::fuzz_target;
use warden_broker::signed::fuzzing::nomad_frame;

fuzz_target!(|data: &[u8]| {
    for kind in 0..=4 {
        if let Some(frame) = nomad_frame(kind, data) {
            assert_eq!(nomad_frame(kind, &frame).as_ref(), Some(&frame));
            if kind == 0 {
                assert!(frame == b"{}" || frame == br#"{"stdin":{"close":true}}"#);
            }
            if kind == 4 {
                let log: serde_json::Value = serde_json::from_slice(&frame).unwrap();
                assert!(
                    log.as_object()
                        .unwrap()
                        .keys()
                        .all(|k| matches!(k.as_str(), "Data" | "Offset"))
                );
            }
        }
    }
});
