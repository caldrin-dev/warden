use super::is_longer_escaped;

#[test]
fn a_body_is_measured_as_it_is_escaped() {
    // One byte each, two, and four.
    for body in [&b"plain"[..], b"\n\"\\\t", b"\x00\xff\x7f", b"a\n\xff", b""] {
        let length = body.escape_ascii().count();
        for limit in 0..length {
            assert!(is_longer_escaped(body, limit), "{body:?} in {limit}");
        }
        for limit in [length, length + 1] {
            assert!(!is_longer_escaped(body, limit), "{body:?} in {limit}");
        }
    }
}
