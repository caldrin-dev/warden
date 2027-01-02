use super::holds;

#[test]
fn a_token_is_found_in_any_case_wherever_it_stands() {
    let token = b"Ab-1c";
    for text in [
        &b"Ab-1c"[..],
        b"aB-1C",
        b"xxAB-1Cxx",
        // A start of it right before it.
        b"ab-ab-1c",
        b"aaaab-1c",
    ] {
        assert!(holds(text, token), "{text:?}");
    }
    for text in [&b""[..], b"ab-1", b"xxab-1", b"ab_1c", b"b-1ca", b"ab-1 c"] {
        assert!(!holds(text, token), "{text:?}");
    }
    assert!(holds(b"x9y", b"9"));
    assert!(holds(b"", b""));
}
