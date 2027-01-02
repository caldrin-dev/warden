use super::{
    HeaderName, HeaderValue, Method, PathAndQuery, Request, Transport, details, is_longer_escaped,
};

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

#[test]
fn every_byte_of_a_call_is_shown_as_it_is_escaped() {
    let all: Vec<u8> = (0..=u8::MAX).chain(*b"text after it").collect();
    let value = HeaderValue::from_bytes(b"a\\\"'\t\xff b").unwrap();
    let name = HeaderName::from_static("accept");
    let shown = details(
        Request {
            transport: Transport::Http,
            method: &Method::PUT,
            host: None,
            path_and_query: &PathAndQuery::from_static("/"),
            headers: &[(&name, &value)],
            body: &all,
        },
        None,
    );
    let escaped = |bytes: &[u8]| -> String { bytes.escape_ascii().map(char::from).collect() };
    let expected = format!(
        "accept: {}\nBody: {}",
        escaped(value.as_bytes()),
        escaped(&all)
    );
    assert_eq!(*shown, expected);
}
