//! The packet directions are disjoint. A GraphQL write is always one
//! classified mutation and can never be bundled with a second write.
#![no_main]
use libfuzzer_sys::fuzz_target;
use warden_broker::delegate::transport_for_fuzzing;

fuzz_target!(|data: &[u8]| {
    let (fetch, branch, graph) = transport_for_fuzzing(data);
    if let Some(name) = branch {
        assert!(!fetch);
        assert!(!name.contains(".."));
        assert!(!name.starts_with('/'));
        assert!(!name.ends_with('/'));
        assert!(!name.eq_ignore_ascii_case("main"));
        assert!(data.windows(11).any(|b| b == b"refs/heads/"));
    }
    if let Some(right) = graph {
        assert!(!fetch && branch.is_none());
        assert!(right.matches(":write").count() <= 1);
        assert!(
            right
                .split(',')
                .all(|p| p.ends_with(":read") || p.ends_with(":write"))
        );
    }
});
