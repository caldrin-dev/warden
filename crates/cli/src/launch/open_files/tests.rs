use rustix::process::{Resource, getrlimit};

use super::{OWN, SoftLimit, lower};

#[test]
fn only_a_limit_above_the_launchers_is_lowered() {
    for (limit, kept) in [
        (Some(0), 0),
        (Some(256), 256),
        (Some(OWN - 1), OWN - 1),
        (Some(OWN), OWN),
        (Some(OWN + 1), OWN),
        (Some(1_048_576), OWN),
        (None, OWN),
    ] {
        assert_eq!(SoftLimit(limit).lowered(), SoftLimit(Some(kept)));
    }
}

#[test]
fn a_limit_is_read_as_it_was_written() {
    for (limit, text) in [
        (Some(256), "256"),
        (Some(u64::MAX), "18446744073709551615"),
        (None, "unlimited"),
    ] {
        let limit = SoftLimit(limit);
        assert_eq!(limit.to_string(), text);
        assert_eq!(text.parse(), Ok(limit));
    }
    for text in [
        "",
        "-1",
        "256 ",
        "0x100",
        "Unlimited",
        "18446744073709551616",
    ] {
        assert!(text.parse::<SoftLimit>().is_err(), "{text:?}");
    }
}

// The limit is that of the whole process, which nextest gives to each test.
#[test]
fn every_launch_of_a_process_gets_the_limit_it_was_started_with() {
    let hard = getrlimit(Resource::Nofile).maximum;
    let original = SoftLimit(Some(OWN + 1));
    original.apply().unwrap();
    for _ in 0..2 {
        assert_eq!(lower().unwrap(), original);
        assert_eq!(SoftLimit::current(), SoftLimit(Some(OWN)));
        assert_eq!(getrlimit(Resource::Nofile).maximum, hard);
    }
    original.apply().unwrap();
    assert_eq!(SoftLimit::current(), original);
    assert_eq!(getrlimit(Resource::Nofile).maximum, hard);
}
