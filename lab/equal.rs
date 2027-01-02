//! Lab only: the matcher of main (`redact_old`) and the one of the branch say the same.
#![allow(warnings, clippy::all)]
use super::{redact, redact_old};

const TOKENS: [&[u8]; 62] = [
    b"%", b"\\", b"&", b"+", b" ", b"#", b"&#", b"&#x", b"&#X", b";", b"x", b"X", b"u", b"U", b"\\u", b"\\u0",
    b"\\u00", b"0", b"00", b"1", b"2", b"3", b"9", b"a", b"A", b"f", b"F", b"g", b"G", b"/", b"\"", b"'", b"<",
    b">", b"~", b"!", b"2f", b"2F", b"26", b"25", b"5c", b"5C", b"20", b"7e", b"7f", b"1f", b"32", b"38", b"126",
    b"127", b"031", b"0000038", b"00000038", b"amp;", b"quot;", b"lt;", b"gt;", b"apos;", b"Amp;", b"\xff", b"\0",
    b"s",
];

fn same(rest: &[u8]) {
    let new = redact::spelled(rest);
    for b in 0..=255_u8 {
        let mut old: Vec<usize> = redact_old::spellings(b, rest).into_iter().flatten().collect();
        let mut now: Vec<usize> = new.into_iter().flatten().filter(|s| s.0 == b).map(|s| s.1).collect();
        for lens in [&mut old, &mut now] {
            lens.sort_unstable();
            lens.dedup();
        }
        assert_eq!(old, now, "{b} {rest:?}");
    }
}

#[test]
fn every_start_spells_the_same_bytes() {
    same(b"");
    for a in TOKENS {
        same(a);
        for b in TOKENS {
            same(&[a, b].concat());
            for c in TOKENS {
                same(&[a, b, c].concat());
            }
        }
    }
    for a in 0..=255_u8 {
        for b in 0..=255_u8 {
            for pre in [&b"%"[..], b"\\u00", b"&#x", b"&#", b"\\", b""] {
                same(&[pre, &[a, b], b";"].concat());
            }
        }
    }
    for n in 0..3000_u32 {
        for width in 1..=9 {
            same(format!("&#{n:0width$};").as_bytes());
            same(format!("&#x{n:0width$x};").as_bytes());
            same(format!("&#X{n:0width$X};").as_bytes());
            same(format!("&#x{n:0width$X}").as_bytes());
        }
    }
    for n in [9_999_999_u32, 0xFFF_FFFF, 16_777_215, 268_435_455, 4_294_967] {
        same(format!("&#{n};").as_bytes());
        same(format!("&#x{n:x};").as_bytes());
    }
}

#[test]
fn whole_answers_are_redacted_the_same() {
    let mut state = 36_u64;
    let mut next = |below: usize| {
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        usize::try_from((z ^ (z >> 31)) % below as u64).unwrap()
    };
    let mut hits = 0;
    for secret in ["s3cr3t/t0ken+with=odd&chars ~<>?~~>?>", "abc\"def\\ghij12'<&>/ x", "%25%2525%%&&amp;\\\\\\u0025", "aaaaaaaaaaaa", "+ + + + + + "] {
        let header = format!("Bearer {secret}");
        let (old, new) = (redact_old::Needles::new(secret, &header), redact::Needles::new(secret, &header));
        for _ in 0..12_000 {
            let mut data = Vec::new();
            for _ in 0..next(5) {
                if next(3) > 0 {
                    data.extend_from_slice(TOKENS[next(TOKENS.len())]);
                    continue;
                }
                let whole = if next(2) == 0 { secret } else { &header };
                let end = if next(3) == 0 { next(whole.len()) + 1 } else { whole.len() };
                let wide = next(6) == 0;
                for &b in &whole.as_bytes()[..end] {
                    let piece = match next(8) {
                        0 => format!("%{b:02x}"),
                        1 => format!("%{b:02X}"),
                        2 => format!("\\u00{b:02x}"),
                        3 => format!("&#{b};"),
                        4 => format!("&#x{b:X};"),
                        5 if b == b' ' => "+".to_owned(),
                        5 if b == b'&' => "&amp;".to_owned(),
                        5 if b == b'/' => "\\/".to_owned(),
                        5 if b == b'"' => "\\\"".to_owned(),
                        5 if b == b'\\' => "\\\\".to_owned(),
                        _ => char::from(b).to_string(),
                    };
                    for b in piece.bytes() {
                        data.push(b);
                        if wide {
                            data.push(0);
                        }
                    }
                }
            }
            let (was, now) = (redact_old::redact(&data, &old), redact::redact(&data, &new));
            assert_eq!(was, now, "{data:?}");
            hits += usize::from(was.1 > 0);
            assert_eq!(redact_old::redact_name(&data, &old), redact::redact_name(&data, &new), "{data:?}");
        }
    }
    println!("{hits} of 60000 answers held a secret");
    assert!(hits > 20_000);
}
