//! Text in UTF-16 and UTF-32, for redaction.

use zeroize::Zeroizing;

use super::Region;

/// What a view holds for a unit that is not an ASCII character. No UTF-8 text
/// has this byte.
pub(super) const NOT_ASCII: u8 = 0xFF;

/// The encodings as (bytes per unit, index of the low byte in a unit):
/// UTF-16LE, UTF-16BE, UTF-32LE and UTF-32BE.
const LAYOUTS: [(usize, usize); 4] = [(2, 0), (2, 1), (4, 0), (4, 3)];

/// `value` in UTF-16LE, UTF-16BE, UTF-32LE and UTF-32BE, without a byte order
/// mark. Each buffer is sized before the first byte is written.
pub(super) fn forms(value: &str) -> [Zeroizing<Vec<u8>>; 4] {
    let utf16 = |bytes: fn(u16) -> [u8; 2]| {
        let mut out = Zeroizing::new(Vec::with_capacity(value.encode_utf16().count() * 2));
        out.extend(value.encode_utf16().flat_map(bytes));
        out
    };
    let utf32 = |bytes: fn(u32) -> [u8; 4]| {
        let mut out = Zeroizing::new(Vec::with_capacity(value.chars().count() * 4));
        out.extend(value.chars().map(u32::from).flat_map(bytes));
        out
    };
    [
        utf16(u16::to_le_bytes),
        utf16(u16::to_be_bytes),
        utf32(u32::to_le_bytes),
        utf32(u32::to_be_bytes),
    ]
}

/// Data read as text in one wide encoding from one offset.
pub(super) struct View {
    /// One byte per unit: the ASCII character it holds, or [`NOT_ASCII`].
    pub(super) text: Vec<u8>,
    offset: usize,
    width: usize,
}

impl View {
    fn new(data: &[u8], (width, low): (usize, usize), offset: usize) -> Self {
        let ascii = |unit: &[u8]| {
            unit.iter()
                .enumerate()
                .try_fold(NOT_ASCII, |found, (at, &byte)| match byte {
                    byte if at == low => byte.is_ascii().then_some(byte),
                    0 => Some(found),
                    _ => None,
                })
                .unwrap_or(NOT_ASCII)
        };
        Self {
            text: data
                .get(offset..)
                .unwrap_or_default()
                .chunks_exact(width)
                .map(ascii)
                .collect(),
            offset,
            width,
        }
    }

    /// The bytes of the data that a region of [`Self::text`] stands for.
    pub(super) const fn in_data(&self, (start, end): Region) -> Region {
        (
            self.offset + start * self.width,
            self.offset + end * self.width,
        )
    }
}

/// `data` read in each wide encoding, from each offset a unit can start at.
/// Made one at a time.
pub(super) fn views(data: &[u8]) -> impl Iterator<Item = View> {
    LAYOUTS
        .into_iter()
        .flat_map(move |layout| (0..layout.0).map(move |offset| View::new(data, layout, offset)))
}

#[cfg(test)]
#[expect(
    clippy::indexing_slicing,
    reason = "a test that reads past the end must fail"
)]
mod tests {
    use base64::Engine as _;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};

    use crate::proxy::redact::{MARKER, Needles, redact};

    const SECRET: &str = "s3cr3t/t0ken&with\"odd<chars";

    /// `text` in UTF-16LE, UTF-16BE, UTF-32LE and UTF-32BE.
    fn encodings(text: &str) -> [Vec<u8>; 4] {
        let units: Vec<u16> = text.encode_utf16().collect();
        let scalars: Vec<u32> = text.chars().map(u32::from).collect();
        [
            units.iter().flat_map(|u| u.to_le_bytes()).collect(),
            units.iter().flat_map(|u| u.to_be_bytes()).collect(),
            scalars.iter().flat_map(|c| c.to_le_bytes()).collect(),
            scalars.iter().flat_map(|c| c.to_be_bytes()).collect(),
        ]
    }

    /// `data` without its NUL bytes, which is how ASCII text reads in any of
    /// these encodings, at any alignment.
    fn squeezed(data: &[u8]) -> String {
        let bytes: Vec<u8> = data.iter().copied().filter(|&b| b != 0).collect();
        String::from_utf8_lossy(&bytes).into_owned()
    }

    #[test]
    fn escaped_and_base64_echoes_are_redacted_in_wide_charsets() {
        let header = format!("Bearer {SECRET}");
        let needles = Needles::new(SECRET, &header);
        let echoes = [
            SECRET.to_owned(),
            SECRET.replace('/', "\\/").replace('"', "\\\""),
            SECRET.replace('&', "\\u0026").replace('<', "\\u003C"),
            SECRET.replace('/', "%2F").replace('&', "%26"),
            SECRET.replace('&', "&amp;").replace('"', "&#34;"),
            STANDARD.encode(SECRET),
            URL_SAFE_NO_PAD.encode(&header),
            STANDARD.encode(format!("user:{SECRET}:x")),
        ];
        for echo in &echoes {
            let text = format!("{{\"\u{e9}cho\": \"{echo}\", \"n\": 1}}");
            for wide in encodings(&text) {
                // At any offset: the body may start with a mark or other bytes.
                for lead in 0..4 {
                    let body = [&b"\xFF\xFE\xFF\xFE"[..lead], &wide].concat();
                    let (out, count) = redact(&body, &needles);
                    assert_eq!(count, 1, "{echo} at {lead}");
                    let left = squeezed(&out);
                    assert!(left.contains("[REDACTED]"), "{left}");
                    assert!(!left.contains("s3cr3t"), "{left}");
                    assert!(!left.contains(echo.as_str()), "{left}");
                }
            }
        }
    }

    /// U+00FF starts with the byte 0xFF in little endian.
    #[test]
    fn wide_echo_that_starts_with_byte_ff_is_redacted() {
        let secret = "\u{ff}s3cr3t-token";
        let needles = Needles::new(secret, &format!("Bearer {secret}"));
        for wide in encodings(secret) {
            assert_eq!(redact(&wide, &needles), (MARKER.to_vec(), 1), "{wide:?}");
        }
    }

    #[test]
    fn binary_and_other_wide_text_is_left_alone() {
        let needles = Needles::new(SECRET, &format!("Bearer {SECRET}"));
        let binary: Vec<u8> = (0..4096_u32)
            .flat_map(|n| (n.wrapping_mul(2_654_435_761) >> 7).to_le_bytes())
            .collect();
        assert_eq!(redact(&binary, &needles), (binary.clone(), 0));
        for wide in encodings("nothing s3cr3t in here, \u{e9}\u{1F511}") {
            assert_eq!(redact(&wide, &needles), (wide.clone(), 0));
        }
        assert_eq!(redact(&[0; 64], &needles), (vec![0; 64], 0));
    }

    /// Wide and narrow echoes in one body: both go, and what is between stays.
    #[test]
    fn wide_and_narrow_echoes_mix() {
        let needles = Needles::new(SECRET, &format!("Bearer {SECRET}"));
        let [little, ..] = encodings(&SECRET.replace('/', "\\/"));
        let body = [SECRET.as_bytes(), b" and ", &little, b" end"].concat();
        let (out, count) = redact(&body, &needles);
        assert_eq!(count, 2);
        assert_eq!(out, [MARKER, b" and ", MARKER, b" end"].concat());
    }
}
