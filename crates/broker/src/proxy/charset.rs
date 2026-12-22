//! The charsets a proxied call may name. Redaction finds the secret in text whose
//! ASCII characters are ASCII bytes, and in UTF-16 and UTF-32. A request may ask
//! only for UTF-8, and an answer that declares a charset outside those is refused.

use http::HeaderMap;
use http::header::CONTENT_TYPE;

/// What a request may name, lower case: UTF-8, its common misspelling, and the
/// ASCII subset of it.
const REQUESTED: [&str; 3] = ["utf-8", "utf8", "us-ascii"];

/// What an answer may declare, lower case and without punctuation: charsets that
/// write ASCII characters as their ASCII bytes, and UTF-16 and UTF-32 with their
/// older names. `iso-8859-*` and `windows-125*` are matched by [`is_numbered`].
/// Everything else is refused, known (UTF-7, EBCDIC, the escape-sequence
/// charsets) or not.
const REDACTABLE: [&str; 41] = [
    // Declares nothing.
    "",
    "binary",
    "utf8",
    "usascii",
    "ascii",
    "latin1",
    "iso88598i",
    "windows874",
    "tis620",
    "koi8r",
    "koi8u",
    "macintosh",
    "ibm437",
    "cp437",
    "ibm850",
    "cp850",
    "ibm866",
    "cp866",
    "gb2312",
    "gbk",
    "gb18030",
    "big5",
    "big5hkscs",
    "euckr",
    "ksc56011987",
    "eucjp",
    "shiftjis",
    "sjis",
    "xsjis",
    "windows31j",
    "utf16",
    "utf16le",
    "utf16be",
    "utf32",
    "utf32le",
    "utf32be",
    "ucs2",
    "ucs4",
    "iso10646ucs2",
    "iso10646ucs4",
    "unicode",
];

/// The label of each `charset` parameter of a media type header's value, or
/// `None` for a part that mentions a charset in any other form (`charset*=`, no
/// value, inside another parameter). Splitting inside a quoted string only makes
/// this stricter.
fn labels(value: &str) -> impl Iterator<Item = Option<&str>> {
    value
        .split([',', ';'])
        .filter(|part| part.to_ascii_lowercase().contains("charset"))
        .map(|part| {
            let (name, label) = part.split_once('=')?;
            // The last word: some servers write `text/html charset=utf-8`.
            let name = name.split_ascii_whitespace().next_back()?;
            name.eq_ignore_ascii_case("charset")
                .then(|| label.trim().trim_matches('"'))
        })
}

/// Whether an `Accept` or `Content-Type` value of a request names no charset but
/// UTF-8. Servers answer in the charset `Accept` asks for, and some in the one the
/// request came in.
pub(super) fn names_only_utf8(value: &str) -> bool {
    labels(value).all(|label| {
        label.is_some_and(|label| REQUESTED.iter().any(|ok| label.eq_ignore_ascii_case(ok)))
    })
}

/// Whether redaction can read text in every charset the answer's `Content-Type`
/// declares. An answer that declares none is read as each of them.
pub(super) fn is_redactable(headers: &HeaderMap) -> bool {
    headers.get_all(CONTENT_TYPE).iter().all(|value| {
        labels(&String::from_utf8_lossy(value.as_bytes())).all(|label| {
            label.is_some_and(|label| {
                let key: String = label
                    .chars()
                    .filter(|c| !matches!(c, '-' | '_' | ':' | '\''))
                    .map(|c| c.to_ascii_lowercase())
                    .collect();
                REDACTABLE.contains(&key.as_str()) || is_numbered(&key)
            })
        })
    })
}

/// Whether `key` is an ISO 8859 part or a Windows 125x code page.
fn is_numbered(key: &str) -> bool {
    let number = |prefix: &str| key.strip_prefix(prefix)?.parse::<u8>().ok();
    number("iso8859").is_some_and(|part| (1..=16).contains(&part))
        || number("windows125")
            .or_else(|| number("cp125"))
            .is_some_and(|page| page <= 8)
}
