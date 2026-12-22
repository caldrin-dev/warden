//! The charsets a proxied call may name. Redaction finds the secret in text whose
//! ASCII characters are ASCII bytes, and in UTF-16 and UTF-32. A request may ask
//! only for UTF-8, and an answer that declares a charset outside those is refused.

use http::HeaderMap;
use http::header::CONTENT_TYPE;

/// What a request may name, lower case: UTF-8, its common misspelling, and the
/// ASCII subset of it.
const REQUESTED: [&str; 3] = ["utf-8", "utf8", "us-ascii"];

/// What an answer may declare, lower case and without punctuation: charsets that
/// write ASCII characters as their ASCII bytes and in no other way, and UTF-16 and
/// UTF-32 with their older names. `iso-8859-*` and `windows-125*` are matched by
/// [`is_numbered`]. Everything else is refused, known (UTF-7, EBCDIC, HZ and
/// ISO-2022, which switch meaning with escape sequences) or not.
///
/// In the East Asian ones a character of two or more bytes always starts with a
/// byte of 0x80 or more, but in some (GBK, GB 18030, Big5, Shift JIS, code page
/// 949) a later byte can be in the ASCII range. That hides nothing: the secret's
/// own characters are still its ASCII bytes, one after the other. At worst, bytes
/// that only look like the secret are redacted. Their full-width letters are other
/// characters, as they are in UTF-8.
const REDACTABLE: &[&str] = &[
    // Declares nothing: what some servers write for a charset they do not know.
    "none",
    "null",
    "undefined",
    "binary",
    // UTF-8, with its MySQL, Python and first registered names.
    "utf8",
    "utf8mb4",
    "utf8sig",
    "unicode11utf8",
    // ASCII.
    "usascii",
    "ascii",
    "ansix341968",
    "iso646us",
    // One byte per character.
    "latin1",
    "l1",
    "cp819",
    "latin2",
    "iso88598i",
    "windows874",
    "tis620",
    "koi8r",
    "koi8u",
    "macintosh",
    "macroman",
    "xmacroman",
    "ibm437",
    "cp437",
    "ibm850",
    "cp850",
    "ibm852",
    "cp852",
    "cp858",
    "ibm866",
    "cp866",
    // Chinese.
    "gb2312",
    "gbk",
    "xgbk",
    "cp936",
    "windows936",
    "gb18030",
    "big5",
    "big5hkscs",
    "euctw",
    // Korean.
    "euckr",
    "ksc56011987",
    "cp949",
    "ms949",
    "windows949",
    // Japanese.
    "eucjp",
    "xeucjp",
    "shiftjis",
    "sjis",
    "xsjis",
    "windows31j",
    "cp932",
    "ms932",
    // Read by the wide views.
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

const CHARSET: &str = "charset";

/// Whether an `Accept` or `Content-Type` value of a request names no charset but
/// UTF-8. Servers answer in the charset `Accept` asks for, and some in the one the
/// request came in. A part that mentions a charset in any other form (`charset*=`,
/// no value, inside another parameter) is refused. Splitting inside a quoted string
/// only makes this stricter.
pub(super) fn names_only_utf8(value: &str) -> bool {
    value
        .split([',', ';'])
        .filter(|part| part.to_ascii_lowercase().contains(CHARSET))
        .all(|part| {
            part.split_once('=').is_some_and(|(name, label)| {
                let label = label.trim().trim_matches('"');
                // The last word: some clients write `text/html charset=utf-8`.
                name.split_ascii_whitespace()
                    .next_back()
                    .is_some_and(|name| name.eq_ignore_ascii_case(CHARSET))
                    && REQUESTED.iter().any(|ok| label.eq_ignore_ascii_case(ok))
            })
        })
}

/// Whether redaction can read text in every charset the answer's `Content-Type`
/// declares. An answer that declares none is read as each of them. The upstream has
/// already acted on the call by now, so a value that only looks odd is not refused.
pub(super) fn is_redactable(headers: &HeaderMap) -> bool {
    headers.get_all(CONTENT_TYPE).iter().all(|value| {
        String::from_utf8_lossy(value.as_bytes())
            .to_ascii_lowercase()
            .split([',', ';'])
            .all(declares_only_redactable)
    })
}

/// [`is_redactable`] for one parameter, in lower case. `charset` declares one where
/// it is a whole name followed by `=`, wherever it stands: some servers write
/// `text/html charset=utf-8`. The extended form `charset*=` and the misspelt
/// `charset:` are refused. A longer name (`x-charset`), a value that holds the word
/// (`boundary="charset_x"`) and `charset` alone declare nothing.
fn declares_only_redactable(parameter: &str) -> bool {
    parameter.match_indices(CHARSET).all(|(at, _)| {
        let in_longer_name = parameter[..at]
            .ends_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'));
        let after = parameter[at + CHARSET.len()..].trim_start();
        match after.strip_prefix('=') {
            _ if in_longer_name => true,
            Some(label) => is_redactable_label(label),
            None => !after.starts_with(['*', ':']),
        }
    })
}

/// Whether `label`, in lower case, is empty or names a charset redaction can read.
/// Names are compared without punctuation, which servers write in many ways.
fn is_redactable_label(label: &str) -> bool {
    let label = label.trim_matches(|c: char| c.is_whitespace() || matches!(c, '"' | '\''));
    let key = label.replace(|c: char| c.is_ascii_punctuation(), "");
    label.is_empty() || REDACTABLE.contains(&key.as_str()) || is_numbered(&key)
}

/// Whether `key` is an ISO 8859 part, with or without the year of the standard, or a
/// Windows 125x code page.
fn is_numbered(key: &str) -> bool {
    (1..=16).any(|part| {
        key.strip_prefix(&format!("iso8859{part}"))
            .is_some_and(|year| matches!(year, "" | "1987" | "1988" | "1989"))
    }) || key
        .strip_prefix("windows125")
        .or_else(|| key.strip_prefix("cp125"))
        .is_some_and(|page| matches!(page.as_bytes(), [b'0'..=b'8']))
}

#[cfg(test)]
mod tests {
    use http::header::CONTENT_TYPE;
    use http::{HeaderMap, HeaderValue};

    use super::is_redactable;

    fn passes(content_type: &str) -> bool {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_str(content_type).unwrap());
        is_redactable(&headers)
    }

    #[test]
    fn answers_in_charsets_that_keep_ascii_bytes_pass() {
        for name in [
            "utf-8",
            "\"UTF_8\"",
            "'utf8'",
            "\\\"utf-8\\\"",
            "utf8mb4",
            "utf-8-sig",
            "unicode-1-1-utf-8",
            "ANSI_X3.4-1968",
            "iso646-us",
            "ISO_8859-1:1987",
            "ISO_8859-9:1989",
            "iso-8859-16",
            "l1",
            "latin-1",
            "latin2",
            "cp819",
            "cp1250",
            "windows-1258",
            "cp852",
            "ibm852",
            "cp858",
            "macroman",
            "x-mac-roman",
            "cp936",
            "windows-936",
            "x-gbk",
            "cp932",
            "ms932",
            "cp949",
            "windows-949",
            "ms949",
            "x-euc-jp",
            "euc-tw",
            "utf-16le",
        ] {
            assert!(passes(&format!("text/plain; charset={name}")), "{name}");
        }
    }

    #[test]
    fn answers_in_other_charsets_are_refused() {
        for name in [
            "utf-7",
            "unicode-1-1-utf-7",
            "ibm037",
            "cp037",
            "cp500",
            "cp1047",
            "hz-gb-2312",
            "iso-2022-jp",
            "iso-2022-kr",
            "iso-2022-cn-ext",
            "iso-8859-17",
            "iso-8859-1:2087",
            "windows-1259",
            "windows-12508",
            "x-made-up",
            "utf-8 boundary=x",
            "*",
        ] {
            assert!(!passes(&format!("text/plain; charset={name}")), "{name}");
        }
        for value in [
            "text/plain; charset*=us-ascii''ibm037",
            "text/plain; charset*0=ibm; charset*1=037",
            "text/plain; charset: utf-7",
            "text/plain; charset = utf-7",
            "text/plain charset=utf-7",
            "text/plain; format=flowed charset=utf-7",
            "text/plain; charset=utf-8; charset=utf-7",
            "text/plain; x-charset=utf-8; charset=utf-7",
        ] {
            assert!(!passes(value), "{value}");
        }
    }

    #[test]
    fn answers_that_declare_no_charset_pass() {
        for value in [
            "text/plain",
            "text/plain; charset",
            "text/plain; charset=",
            "text/plain; charset=\"\"",
            "text/plain; charset=none",
            "text/plain; charset=NULL",
            "text/plain; charset=\"undefined\"",
            "multipart/mixed; boundary=\"charset_x\"",
            "text/plain; x-charset=utf-7",
        ] {
            assert!(passes(value), "{value}");
        }
    }
}
