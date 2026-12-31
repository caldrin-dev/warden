//! Extra response metadata for the R2 S3 adapter. Old launchers reject unfamiliar
//! response fields, so only return these to launchers that request them on use.
pub const OPT_IN: &str = "x-warden-r2-metadata";

/// Only HEAD can carry a declared length independent of the delivered payload.
/// The HTTP server sets the framing length itself on every other response.
#[must_use]
pub fn field(method: &str, status: u16) -> Option<&'static str> {
    match (method, status) {
        ("HEAD", 200 | 206) => Some("content-length"),
        ("GET", 206 | 416) => Some("content-range"),
        _ => None,
    }
}

fn decimal(value: &str) -> Option<u64> {
    if !value.as_bytes().iter().all(u8::is_ascii_digit) {
        return None;
    }
    value.parse().ok()
}

/// Check the value of the field for this response before exposing it to a tool.
/// For a satisfied range, all positions are inclusive and the declared range
/// must describe exactly the bytes returned by the broker.
#[must_use]
pub fn valid(method: &str, status: u16, value: &str, body_len: usize) -> bool {
    match field(method, status) {
        Some("content-length") => body_len == 0 && decimal(value).is_some(),
        Some("content-range") => range(value, status, body_len).is_some(),
        _ => false,
    }
}

fn range(value: &str, status: u16, body_len: usize) -> Option<()> {
    let (unit, range) = value.split_once(' ')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let (span, total) = range.split_once('/')?;
    if status == 416 {
        return (span == "*" && decimal(total).is_some()).then_some(());
    }
    let (first, last) = span.split_once('-')?;
    let last = decimal(last)?;
    if total != "*" && last >= decimal(total)? {
        return None;
    }
    let length = last.checked_sub(decimal(first)?)?.checked_add(1)?;
    (usize::try_from(length).ok()? == body_len).then_some(())
}
