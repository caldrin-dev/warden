//! A configuration file as git reads and changes it.

use std::ops::Range;

/// What a part of a file is, as git splits it.
#[derive(Debug, PartialEq, Eq)]
enum Kind {
    /// With its name as keys have it, such as `gpg.ssh`.
    Section(Vec<u8>),
    Entry(Entry),
    Space,
    Comment,
}

/// A key as git prints it, and its value, `None` without a `=`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Entry {
    pub(super) key: Vec<u8>,
    pub(super) value: Option<Vec<u8>>,
}

#[derive(Debug)]
struct Part {
    kind: Kind,
    at: Range<usize>,
}

/// Git refuses the whole file.
#[derive(Debug)]
pub(super) struct Malformed;

struct Reader<'a> {
    text: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    /// The next byte; a file ends as a line does.
    fn next(&mut self) -> u8 {
        let byte = self.text.get(self.at).copied().unwrap_or(b'\n');
        self.at += 1;
        byte
    }

    /// The name of the section whose `[` was read.
    fn section(&mut self) -> Result<Vec<u8>, Malformed> {
        let mut name = Vec::new();
        loop {
            match self.next() {
                b']' => return Ok(name),
                b' ' | b'\t' => break,
                byte if byte.is_ascii_alphanumeric() || b"-.".contains(&byte) => {
                    name.push(byte.to_ascii_lowercase());
                }
                _ => return Err(Malformed),
            }
        }
        while self
            .text
            .get(self.at)
            .is_some_and(|byte| b" \t".contains(byte))
        {
            self.at += 1;
        }
        if self.next() != b'"' {
            return Err(Malformed);
        }
        name.push(b'.');
        loop {
            match self.next() {
                b'\n' => return Err(Malformed),
                b'"' => break,
                b'\\' => match self.next() {
                    b'\n' => return Err(Malformed),
                    byte => name.push(byte),
                },
                byte => name.push(byte),
            }
        }
        if self.next() == b']' {
            Ok(name)
        } else {
            Err(Malformed)
        }
    }

    /// The name of a variable that starts with `first`, and its value.
    fn variable(&mut self, first: u8) -> Result<Entry, Malformed> {
        let mut key = vec![first.to_ascii_lowercase()];
        let mut byte = self.next();
        while byte.is_ascii_alphanumeric() || byte == b'-' {
            key.push(byte.to_ascii_lowercase());
            byte = self.next();
        }
        while byte == b' ' || byte == b'\t' {
            byte = self.next();
        }
        let value = match byte {
            b'\n' => None,
            b'=' => Some(self.value()?),
            _ => return Err(Malformed),
        };
        Ok(Entry { key, value })
    }

    fn value(&mut self) -> Result<Vec<u8>, Malformed> {
        let mut value = Vec::new();
        // Where the spaces started that are dropped if nothing follows them.
        let mut spaces = None;
        let (mut is_quoted, mut is_comment) = (false, false);
        loop {
            let byte = self.next();
            if byte == b'\n' {
                value.truncate(spaces.unwrap_or(value.len()));
                return if is_quoted { Err(Malformed) } else { Ok(value) };
            }
            if is_comment {
                continue;
            }
            if byte.is_ascii_whitespace() && !is_quoted {
                spaces.get_or_insert(value.len());
                if !value.is_empty() {
                    value.push(byte);
                }
                continue;
            }
            if !is_quoted && b";#".contains(&byte) {
                is_comment = true;
                continue;
            }
            spaces = None;
            match byte {
                b'"' => is_quoted = !is_quoted,
                b'\\' => match self.next() {
                    b'\n' => {}
                    b't' => value.push(b'\t'),
                    b'b' => value.push(8),
                    b'n' => value.push(b'\n'),
                    byte @ (b'\\' | b'"') => value.push(byte),
                    _ => return Err(Malformed),
                },
                byte => value.push(byte),
            }
        }
    }
}

/// The parts of `text`, one after the other.
fn parts(text: &[u8]) -> Result<Vec<Part>, Malformed> {
    let mut reader = Reader { text, at: 0 };
    let mut parts: Vec<Part> = Vec::new();
    let mut section: Option<Vec<u8>> = None;
    while reader.at < text.len() {
        let begin = reader.at;
        let kind = match reader.next() {
            b'#' | b';' => {
                while text.get(reader.at).is_some_and(|byte| *byte != b'\n') {
                    reader.at += 1;
                }
                Kind::Comment
            }
            b'[' => {
                let name = reader.section()?;
                section = Some(name.clone());
                Kind::Section(name)
            }
            byte if byte.is_ascii_whitespace() => {
                if let Some(Part {
                    kind: Kind::Space,
                    at,
                }) = parts.last_mut()
                {
                    at.end = reader.at;
                    continue;
                }
                Kind::Space
            }
            byte if byte.is_ascii_alphabetic() => {
                let mut entry = reader.variable(byte)?;
                // Before any section it has its name alone, which no key has that is asked for.
                if let Some(section) = &section {
                    entry.key = [section, &b"."[..], &entry.key].concat();
                }
                Kind::Entry(entry)
            }
            _ => return Err(Malformed),
        };
        let at = begin..reader.at.min(text.len());
        parts.push(Part { kind, at });
    }
    Ok(parts)
}

/// Every entry of `text`, in order.
pub(super) fn entries(text: &[u8]) -> Result<Vec<Entry>, Malformed> {
    let entries = parts(text)?.into_iter().filter_map(|part| match part.kind {
        Kind::Entry(entry) => Some(entry),
        _ => None,
    });
    Ok(entries.collect())
}

/// A key as it was given, split at its first and its last dot.
struct Key<'a> {
    section: &'a str,
    subsection: Option<&'a str>,
    variable: &'a str,
}

impl<'a> Key<'a> {
    fn of(key: &'a str) -> Self {
        let (rest, variable) = key.rsplit_once('.').unwrap();
        let (section, subsection) = match rest.split_once('.') {
            Some((section, subsection)) => (section, Some(subsection)),
            None => (rest, None),
        };
        Self {
            section,
            subsection,
            variable,
        }
    }

    /// The section as [`Kind::Section`] has it.
    fn section(&self) -> Vec<u8> {
        let section = self.section.to_ascii_lowercase();
        match self.subsection {
            Some(subsection) => format!("{section}.{subsection}").into_bytes(),
            None => section.into_bytes(),
        }
    }
}

/// `key` as git prints it.
pub(super) fn canonical(key: &str) -> Vec<u8> {
    let key = Key::of(key);
    let variable = key.variable.to_ascii_lowercase();
    [&key.section()[..], b".", variable.as_bytes()].concat()
}

fn section_line(key: &Key<'_>) -> String {
    let section = key.section;
    match key.subsection {
        Some(subsection) => {
            let subsection = subsection.replace('\\', "\\\\").replace('"', "\\\"");
            format!("[{section} \"{subsection}\"]\n")
        }
        None => format!("[{section}]\n"),
    }
}

fn variable_line(key: &Key<'_>, value: &str) -> String {
    let is_quoted =
        value.starts_with(' ') || value.ends_with(' ') || value.contains([';', '#', '\r']);
    let quote = if is_quoted { "\"" } else { "" };
    let mut escaped = String::new();
    for character in value.chars() {
        match character {
            '\n' => escaped.push_str("\\n"),
            '\t' => escaped.push_str("\\t"),
            '"' | '\\' => escaped.extend(['\\', character]),
            character => escaped.push(character),
        }
    }
    format!("\t{} = {quote}{escaped}{quote}\n", key.variable)
}

/// Which entries of a key a change replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Replaces {
    /// None: the new one comes after them.
    Nothing,
    /// The only one there is.
    One,
    All,
}

/// Why git changes nothing.
#[derive(Debug)]
pub(super) enum Unchanged {
    Malformed,
    /// There is none to remove, or several where one is to be changed.
    Count,
}

/// `text` with the value of `key` changed to `value`, or removed: where git puts it, and
/// without a section that this leaves empty.
pub(super) fn change(
    text: &[u8],
    key: &str,
    replaces: Replaces,
    value: Option<&str>,
) -> Result<Vec<u8>, Unchanged> {
    let parts = parts(text).map_err(|Malformed| Unchanged::Malformed)?;
    let wanted = canonical(key);
    let key = Key::of(key);
    let section = key.section();
    let matching: Vec<usize> = parts
        .iter()
        .enumerate()
        .filter(|(_, part)| matches!(&part.kind, Kind::Entry(entry) if entry.key == wanted))
        .map(|(at, _)| at)
        .filter(|_| replaces != Replaces::Nothing)
        .collect();
    if (matching.is_empty() && value.is_none()) || (matching.len() > 1 && replaces != Replaces::All)
    {
        return Err(Unchanged::Count);
    }
    let last_of_section = last_of(&parts, &section);
    let mut changed = Vec::new();
    let mut copied = 0;
    let mut copy = |until: usize, next: usize, changed: &mut Vec<u8>| {
        if until > copied {
            changed.extend(&text[copied..until]);
            if text[until - 1] != b'\n' {
                changed.push(b'\n');
            }
        }
        copied = next;
    };
    if matching.is_empty() {
        let after = last_of_section.or_else(|| parts.len().checked_sub(1));
        let mut end = after.map_or(0, |at| parts[at].at.end);
        // With the end of the line of a section's header.
        if end > 0 && text[end - 1] != b'\n' && text.get(end) == Some(&b'\n') {
            end += 1;
        }
        copy(end, end, &mut changed);
    }
    let mut at = 0;
    while at < matching.len() {
        let part = &parts[matching[at]];
        let (mut begin, mut end) = (part.at.start, part.at.end);
        if value.is_none()
            && let Some((last, whole)) = emptied_section(&parts, &section, &matching, at)
        {
            at = last;
            (begin, end) = (whole.start, whole.end);
        }
        while begin > 0 && text[begin - 1].is_ascii_whitespace() && text[begin - 1] != b'\n' {
            begin -= 1;
        }
        copy(begin, end, &mut changed);
        at += 1;
    }
    if let Some(value) = value {
        if last_of_section.is_none() {
            changed.extend(section_line(&key).as_bytes());
        }
        changed.extend(variable_line(&key, value).as_bytes());
    }
    changed.extend(&text[copied..]);
    Ok(changed)
}

/// The last header or entry in a section called `name`.
fn last_of(parts: &[Part], name: &[u8]) -> Option<usize> {
    let mut is_in = false;
    let mut last = None;
    for (at, part) in parts.iter().enumerate() {
        match &part.kind {
            Kind::Section(section) => is_in = section == name,
            Kind::Entry(_) => {}
            Kind::Space | Kind::Comment => continue,
        }
        if is_in {
            last = Some(at);
        }
    }
    last
}

/// What git removes instead of the entry `matching[at]` where nothing else is in its section:
/// all of it, up to the next one. With the index in `matching` of the last entry that goes
/// with it. A comment near it keeps it.
fn emptied_section(
    parts: &[Part],
    section: &[u8],
    matching: &[usize],
    at: usize,
) -> Option<(usize, Range<usize>)> {
    let mut seen_header = false;
    let mut first = matching[at];
    while first > 0 {
        match &parts[first - 1].kind {
            Kind::Comment => return None,
            Kind::Entry(_) if !seen_header => return None,
            Kind::Entry(_) => break,
            Kind::Section(name) if name != section => break,
            Kind::Section(_) => seen_header = true,
            Kind::Space => {}
        }
        first -= 1;
    }
    let mut last = at;
    let mut next = matching[at] + 1;
    while let Some(part) = parts.get(next) {
        match &part.kind {
            Kind::Comment => return None,
            Kind::Section(name) if name != section => break,
            Kind::Entry(_) if matching.get(last + 1) == Some(&next) => last += 1,
            Kind::Entry(_) => return None,
            Kind::Section(_) | Kind::Space => {}
        }
        next += 1;
    }
    let end = parts
        .get(next)
        .map_or_else(|| parts[parts.len() - 1].at.end, |part| part.at.start);
    Some((last, parts[first].at.start..end))
}
