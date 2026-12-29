//! The message of a commit as a person reads it: its first line, and then its paragraphs and lists.
//! Nothing else in it means anything here: a link, an image or a heading is the text that it is.

use super::super::{Line, Lines};

/// What it is called.
pub(super) const MESSAGE: &str = "message";

/// What starts an item of a list, at the very start of a line.
const MARKERS: [&str; 2] = ["- ", "* "];

/// A message that says something.
pub(crate) struct Message {
    /// Its first line that is not blank.
    pub(crate) subject: Line,
    pub(crate) body: Vec<Block>,
}

/// Lines of a message with no blank one between them.
pub(crate) enum Block {
    Paragraph(Vec<Line>),
    /// The lines of each item, without the marker of the first.
    List(Vec<Vec<Line>>),
}

/// A line of the message with one space for every gap in it, and none at its ends.
fn line(words: &str) -> Line {
    Line::text_from_launcher(MESSAGE, words)
}

impl Message {
    /// The message with this `text`, unless it is blank.
    pub(super) fn of(text: &str) -> Option<Self> {
        let words = |line: &str| -> String {
            let words = line.split([' ', '\t']).filter(|word| !word.is_empty());
            words.collect::<Vec<_>>().join(" ")
        };
        let mut lines = text
            .split('\n')
            .map(|line| (line.starts_with([' ', '\t']), words(line)))
            .skip_while(|(_, words)| words.is_empty());
        let (_, subject) = lines.next()?;
        let mut body: Vec<Block> = Vec::new();
        // Whether the next line can belong to the last block.
        let mut open = false;
        for (indented, words) in lines {
            if words.is_empty() {
                open = false;
                continue;
            }
            let marked = MARKERS.iter().find_map(|mark| words.strip_prefix(mark));
            let item = marked.filter(|_| !indented);
            match (body.last_mut().filter(|_| open), item) {
                (Some(Block::List(items)), Some(item)) => items.push(vec![line(item)]),
                (_, Some(item)) => body.push(Block::List(vec![vec![line(item)]])),
                // An item goes on in the lines under it that are indented.
                (Some(Block::List(items)), None) if indented => {
                    if let Some(item) = items.last_mut() {
                        item.push(line(&words));
                    }
                }
                (Some(Block::Paragraph(lines)), None) => lines.push(line(&words)),
                (_, None) => body.push(Block::Paragraph(vec![line(&words)])),
            }
            open = true;
        }
        Some(Self {
            subject: line(&subject),
            body,
        })
    }

    /// Its lines for an approver device, where an item begins with a hyphen.
    pub(super) fn quote(&self, out: &mut Lines) {
        out.push_quoted(&self.subject);
        for block in &self.body {
            match block {
                Block::Paragraph(lines) => lines.iter().for_each(|line| out.push_quoted(line)),
                Block::List(items) => items.iter().for_each(|item| quote_item(item, out)),
            }
        }
    }
}

fn quote_item(item: &[Line], out: &mut Lines) {
    let mut lines = item.iter();
    if let Some(first) = lines.next() {
        out.push_quoted(&Line {
            label: first.label.clone(),
            value: format!("- {}", first.value),
        });
    }
    lines.for_each(|line| out.push_quoted(line));
}
