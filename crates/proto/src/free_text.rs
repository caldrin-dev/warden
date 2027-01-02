//! Free text the owner reads as one line: what an agent may send, what stored
//! text may hold, and how text from elsewhere is made to fit.

use unicode_properties::{GeneralCategory, GeneralCategoryGroup, UnicodeGeneralCategory as _};

use crate::ParseError;

/// Whether `c` does not show as itself in text an agent writes for the owner to
/// read: a control character, an invisible format character (general category
/// Cf: bidirectional controls, zero-width characters, the soft hyphen, the byte
/// order mark, the tag characters), a line or paragraph separator, a code point
/// no character is assigned to (fonts draw many of them blank), or another
/// default-ignorable or blank code point (the Hangul fillers, the combining
/// grapheme joiner, the variation selectors, the blank braille pattern, the
/// blank hieroglyphs, the null notehead, the object replacement character). The
/// text and emoji presentation selectors, U+FE0E and U+FE0F, are not hidden: they
/// only choose how the character before them is drawn, and emoji text holds them.
///
/// Every place that shows such text decides by this one function, so the lists
/// cannot drift apart.
#[must_use]
pub fn is_hidden_char(c: char) -> bool {
    // Nearly all text is ASCII, for which the table need not be searched.
    if c.is_ascii() {
        return c.is_ascii_control();
    }
    is_hidden(c, c.general_category())
}

/// [`is_hidden_char`] for `c` of this category.
fn is_hidden(c: char, category: GeneralCategory) -> bool {
    c.is_control()
        || matches!(
            category,
            GeneralCategory::Format
                | GeneralCategory::LineSeparator
                | GeneralCategory::ParagraphSeparator
                | GeneralCategory::Unassigned
        )
        || matches!(
            c,
            '\u{34f}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{2065}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0d}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fff8}'
                | '\u{fffc}'
                | '\u{13441}'..='\u{13442}'
                | '\u{1d159}'
                | '\u{e0000}'..='\u{e0fff}'
        )
}

/// Whether `c` is the text or the emoji presentation selector: it draws nothing itself, and only
/// chooses how the character before it is drawn.
#[must_use]
pub const fn is_presentation_selector(c: char) -> bool {
    matches!(c, '\u{fe0e}' | '\u{fe0f}')
}

/// A check of free text: which field it is for, and the text.
pub(crate) type FreeTextCheck = fn(&'static str, &str) -> Result<(), ParseError>;

/// Refuses `text` at the first character `refusal` gives a reason for.
fn check_chars(
    what: &'static str,
    text: &str,
    mut refusal: impl FnMut(char) -> Option<&'static str>,
) -> Result<(), ParseError> {
    for (position, c) in (1..).zip(text.chars()) {
        if let Some(reason) = refusal(c) {
            return Err(ParseError::at(what, reason, c, position));
        }
    }
    Ok(())
}

/// Why stored text may not hold `c` of this category, if it may not.
fn stored_refusal(c: char, category: GeneralCategory) -> Option<&'static str> {
    if c.is_control() {
        Some("must not contain control characters")
    } else if category == GeneralCategory::Format {
        Some("must not contain invisible format characters")
    } else {
        None
    }
}

/// Why one-line text may not hold a character of this category, if it is a line or paragraph
/// separator.
fn separator_refusal(category: GeneralCategory) -> Option<&'static str> {
    matches!(
        category,
        GeneralCategory::LineSeparator | GeneralCategory::ParagraphSeparator
    )
    .then_some("must be one line")
}

/// The rules free text is read with: no control characters and no invisible
/// format characters (general category Cf). Stored requests and the broker's
/// answers are read with these, the rules of earlier versions, so that a request
/// accepted then still loads.
pub(crate) fn check_stored_free_text(what: &'static str, text: &str) -> Result<(), ParseError> {
    check_chars(what, text, |c| stored_refusal(c, c.general_category()))
}

/// The rules of [`check_stored_free_text`], and no line or paragraph separator.
pub(crate) fn check_stored_line(what: &'static str, text: &str) -> Result<(), ParseError> {
    check_chars(what, text, |c| {
        let category = c.general_category();
        stored_refusal(c, category).or_else(|| separator_refusal(category))
    })
}

/// The most nonspacing and enclosing marks new free text may hold in a row, as a
/// long run draws over the lines around it. Everyday writing needs no more. Fully
/// cantillated Hebrew can put five on a letter, and is refused.
const MARK_RUN_MAX: usize = 4;

/// Reads a line character by character with the rules for new text.
///
/// Whatever draws nothing between two plain spaces keeps them from collapsing, as
/// an odd space would. So nothing blank is taken, and a mark or a presentation
/// selector only on a character that shows. Text that passes and is not only
/// spaces therefore always shows something.
#[derive(Default)]
struct Line {
    /// How many marks the last visible character has so far, or `None` at the
    /// start of the text and after a space.
    marks: Option<usize>,
}

impl Line {
    /// Takes `c` as the next character, or says why the line may not hold it
    /// there: the line is then as if `c` had not been read.
    fn push(&mut self, c: char) -> Result<(), &'static str> {
        // Nearly all text is this, and each look at the category searches a table.
        if matches!(c, ' '..='~') {
            self.marks = (c != ' ').then_some(0);
            return Ok(());
        }
        let category = c.general_category();
        if let Some(reason) = stored_refusal(c, category).or_else(|| separator_refusal(category)) {
            return Err(reason);
        }
        // Before the hidden characters, which count these in: the sender may see
        // one that only a newer version of the tables knows.
        if category == GeneralCategory::Unassigned {
            return Err("must not contain a character this version of warden does not know");
        }
        if is_hidden(c, category) {
            return Err("must not contain invisible or blank characters");
        }
        // Only the fonts at hand say how one is drawn, if at all.
        if category == GeneralCategory::PrivateUse {
            return Err("must not contain private-use characters");
        }
        // U+0020 was taken above. A page does not collapse the others, so they can lay one line
        // out like several.
        if category == GeneralCategory::SpaceSeparator {
            return Err("must not contain spaces other than the plain space");
        }
        let is_mark = matches!(
            category,
            GeneralCategory::NonspacingMark | GeneralCategory::EnclosingMark
        );
        self.marks = match (c, self.marks) {
            (_, Some(0)) if is_presentation_selector(c) => Some(1),
            _ if is_presentation_selector(c) => {
                return Err(
                    "must hold a presentation selector only right after a visible character",
                );
            }
            (_, None) if is_mark => {
                return Err("must hold a combining mark only on a visible character");
            }
            (_, Some(MARK_RUN_MAX..)) if is_mark => {
                return Err("must not stack more than 4 combining marks");
            }
            (_, Some(marks)) if is_mark => Some(marks + 1),
            _ => Some(0),
        };
        Ok(())
    }
}

/// The rules free text an agent sends is checked with, for the owner to read as
/// one line: those of [`check_stored_line`], no other character
/// [`is_hidden_char`] names, no private-use character, no space but U+0020, a
/// combining mark (general categories Mn and Me) or presentation selector only on
/// a visible character, and no more than [`MARK_RUN_MAX`] marks in a row.
pub(crate) fn check_new_free_text(what: &'static str, text: &str) -> Result<(), ParseError> {
    let mut line = Line::default();
    check_chars(what, text, |c| line.push(c).err())
}

/// Whether each character of `text`, which can have several lines and tabs, shows as itself.
/// Apart from those two, each follows the rules of [`check_new_free_text`] and is no combining
/// mark (general categories Mn, Mc and Me): a font can draw one as nothing, and one that is dropped
/// or added would then not be seen. The presentation selectors are marks.
pub(crate) fn shows_exactly(text: &str) -> bool {
    text.chars().all(|c| {
        // Without marks and selectors, what a line takes does not depend on what it has taken.
        matches!(c, '\n' | '\t')
            || (c.general_category_group() != GeneralCategoryGroup::Mark
                && Line::default().push(c).is_ok())
    })
}

/// `text`, which is not an agent's to correct, made to follow the rules for new
/// free text: all whitespace, tabs and line breaks included, becomes U+0020, so
/// that words stay apart, and what the rules refuse is left out.
pub fn plain_line(text: &str) -> impl Iterator<Item = char> {
    let mut line = Line::default();
    text.chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .filter(move |c| line.push(*c).is_ok())
}
