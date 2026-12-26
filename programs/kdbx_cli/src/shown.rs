//! Text from a file, as it is safe to print.

use crate::{Failure, report};

/// The text with every character escaped that could change what the terminal shows of the rest, and with every backslash
/// doubled. Bytes that are no UTF-8 get `x`, as `u` stands for a character. So two texts look alike only if they are the same.
pub fn shown(text: &[u8]) -> String {
    let mut line = String::new();
    for chunk in text.utf8_chunks() {
        for character in chunk.valid().chars() {
            push(&mut line, character);
        }
        chunk.invalid().iter().for_each(|byte| line.push_str(&format!("\\x{{{byte:x}}}")));
    }
    line
}

/// Count the same escapes as shown without allocating a second copy of a large name.
pub fn shown_len(text: &[u8]) -> usize {
    let mut size = 0;
    let mut escaped = String::new();
    for chunk in text.utf8_chunks() {
        for character in chunk.valid().chars() {
            if is_dangerous(character) || character == '\\' {
                escaped.clear();
                push(&mut escaped, character);
                size += escaped.len();
            } else {
                size += character.len_utf8();
            }
        }
        // An invalid UTF-8 byte has two hex digits in its escape.
        size += 6 * chunk.invalid().len();
    }
    size
}

fn push(line: &mut String, character: char) {
    if is_dangerous(character) {
        line.push_str(&format!("\\u{{{:x}}}", character as u32));
    } else if character == '\\' {
        line.push_str("\\\\");
    } else {
        line.push(character);
    }
}

/// Decide escaping for the whole value before writing any of it. A safe
/// password with a backslash must be usable as printed.
pub fn print_value(name: &str, text: &str) -> Result<(), Failure> {
    let escaped = text.chars().any(|character| character != '\n' && is_dangerous(character));
    let mark = if escaped { ", escaped" } else { "" };
    let mut line = format!("  {name}{mark}: ");
    for character in text.chars() {
        if character == '\n' {
            line.push_str("\n    ");
        } else if escaped {
            push(&mut line, character);
        } else {
            line.push(character);
        }
        if line.len() >= 16384 {
            report::part(&line)?;
            line.clear();
        }
    }
    report::print(line)
}

/// Control characters, and those that turn the direction of text.
fn is_dangerous(character: char) -> bool {
    character.is_control()
        || matches!(character, '\u{61c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Whether `text` is in `whole`, in capitals or small letters. Each character is lowered by itself, so a final sigma is not
/// the same as another one.
pub fn contains(whole: &[u8], text: &[u8]) -> bool {
    lowered(whole).contains(&lowered(text))
}

fn lowered(text: &[u8]) -> String {
    String::from_utf8_lossy(text).chars().flat_map(char::to_lowercase).collect()
}
