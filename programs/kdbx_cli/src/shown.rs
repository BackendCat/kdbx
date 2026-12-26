//! Text from a file, as it is safe to print.

/// The text with every character escaped that could change what the terminal shows of the rest, and with every backslash
/// doubled. Bytes that are no UTF-8 get `x`, as `u` stands for a character. So two texts look alike only if they are the same.
pub fn shown(text: &[u8]) -> String {
    let mut line = String::new();
    for chunk in text.utf8_chunks() {
        for character in chunk.valid().chars() {
            if is_dangerous(character) {
                line.push_str(&format!("\\u{{{:x}}}", character as u32));
            } else if character == '\\' {
                line.push_str("\\\\");
            } else {
                line.push(character);
            }
        }
        chunk.invalid().iter().for_each(|byte| line.push_str(&format!("\\x{{{byte:x}}}")));
    }
    line
}

pub struct ShownLines {
    pub lines: Vec<String>,
    pub is_escaped: bool,
}

/// The lines of a value. A value without dangerous characters stays as it is, so that a password with a backslash can be
/// taken from the screen.
pub fn shown_lines(text: &str) -> ShownLines {
    let is_escaped = text.chars().any(|character| character != '\n' && is_dangerous(character));
    let line = |part: &str| if is_escaped { shown(part.as_bytes()) } else { part.to_string() };
    ShownLines { lines: text.split('\n').map(line).collect(), is_escaped }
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
