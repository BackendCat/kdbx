//! Text from a file, as it is safe to print.

/// The text with every character escaped that could change what the terminal shows of the rest: control characters, and
/// those that turn the direction of text. Bytes that are no UTF-8 become replacement characters.
pub fn shown(text: &[u8]) -> String {
    let mut line = String::new();
    for character in String::from_utf8_lossy(text).chars() {
        if is_dangerous(character) {
            line.push_str(&format!("\\u{{{:x}}}", character as u32));
        } else {
            line.push(character);
        }
    }
    line
}

fn is_dangerous(character: char) -> bool {
    character.is_control()
        || matches!(character, '\u{61c}' | '\u{200e}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// Whether `text` is in `whole`, in capitals or small letters.
pub fn contains(whole: &[u8], text: &[u8]) -> bool {
    lowered(whole).contains(&lowered(text))
}

fn lowered(text: &[u8]) -> String {
    String::from_utf8_lossy(text).chars().flat_map(char::to_lowercase).collect()
}
