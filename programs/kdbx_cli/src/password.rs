//! Where passwords come from: the input or the system's random bytes, and never the arguments, which every program can see.

use kdbx::new_id;
use std::io::{self, BufRead, IsTerminal, Read, Write};

const CHARACTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The bytes of a `struct termios`, the place of its local flags in there, and the flag that shows what is typed.
const SETTINGS_BYTES: usize = 36;
const LOCAL_FLAGS: usize = 12;
const ECHO: u8 = 8;
const TCGETS: u32 = 0x5401;

/// The first line of the input, without its end.
pub fn password() -> Result<Vec<u8>, String> {
    line("password: ", false).map_err(|error| format!("the password can't be read: {error}"))
}

/// The next line of the input, for an entry, and the last one. Somebody at a terminal has to type it twice. An empty line is
/// refused: in a script it is a variable that nobody has set.
pub fn new_password() -> Result<Vec<u8>, String> {
    let read = |prompt: &str| line(prompt, true).map_err(|error| format!("the new password can't be read: {error}"));
    let password = read("new password for the entry: ")?;
    if password.is_empty() {
        return Err("the new password is empty. Nothing was changed".to_string());
    }
    if io::stdin().is_terminal() && read("the same again: ")? != password {
        return Err("these two are not the same. Nothing was changed".to_string());
    }
    end_of_input()?;
    Ok(password)
}

/// Refuses an input that goes on behind the lines that were read. If a script gives a password of two lines, each line behind
/// the first is taken for another one, and nobody would see that. It waits until the input ends. A terminal gives what is asked for.
pub fn end_of_input() -> Result<(), String> {
    check_end("the input has more lines than kdbx reads. Nothing was changed. If a program prints notes after a password, \
            take the first line with `sed -n '1p'` and check that the program succeeded. See `--help` for a Bash example.")
}

pub fn check_end(extra: &str) -> Result<(), String> {
    if io::stdin().is_terminal() {
        return Ok(());
    }
    match io::stdin().lock().bytes().next() {
        None => Ok(()),
        Some(Err(error)) => Err(format!("the end of the input can't be read: {error}. Nothing was changed")),
        Some(Ok(_)) => Err(extra.to_string()),
    }
}

/// A password of this many characters. Each one is worth 6 bits, as there are 64 of them.
pub fn generated(length: usize) -> Result<Vec<u8>, String> {
    let mut password = Vec::new();
    while password.len() < length {
        let bytes = new_id().map_err(|_| "the system gives no random bytes")?;
        password.extend(bytes.iter().map(|byte| CHARACTERS[usize::from(byte % 64)]));
    }
    password.truncate(length);
    Ok(password)
}

fn line(prompt: &str, needs_end: bool) -> io::Result<Vec<u8>> {
    let is_terminal = io::stdin().is_terminal();
    if is_terminal {
        // The standard library can read a terminal's settings but not change them.
        if shows_what_is_typed() {
            return Err(io::Error::other("the terminal would show it. Run `kdbx.sh`, which turns that off meanwhile"));
        }
        write!(io::stderr(), "{prompt}")?;
    }
    let mut line = Vec::new();
    let mut input = io::stdin().lock();
    if is_terminal && needs_end {
        // A canonical terminal gives one line per read. After Ctrl+D, read_until would join it to the next one.
        line.extend_from_slice(input.fill_buf()?);
        input.consume(line.len());
    } else {
        input.read_until(b'\n', &mut line)?;
    }
    if is_terminal {
        let _ = writeln!(io::stderr());
    }

    // Linux can discard a suffix and still deliver 4095 bytes and a newline, twice.
    if is_terminal && needs_end && line.len() >= 4096 {
        return Err(io::Error::other("the terminal may have cut the line short. Use a pipe. Nothing was changed"));
    }
    match crate::line::before_lf(&line) {
        Some(text) => line.truncate(text.len()),
        None if needs_end && is_terminal => return Err(io::Error::other("press Enter to end the line. Nothing was changed")),
        None if needs_end => return Err(io::Error::other(
            "missing newline. Nothing was changed. To end the line use printf '%s\\n' \"$new_password\"",
        )),
        None if line.is_empty() => return Err(io::Error::other("the input is empty")),
        None => {}
    }
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Ok(line)
}

fn shows_what_is_typed() -> bool {
    let mut settings = [0; SETTINGS_BYTES];
    std::os::linux::ioctl_tcgets(0, TCGETS, &mut settings) != 0 || settings[LOCAL_FLAGS] & ECHO != 0
}
