//! Changes the password of an entry, and writes the result to a new file. The input has the password of the file in its
//! first line, the new one of the entry in its second, and nothing behind that.

use kdbx::{Document, Entry, EntryField, Error, Fresh, Limits, Secret, open, read_content};
use std::io::{BufRead, Write};
use std::process::ExitCode;

/// The file with another password in the only entry of this title, and the old one in an earlier version, if the file keeps any.
/// Don't write it over the old file: write it beside that, open it again and compare with `is_same_as`. Then rename.
fn with_password(file: &[u8], secret: &Secret, title: &[u8], new: &[u8], now: u64, fresh: Fresh) -> Result<Option<Vec<u8>>, Error> {
    let opened = open(file, secret, &Limits::USUAL)?;
    let content = read_content(&opened.content)?;
    let document = Document::from_content(&content)?;

    // Earlier versions stand among the entries and count in the index, but they can't be changed.
    let is_meant = |it: &Entry| it.version_of.is_none() && it.fields.iter().any(|it| it.name == b"Title" && it.value == title);
    let vault = document.view()?;
    let mut found = vault.entries.iter().enumerate().filter(|(_, it)| is_meant(it)).map(|(index, _)| index);
    let (Some(index), None) = (found.next(), found.next()) else { return Err(Error::NotThere) };

    let field = EntryField { name: b"Password".to_vec(), value: new.to_vec(), is_protected: true };
    let Some(edit) = document.set_fields(index, vec![field], &document.history_limits()?, now)? else {
        return Ok(None);
    };
    edit.document.seal(&opened.header, secret, &Limits::USUAL, fresh).map(Some)
}

/// Never touches a file that is there: it may be the only copy.
fn write_new(path: &str, bytes: &[u8]) -> std::io::Result<()> {
    let mut file = std::fs::File::create_new(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

// A stopped writer may have sent only the beginning of the new password.
fn password_line(input: &mut impl BufRead) -> Option<String> {
    let mut line = String::new();
    input.read_line(&mut line).ok()?;
    if line.pop() != Some('\n') {
        return None;
    }
    if line.ends_with('\r') {
        line.pop();
    }
    Some(line)
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let mut input = std::io::stdin().lock();
    let ([path, title, new_path], Some(password), Some(new), Ok([]), Ok(fresh)) =
        (arguments.as_slice(), password_line(&mut input), password_line(&mut input), input.fill_buf(), Fresh::draw())
    else {
        eprintln!("usage: new_password FILE TITLE NEW_FILE, with each password followed by a newline and nothing more");
        return ExitCode::from(2);
    };
    let Ok(file) = std::fs::read(path) else {
        eprintln!("the file can't be read");
        return ExitCode::FAILURE;
    };
    let now = std::time::UNIX_EPOCH.elapsed().map(|since| since.as_secs()).unwrap_or_default();
    let secret = Secret { password: Some(password.as_bytes()), key_file: None };
    match with_password(&file, &secret, title.as_bytes(), new.as_bytes(), now, fresh) {
        Ok(None) => {
            println!("already so, so nothing was written");
            ExitCode::SUCCESS
        }
        Ok(Some(changed)) if write_new(new_path, &changed).is_ok() => ExitCode::SUCCESS,
        Ok(_) => {
            eprintln!("the new file can't be written, or its name is taken");
            ExitCode::FAILURE
        }
        Err(reason) => {
            eprintln!("nothing was changed: {reason:?}");
            ExitCode::FAILURE
        }
    }
}
