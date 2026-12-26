//! Changes the password of an entry, and writes the result to a new file. The input has the password of the file in its
//! first line and the new one of the entry in its second.

use kdbx::{Document, EntryField, Error, Fresh, Limits, Secret, open, read_content};
use std::process::ExitCode;

/// The file with another password in the entry at `index`, and the old one in an earlier version, if the file keeps any.
/// Don't write it over the old file: write it beside that, open it again and compare with `is_same_as`. Then rename.
fn with_password(file: &[u8], secret: &Secret, index: usize, new: &[u8], now: u64, fresh: Fresh) -> Result<Option<Vec<u8>>, Error> {
    let opened = open(file, secret, &Limits::USUAL)?;
    let content = read_content(&opened.content)?;
    let document = Document::from_content(&content)?;

    let field = EntryField { name: b"Password".to_vec(), value: new.to_vec(), is_protected: true };
    let Some(edit) = document.set_fields(index, vec![field], &document.history_limits()?, now)? else {
        return Ok(None);
    };
    edit.document.seal(&opened.header, secret, &Limits::USUAL, fresh).map(Some)
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let mut lines = std::io::stdin().lines().map_while(Result::ok);
    let ([path, index, new_path], Some(password), Some(new), Ok(fresh)) =
        (arguments.as_slice(), lines.next(), lines.next(), Fresh::draw())
    else {
        eprintln!("usage: new_password FILE INDEX NEW_FILE, with both passwords as the input");
        return ExitCode::from(2);
    };
    let (Ok(file), Ok(index)) = (std::fs::read(path), index.parse()) else {
        eprintln!("the file can't be read, or the index is no number");
        return ExitCode::FAILURE;
    };
    let now = std::time::UNIX_EPOCH.elapsed().map(|since| since.as_secs()).unwrap_or_default();
    let secret = Secret { password: Some(password.as_bytes()), key_file: None };
    match with_password(&file, &secret, index, new.as_bytes(), now, fresh) {
        Ok(None) => {
            println!("already so, so nothing was written");
            ExitCode::SUCCESS
        }
        Ok(Some(changed)) if std::fs::write(new_path, &changed).is_ok() => ExitCode::SUCCESS,
        Ok(_) => {
            eprintln!("the new file can't be written");
            ExitCode::FAILURE
        }
        Err(reason) => {
            eprintln!("nothing was changed: {reason:?}");
            ExitCode::FAILURE
        }
    }
}
