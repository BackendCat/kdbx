//! Prints the titles in a KeePass file. The password is the first line of the input.

use kdbx::{Error, Limits, Secret, open, read_content, read_vault};
use std::process::ExitCode;

/// The titles of all entries, without those of their earlier versions.
fn titles(file: &[u8], password: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let opened = open(file, &Secret { password: Some(password), key_file: None }, &Limits::USUAL)?;
    let content = read_content(&opened.content)?;
    let vault = read_vault(&content)?;

    let mut titles = Vec::new();
    for entry in &vault.entries {
        for field in &entry.fields {
            if entry.version_of.is_none() && field.name == b"Title" {
                titles.push(field.value.clone());
            }
        }
    }
    Ok(titles)
}

fn main() -> ExitCode {
    let mut line = String::new();
    let (Some(path), Ok(_)) = (std::env::args_os().nth(1), std::io::stdin().read_line(&mut line)) else {
        eprintln!("usage: titles FILE, with the password as the input");
        return ExitCode::from(2);
    };
    let Ok(file) = std::fs::read(path) else {
        eprintln!("the file can't be read");
        return ExitCode::FAILURE;
    };
    let password = line.strip_suffix("\r\n").or_else(|| line.strip_suffix('\n')).unwrap_or(&line);
    match titles(&file, password.as_bytes()) {
        Ok(titles) => {
            for title in titles {
                println!("{:?}", String::from_utf8_lossy(&title));
            }
            ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("the file can't be opened: {reason:?}");
            ExitCode::FAILURE
        }
    }
}
