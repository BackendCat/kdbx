//! Looks into a KeePass file: lists its entries, finds and shows them. It only reads.

mod arguments;
mod listing;
mod password;
mod shown;
mod words;

use arguments::{Call, Request, Selector, Task, USAGE, request};
use kdbx::{Error, Limits, Secret, Vault, open, read_content, read_vault};
use listing::{Row, details, has_text, is_printed_as, lines_of, rows};
use password::password;
use shown::shown;
use std::env;
use std::io::{self, BufWriter, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::process::ExitCode;
use words::in_words;

const NOT_FOUND: u8 = 1;
const NOT_DONE: u8 = 2;
const WRONG_KEY: u8 = 3;

/// Why it was not done, and how the program ends.
struct Failure {
    message: String,
    status: u8,
}

impl From<String> for Failure {
    fn from(message: String) -> Failure {
        Failure { message, status: NOT_DONE }
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Failure {
        let status = if error == Error::WrongKey { WRONG_KEY } else { NOT_DONE };
        Failure { message: in_words(error), status }
    }
}

fn main() -> ExitCode {
    let result = match request(env::args_os().skip(1).collect()) {
        Some(Request::Help) => print(&[USAGE.to_string()]),
        Some(Request::Read(call)) => run(&call),
        None => Err(Failure { message: USAGE.to_string(), status: NOT_DONE }),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            // Whoever reads neither output has the status.
            let _ = writeln!(io::stderr(), "{}", failure.message);
            ExitCode::from(failure.status)
        }
    }
}

fn run(call: &Call) -> Result<(), Failure> {
    let file = read(&call.file)?;
    let key_file = match &call.key_file {
        Some(path) => Some(read(path)?),
        None => None,
    };
    let password = if call.has_password { Some(password()?) } else { None };

    let secret = Secret { password: password.as_deref(), key_file: key_file.as_deref() };
    let opened = open(&file, &secret, &Limits::USUAL)?;
    let content = read_content(&opened.content)?;
    let vault = read_vault(&content)?;

    let mut rows = rows(&vault);
    match &call.task {
        Task::List => print(&lines_of(&vault, &rows)),
        Task::Find(text) => {
            rows.retain(|row| has_text(&vault, &vault.entries[row.index], text));
            if rows.is_empty() {
                return Err(nothing_found());
            }
            print(&lines_of(&vault, &rows))
        }
        Task::Show { entry, reveals, with_history } => {
            let row = the_row(&vault, rows, entry)?;
            print(&details(&vault, row.index, *reveals, *with_history))
        }
    }
}

fn read(path: &PathBuf) -> Result<Vec<u8>, Failure> {
    std::fs::read(path).map_err(|error| Failure::from(format!("{}: {error}", shown(path.as_os_str().as_bytes()))))
}

fn the_row(vault: &Vault, mut rows: Vec<Row>, selector: &Selector) -> Result<Row, Failure> {
    match selector {
        Selector::Number(number) => rows.retain(|row| row.number == *number),
        Selector::Printed(text) => rows.retain(|row| is_printed_as(vault, &vault.entries[row.index], text)),
    }
    match rows.as_slice() {
        [] => Err(nothing_found()),
        [row] => Ok(*row),
        _ => {
            let lines = lines_of(vault, &rows).join("\n");
            Err(Failure { message: format!("more than one entry is meant. Take one with `--number N`:\n{lines}"), status: NOT_FOUND })
        }
    }
}

fn nothing_found() -> Failure {
    Failure { message: "there is no such entry".to_string(), status: NOT_FOUND }
}

fn print(lines: &[String]) -> Result<(), Failure> {
    let mut out = BufWriter::new(io::stdout().lock());
    let written = lines.iter().try_for_each(|line| writeln!(out, "{line}")).and_then(|()| out.flush());
    written.map_err(|error| Failure::from(format!("the output can't be written: {error}")))
}
