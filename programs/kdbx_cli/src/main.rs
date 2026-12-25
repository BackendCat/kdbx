//! Lists, finds and shows the entries of a KeePass file, and adds, changes and removes them.

mod arguments;
mod listing;
mod password;
mod renaming;
mod saving;
mod shown;
mod words;

use arguments::{Call, NewPassword, Request, Selector, Task, USAGE, Values, request};
use kdbx::{
    Document, EntryField, Error, Fresh, Limits, Secret, Vault, new_id, open, read_content, read_vault,
};
use listing::{Row, details, groups_at, has_text, is_label, is_printed_as, lines_of, rows};
use password::{generated, new_password, password};
use saving::{Target, Trouble, shown_path};
use std::env;
use std::io::{self, BufWriter, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::SystemTime;
use words::in_words;

const NOT_FOUND: u8 = 1;
const NOT_DONE: u8 = 2;
const WRONG_KEY: u8 = 3;
const CONFLICT: u8 = 4;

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

impl From<Trouble> for Failure {
    fn from(trouble: Trouble) -> Failure {
        match trouble {
            Trouble::NotDone(message) => Failure { message, status: NOT_DONE },
            Trouble::Conflict(message) => Failure { message, status: CONFLICT },
        }
    }
}

fn main() -> ExitCode {
    let result = match request(env::args_os().skip(1).collect()) {
        Some(Request::Help) => print(&[USAGE.to_string()]),
        Some(Request::Generate { length }) => generated(length).map_err(Failure::from).and_then(|it| print(&[text(&it)])),
        Some(Request::Open(call)) => run(&call),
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
    let is_changed = matches!(call.task, Task::Add { .. } | Task::Edit { .. } | Task::Remove(_));
    let target = if is_changed { Some(Target::read(&call.file, call.key_file.as_deref())?) } else { None };
    let key_file = match &call.key_file {
        Some(path) => Some(read(path)?),
        None => None,
    };
    let password = if call.has_password { Some(password()?) } else { None };
    let secret = Secret { password: password.as_deref(), key_file: key_file.as_deref() };
    match &target {
        Some(target) => change(&call.task, target, &secret),
        None => look(&call.task, &read(&call.file)?, &secret),
    }
}

fn look(task: &Task, file: &[u8], secret: &Secret) -> Result<(), Failure> {
    let opened = open(file, secret, &Limits::USUAL)?;
    let content = read_content(&opened.content)?;
    let vault = read_vault(&content)?;
    let mut rows = rows(&vault);
    match task {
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
        _ => print(&lines_of(&vault, &rows)),
    }
}

/// Makes the change in memory, and then a new file with it.
fn change(task: &Task, target: &Target, secret: &Secret) -> Result<(), Failure> {
    let opened = open(&target.old, secret, &Limits::USUAL)?;
    let content = read_content(&opened.content)?;
    let document = Document::from_content(&content)?;
    let vault = document.view()?;
    let rows = rows(&vault);

    let (changed, what) = match task {
        Task::Add { group, title, values } => {
            let group = match group {
                Some(path) => the_group(&vault, path)?,
                None => 0,
            };
            let mut fields = new_fields(&document, &[], Some(title), values)?;
            // KeePass writes these five in each entry.
            for name in [b"Title".as_slice(), b"UserName", b"Password", b"URL", b"Notes"] {
                if fields.iter().all(|field| field.name != name) {
                    fields.push(EntryField { name: name.to_vec(), value: Vec::new(), is_protected: document.protects(name)? });
                }
            }
            (document.add_entry(group, fields, &new()?, now()?)?, "the entry was added")
        }
        Task::Edit { entry, title, values } => {
            let row = the_row(&vault, rows, entry)?;
            let has = &vault.entries[row.index].fields;
            let fields = new_fields(&document, has, title.as_ref(), values)?;
            if fields.iter().all(|field| is_there(has, field)) {
                // Another version of the same would push an older one out of the history.
                return print(&["already so, so nothing was written".to_string()]);
            }
            (document.set_fields(row.index, fields, &document.history_limits()?, now()?)?, "the entry was changed")
        }
        Task::Remove(entry) => {
            let row = the_row(&vault, rows, entry)?;
            (document.recycle(row.index, b"Recycle Bin", &new()?, opened.header.minor, now()?)?, "the entry was moved to the recycle bin")
        }
        _ => return Ok(()),
    };

    let fresh = Fresh::draw().map_err(|_| no_randomness())?;
    let file = changed.seal(&opened.header, secret, &Limits::USUAL, fresh)?;
    let backup = target.replace(&file, now()?, |written| check(written, &changed, secret))?;
    let line = format!("{what}. The file as it was: {}", shown_path(&backup));
    print(&[line]).map_err(|failure| Failure::from(format!("the file is changed, but {}", failure.message)))
}

/// Opens what was written, as the next program will, and compares it with what was to be written.
fn check(written: &[u8], expected: &Document, secret: &Secret) -> Result<(), String> {
    let opened = open(written, secret, &Limits::USUAL).map_err(|_| "the new file can't be opened again, so it was not used")?;
    let content = read_content(&opened.content).map_err(|_| "the new file can't be read again, so it was not used")?;
    let document = Document::from_content(&content).map_err(|_| "the new file can't be read again, so it was not used")?;
    if document.is_same_as(expected) { Ok(()) } else { Err("the new file is another document, so it was not used".to_string()) }
}

/// Whether an entry with these fields would stay the same with this new one.
fn is_there(has: &[EntryField], new: &EntryField) -> bool {
    let mut same_name = has.iter().filter(|field| field.name == new.name);
    let (Some(field), None) = (same_name.next(), same_name.next()) else { return false };
    field.value == new.value && (field.is_protected || !new.is_protected)
}

/// A field that the entry `has` stays as protected as it is, and for a new one the file says it.
fn new_fields(document: &Document, has: &[EntryField], title: Option<&Vec<u8>>, values: &Values) -> Result<Vec<EntryField>, Failure> {
    let mut fields = Vec::new();
    for (name, value) in [(b"Title".as_slice(), title), (b"UserName", values.user_name.as_ref()), (b"URL", values.url.as_ref())] {
        if let Some(value) = value {
            let is_protected = has.iter().all(|field| field.name != name) && document.protects(name)?;
            fields.push(EntryField { name: name.to_vec(), value: value.to_vec(), is_protected });
        }
    }
    let password = match values.password {
        NewPassword::AsItWas => return Ok(fields),
        NewPassword::FromInput => new_password()?,
        NewPassword::Generated { length } => generated(length)?,
    };
    fields.push(EntryField { name: b"Password".to_vec(), value: password.to_vec(), is_protected: true });
    Ok(fields)
}

fn new() -> Result<[u8; 16], Failure> {
    new_id().map_err(|_| no_randomness())
}

fn no_randomness() -> Failure {
    Failure::from("the system gives no random bytes".to_string())
}

/// Seconds since 1970.
fn now() -> Result<u64, Failure> {
    match SystemTime::now().duration_since(SystemTime::UNIX_EPOCH) {
        Ok(since) => Ok(since.as_secs()),
        Err(_) => Err(Failure::from("the clock is before 1970".to_string())),
    }
}

fn read(path: &PathBuf) -> Result<Vec<u8>, Failure> {
    std::fs::read(path).map_err(|error| Failure::from(format!("{}: {error}", shown_path(path))))
}

fn the_group(vault: &Vault, path: &[u8]) -> Result<usize, Failure> {
    match groups_at(vault, path).as_slice() {
        [index] => Ok(*index),
        [] => Err(Failure { message: "there is no such group".to_string(), status: NOT_FOUND }),
        _ => Err(Failure { message: "more than one group has this path".to_string(), status: NOT_FOUND }),
    }
}

fn the_row(vault: &Vault, mut rows: Vec<Row>, selector: &Selector) -> Result<Row, Failure> {
    match selector {
        Selector::Number(number) => rows.retain(|row| row.number == *number),
        Selector::Printed(text) => rows.retain(|row| is_printed_as(vault, &vault.entries[row.index], text)),
    }
    match rows.as_slice() {
        [] => match selector {
            Selector::Printed(text) if is_label(text) => Err(Failure {
                message: "this stands for a title that is not printed. Take the entry with `--number N`".to_string(),
                status: NOT_FOUND,
            }),
            _ => Err(nothing_found()),
        },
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

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn print(lines: &[String]) -> Result<(), Failure> {
    let mut out = BufWriter::new(io::stdout().lock());
    let written = lines.iter().try_for_each(|line| writeln!(out, "{line}")).and_then(|()| out.flush());
    written.map_err(|error| Failure::from(format!("the output can't be written: {error}")))
}
