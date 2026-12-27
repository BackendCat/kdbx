//! Lists, finds and shows the entries of a KeePass file, and adds, changes and removes them.

mod arguments;
mod line;
mod listing;
mod lost;
mod password;
mod renaming;
mod report;
mod rights;
mod saving;
mod shown;
mod words;

use arguments::{Call, NewPassword, Request, Selector, Task, USAGE, Values, request};
use kdbx::{
    Document, EntryField, Error, Fresh, Limits, Secret, Vault, new_id, open, read_content, read_with_names, ProtectedNames,
};
use listing::{Row, details, groups_at, has_short_paths, has_text, is_label, is_printed_as, each_line, named, path, printed_path, references, rows};
use password::{end_of_input, generated, new_password, password};
use report::{note, print};
use saving::{Target, Trouble, shown_path, stamp};
use std::env;
use std::io::{self, Write};
use std::os::linux;
use std::path::PathBuf;
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, SystemTime};
use words::in_words;

/// That of `MODULE.bazel`.
const VERSION: &str = "0.8.2";

/// Linux's number for the setting that says whether a crash of this process may leave a file of its memory.
const SET_DUMPABLE: u32 = 4;

const NOT_FOUND: u8 = 1;
const NOT_DONE: u8 = 2;
const WRONG_KEY: u8 = 3;
const UNCLEAR: u8 = 4;

/// How many seconds an entry's new time can be ahead of the clock and is waited for.
const MOST_WAIT: u64 = 2;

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
            Trouble::Unclear(message) => Failure { message, status: UNCLEAR },
        }
    }
}

fn main() -> ExitCode {
    // Before a password is in memory. It also keeps the user's other programs from reading that.
    if linux::prctl_set_dumpable(SET_DUMPABLE, 0) != 0 {
        let _ = note("the system doesn't let this program switch off core files, so a crash could write passwords to the disk");
    }
    let arguments: Vec<_> = env::args_os().skip(1).collect();
    let result = if arguments.get(0).is_some_and(|word| word == "lost") {
        lost::run(arguments)
    } else {
        command(arguments).map(|()| 0)
    };
    match result {
        Ok(status) => ExitCode::from(status),
        Err(failure) => {
            // Whoever reads neither output has the status.
            let _ = writeln!(io::stderr(), "{}", failure.message);
            ExitCode::from(failure.status)
        }
    }
}

fn command(arguments: Vec<std::ffi::OsString>) -> Result<(), Failure> {
    match request(arguments) {
        Ok(Request::Help) => print(USAGE.to_string()),
        Ok(Request::Version) => print(format!("kdbx {VERSION}")),
        Ok(Request::Generate { length }) => generated(length).map_err(Failure::from).and_then(|it| print(text(&it))),
        Ok(Request::Open(call)) => run(&call),
        Err(reason) => Err(Failure { message: format!("{reason}. `--help` has all calls"), status: NOT_DONE }),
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
    if is_changed && call.has_password && !call.reads_new_password() {
        end_of_input()?;
    }
    let secret = Secret { password: password.as_deref(), key_file: key_file.as_deref() };
    match &target {
        Some(target) => change(&call.task, target, &secret),
        None => look(&call.task, read(&call.file)?, &secret),
    }
}

fn look(task: &Task, file: Vec<u8>, secret: &Secret) -> Result<(), Failure> {
    let text = open(&file, secret, &Limits::USUAL)?.content;
    drop(file);
    let content = read_content(&text)?;
    std::alloc::release_kept();
    let (vault, marks) = read_with_names(&content)?;
    drop(content);
    let mut rows = rows(&vault);
    match task {
        Task::Numbers => rows.iter().try_for_each(|row| print(row.number.to_string())),
        Task::Find(text) => {
            needs_short_paths(&vault, &marks)?;
            rows.retain(|row| has_text(&vault, &marks, row.index, text));
            if rows.is_empty() {
                return Err(nothing_found());
            }
            each_line(&vault, &marks, &rows, print)
        }
        Task::Show { entry, reveals, with_history } => {
            let (row, label) = the_row(&vault, &marks, rows, entry, *reveals)?;
            details(&vault, &marks, row.index, label, *reveals, *with_history)?;
            for line in references(&vault, &marks, row.index, *with_history) {
                note(&line).map_err(|error| format!("the reference notice cannot be written: {error}"))?;
            }
            Ok(())
        }
        _ => {
            needs_short_paths(&vault, &marks)?;
            each_line(&vault, &marks, &rows, print)
        }
    }
}

fn needs_short_paths(vault: &Vault, marks: &ProtectedNames) -> Result<(), Failure> {
    if has_short_paths(vault, marks) {
        return Ok(());
    }
    Err(Failure::from("group and entry paths exceed 64 MiB. Use `list --numbers FILE`, then `show FILE --number N`".to_string()))
}

/// Makes the change in memory, and then a new file with it.
fn change(task: &Task, target: &Target, secret: &Secret) -> Result<(), Failure> {
    let opened = open(&target.old, secret, &Limits::USUAL)?;
    let content = read_content(&opened.content)?;
    std::alloc::release_kept();
    let document = Document::from_content(&content)?;
    drop(content);
    let prefix = document.prefix();
    let document = document.on_prefix(&prefix)?;
    drop(opened.content);
    std::alloc::release_kept();
    let (viewed, marks) = document.viewed_with_names()?;
    let document = viewed.document();
    let vault = viewed.vault();
    let rows = rows(vault);

    let (changed, message, time, history) = match task {
        Task::Add { group, title, values } => {
            needs_short_paths(vault, &marks)?;
            let group = match group {
                Some(path) => the_group(vault, &marks, path)?,
                None => 0,
            };
            drop(rows);
            let mut fields = new_fields(document, &[], Some(title), values)?;
            // KeePass writes these five in each entry.
            for name in [b"Title".as_slice(), b"UserName", b"Password", b"URL", b"Notes"] {
                if fields.iter().all(|field| field.name != name) {
                    fields.push(EntryField { name: name.to_vec(), value: Vec::new(), is_protected: document.protects(name)? });
                }
            }
            let path = path(vault, &marks, group, &fields, false);
            if path.len() > listing::MOST_PATHS / 2 {
                return Err("the new path is too long to report twice. Shorten the group path or title".to_string().into());
            }
            let clock = now()?;
            std::alloc::release_kept();
            let changed = viewed.adding_entry(group, fields, &new()?, clock)?;
            (changed, format!("the entry was added: {path}"), clock, None)
        }
        Task::Edit { entry, title, values } => {
            let (row, path) = the_row(vault, &marks, rows, entry, false)?;
            let path = save_label(row, path);
            let has = &vault.entries[row.index].fields;
            let fields = new_fields(document, has, title.as_ref(), values)?;
            let protected_name = has.iter().enumerate().any(|(slot, field)|
                marks.fields.contains(&(row.index, slot)) && fields.iter().any(|new| new.name == field.name && new.value != field.value));
            let clock = now()?;
            let history = document.future_history(vault, row.index, clock);
            let limits = document.history_limits()?;
            std::alloc::release_kept();
            let result = viewed.setting_fields(row.index, fields, &limits, clock);
            if protected_name && matches!(result, Err(Error::Unwritable)) {
                return Err("a field with a protected name could not be changed, so nothing was written".to_string().into());
            }
            let Some(edit) = result? else {
                return report::report(format!("already so, so nothing was written: {path}"), None, None, target.unchanged()?);
            };
            let kept = if edit.replaced_dropped { "removed" } else { "kept" };
            let versions = format!("earlier versions removed: {}. The version just replaced was {kept}.", edit.dropped);
            (edit.document, format!("the entry was changed: {path}\n{versions}"), edit.modified, history)
        }
        Task::Remove(entry) => {
            let (row, path) = the_row(vault, &marks, rows, entry, false)?;
            let path = save_label(row, path);
            let clock = now()?;
            let history = document.future_history(vault, row.index, clock);
            let time = document.move_time(row.index, clock)?;
            std::alloc::release_kept();
            let changed = viewed.recycling(row.index, b"Recycle Bin", &new()?, opened.header.minor, clock)?;
            (changed, format!("the entry was moved to the recycle bin: {path}"), time, history)
        }
        _ => return Ok(()),
    };

    std::alloc::release_kept();
    let fresh = Fresh::draw().map_err(|_| no_randomness())?;
    let file = changed.seal(&opened.header, secret, &Limits::USUAL, fresh)?;
    let ahead = wait_for(time)?;
    let warning = if ahead.is_empty() { history.map(history_warning) } else { None };
    let message = message + &ahead;
    std::alloc::release_kept();
    let saved = target.replace(&file, now()?, |written| check(written, changed, secret)).map_err(|trouble| match trouble {
        // Only the old file may have the old password, so nobody should delete it unwarned.
        Trouble::Unclear(names) => {
            let extra = warning.as_ref().map(|line| format!("\n{line}")).unwrap_or_default();
            Trouble::Unclear(format!("{names}\nKeep all copies. Check which file holds this change before trying again.\n{message}{extra}"))
        }
        not_done => not_done,
    })?;
    report::report(message, Some(&saved.backup), warning.as_deref(), saved.left_over)
}

fn history_warning(time: u64) -> String {
    format!("history is ahead of the clock ({} UTC). A copy with that version still current can win a merge and bring back the old password.\n\
        Merge into a third file. Run `lost A B MERGED` for one merge with both originals from before it. If the old password won, set the right one on a fresh copy of MERGED with KeePassXC. Check it and replace all working copies without merging again.", stamp(time))
}

/// Waits for a time that is just ahead, as after two changes in one second. For one further ahead it gives a line instead.
/// Until the clock is there, a merge can prefer this change to a later one by a program that goes by the clock.
fn wait_for(time: u64) -> Result<String, Failure> {
    loop {
        match time.saturating_sub(now()?) {
            0 => return Ok(String::new()),
            1..=MOST_WAIT => thread::sleep(Duration::from_millis(20)),
            _ => return Ok(format!(
                "\nthe entry is ahead of the clock. An edit in another program can be lost in a merge. Wait until after {} UTC.",
                stamp(time),
            )),
        }
    }
}

/// Opens what was written, as the next program will, and compares it with what was to be written.
fn check(written: &[u8], expected: Document, secret: &Secret) -> Result<(), String> {
    std::alloc::release_kept();
    let opened = open(written, secret, &Limits::USUAL).map_err(|_| "the new file can't be opened again, so it was not used")?;
    let content = read_content(&opened.content).map_err(|_| "the new file can't be read again, so it was not used")?;
    std::alloc::release_kept();
    expected.read_back(&content).map(|_| ()).map_err(|_| "the new file differs or can't be read again, so it was not used".to_string())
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

fn the_group(vault: &Vault, marks: &ProtectedNames, path: &[u8]) -> Result<usize, Failure> {
    match groups_at(vault, marks, path).as_slice() {
        [index] => Ok(*index),
        [] => Err(Failure { message: "there is no such group".to_string(), status: NOT_FOUND }),
        _ => Err(Failure { message: "more than one group has this path".to_string(), status: NOT_FOUND }),
    }
}

fn the_row(vault: &Vault, marks: &ProtectedNames, mut rows: Vec<Row>, selector: &Selector, reveal: bool) -> Result<(Row, String), Failure> {
    // A number alone requires neither path matching nor a list of alternatives.
    // Never ignore a second selector, even when the paths are too long.
    if let (Some(number), None) = (selector.number, &selector.text) {
        if !has_short_paths(vault, marks) {
            let row = rows.into_iter().find(|row| row.number == number).ok_or_else(nothing_found)?;
            return Ok((row, format!("entry {number} (paths over 64 MiB omitted)")));
        }
    } else {
        needs_short_paths(vault, marks)?;
    }
    let failure = |message: String| Failure { message, status: NOT_FOUND };
    if let Some(number) = selector.number {
        rows.retain(|row| row.number == number);
    }
    if let Some(text) = &selector.text {
        if let (Some(number), [row]) = (selector.number, rows.as_slice()) {
            let entry = &vault.entries[row.index];
            if !is_printed_as(vault, marks, entry, text) {
                return Err(failure(format!("the entry with the number {number} is another one: {}", printed_path(vault, marks, entry))));
            }
        } else {
            rows = named(vault, marks, &rows, text).ok_or_else(|| failure(
                "no such path. Some group names are hidden. Check `list` and use `--number N`".to_string()
            ))?;
            if is_label(text) {
                return Err(failure("this stands for a title that is not printed. Take the entry with `--number N`".to_string()));
            }
        }
    }
    match rows.as_slice() {
        [] => Err(nothing_found()),
        [row] => {
            // Only the successful selection may use --reveal, never the diagnostics above or below.
            let entry = &vault.entries[row.index];
            Ok((*row, path(vault, marks, entry.group, &entry.fields, reveal)))
        }
        _ => {
            let mut message = "more than one entry is meant. Take one with `--number N`:".to_string();
            each_line(vault, marks, &rows, |line| {
                message.push('\n');
                message.push_str(&line);
                Ok(())
            })?;
            Err(failure(message))
        }
    }
}

// A failed write can repeat the full save report on standard error.
fn save_label(row: Row, path: String) -> String {
    if path.len() > listing::MOST_PATHS / 2 {
        format!("entry {} (path too long to report twice)", row.number)
    } else {
        path
    }
}

fn nothing_found() -> Failure {
    Failure { message: "there is no such entry".to_string(), status: NOT_FOUND }
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}
