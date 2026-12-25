//! Looks into a KeePass file: lists its entries, finds and shows them. It only reads.

mod password;
mod shown;

use kdbx::{Entry, Error, Excess, Feature, Limits, Place, Secret, Vault, open, read_content, read_vault};
use password::password;
use shown::{contains, shown};
use std::env;
use std::ffi::OsString;
use std::io::{self, BufWriter, Write};
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;
use std::process::ExitCode;

const USAGE: &str = "\
usage: kdbx_cli list [OPTIONS] FILE
       kdbx_cli find [OPTIONS] FILE TEXT
       kdbx_cli show [OPTIONS] [--reveal] [--history] FILE ENTRY

FILE is a KeePass file of version 4.0 or 4.1. Nothing is written into it.
TEXT is looked for in paths, in all fields but the protected ones, and in the names of attachments, in capitals or small
letters.
ENTRY is a title, a path as `list` prints it, or the number in front of it.
What follows `--` is no option.

options: --key-file PATH  the key file that belongs to the password
         --no-password    the file has no password, only a key file
         --reveal         print protected values too, such as the password
         --history        print the earlier versions of the entry too

The password is the first line of the input. A terminal has to hide what is typed: `kdbx.sh` beside this program sees to
that. Control characters are printed as \\u{...}, also in a password.

ends with 0  it was done
          1  nothing was found, or more than one entry
          2  it was not done, and the standard error says why
          3  the password or the key file is wrong";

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

struct Call {
    command: String,
    file: PathBuf,
    /// The text or the entry to look for.
    wanted: Option<Vec<u8>>,
    key_file: Option<PathBuf>,
    has_password: bool,
    reveals: bool,
    with_history: bool,
}

fn main() -> ExitCode {
    let arguments: Vec<OsString> = env::args_os().skip(1).collect();
    if arguments.iter().take_while(|argument| *argument != "--").any(|argument| argument == "--help") {
        println!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    let result = match call(arguments) {
        Some(call) => run(&call),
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

/// `None` if the program doesn't take these arguments.
fn call(arguments: Vec<OsString>) -> Option<Call> {
    let (mut key_file, mut has_password, mut reveals, mut with_history) = (None, true, false, false);
    let mut words = Vec::new();
    let mut rest = arguments.into_iter();
    while let Some(argument) = rest.next() {
        match argument.as_bytes() {
            b"--key-file" => key_file = Some(PathBuf::from(rest.next()?)),
            b"--no-password" => has_password = false,
            b"--reveal" => reveals = true,
            b"--history" => with_history = true,
            b"--" => {
                words.extend(rest);
                break;
            }
            [b'-', _, ..] => return None,
            _ => words.push(argument),
        }
    }

    let mut words = words.into_iter();
    let command = words.next()?.into_string().ok()?;
    let file = PathBuf::from(words.next()?);
    let wanted = words.next().map(|word| word.as_bytes().to_vec());
    let is_right = match command.as_str() {
        "list" => wanted.is_none() && !reveals && !with_history,
        "find" => wanted.is_some() && !reveals && !with_history,
        "show" => wanted.is_some(),
        _ => false,
    };
    if !is_right || words.next().is_some() || (!has_password && key_file.is_none()) {
        return None;
    }
    Some(Call { command, file, wanted, key_file, has_password, reveals, with_history })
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

    let wanted = call.wanted.as_deref().unwrap_or_default();
    match call.command.as_str() {
        "list" => print(&lines_of(&vault, &current(&vault)))?,
        "find" => {
            let mut found = current(&vault);
            found.retain(|index| has_text(&vault, &vault.entries[*index], wanted));
            if found.is_empty() {
                return Err(nothing_found());
            }
            print(&lines_of(&vault, &found))?;
        }
        _ => print(&details(&vault, the_entry(&vault, wanted)?, call))?,
    }
    Ok(())
}

fn read(path: &PathBuf) -> Result<Vec<u8>, Failure> {
    std::fs::read(path).map_err(|error| Failure::from(format!("{}: {error}", shown(path.as_os_str().as_bytes()))))
}

/// The entries themselves, without their earlier versions.
fn current(vault: &Vault) -> Vec<usize> {
    (0..vault.entries.len()).filter(|index| vault.entries[*index].version_of.is_none()).collect()
}

fn field<'a>(entry: &'a Entry, name: &[u8]) -> &'a [u8] {
    entry.fields.iter().find(|field| field.name == name).map(|field| field.value.as_slice()).unwrap_or_default()
}

/// The names of the groups and the title, with `/` between them. The outermost group is left out, as it has them all.
fn path(vault: &Vault, entry: &Entry) -> Vec<u8> {
    let mut names = vec![field(entry, b"Title")];
    let mut group = &vault.groups[entry.group];
    while let Some(parent) = group.parent {
        names.push(group.name.as_slice());
        group = &vault.groups[parent];
    }
    names.reverse();
    names.join(&b'/')
}

/// A line for each entry: the number that `show` takes, and the path.
fn lines_of(vault: &Vault, indices: &[usize]) -> Vec<String> {
    let numbers = current(vault);
    let width = numbers.len().to_string().len();
    let mut lines = Vec::new();
    for (number, index) in (1..).zip(&numbers) {
        if indices.contains(index) {
            lines.push(format!("{number:width$}  {}", shown(&path(vault, &vault.entries[*index]))));
        }
    }
    lines
}

fn has_text(vault: &Vault, entry: &Entry, text: &[u8]) -> bool {
    let in_fields = entry.fields.iter().any(|field| {
        let is_own_name = !matches!(field.name.as_slice(), b"Title" | b"UserName" | b"Password" | b"URL" | b"Notes");
        (is_own_name && contains(&field.name, text)) || (!field.is_protected && contains(&field.value, text))
    });
    in_fields || contains(&path(vault, entry), text) || entry.attachments.iter().any(|attachment| contains(&attachment.name, text))
}

/// The one entry with this title, path or number.
fn the_entry(vault: &Vault, wanted: &[u8]) -> Result<usize, Failure> {
    let numbers = current(vault);
    let mut found: Vec<usize> = numbers.iter().copied().filter(|index| {
        let entry = &vault.entries[*index];
        field(entry, b"Title") == wanted || path(vault, entry) == wanted
    }).collect();
    let number = str::from_utf8(wanted).ok().and_then(|text| text.parse::<usize>().ok());
    if let (true, Some(number)) = (found.is_empty(), number) {
        found.extend(number.checked_sub(1).and_then(|place| numbers.get(place)));
    }

    match found.as_slice() {
        [] => Err(nothing_found()),
        [index] => Ok(*index),
        _ => {
            let lines = lines_of(vault, &found).join("\n");
            Err(Failure { message: format!("more than one entry is meant. Give a number:\n{lines}"), status: NOT_FOUND })
        }
    }
}

fn nothing_found() -> Failure {
    Failure { message: "there is no such entry".to_string(), status: NOT_FOUND }
}

fn details(vault: &Vault, index: usize, call: &Call) -> Vec<String> {
    let entry = &vault.entries[index];
    let mut lines = vec![shown(&path(vault, entry))];
    lines.extend(contents(vault, entry, call.reveals));

    let versions: Vec<&Entry> = vault.entries.iter().filter(|version| version.version_of == Some(index)).collect();
    if versions.is_empty() {
        return lines;
    }
    if !call.with_history {
        lines.push(format!("earlier versions: {}, which `--history` prints", versions.len()));
        return lines;
    }
    for (number, version) in (1..).zip(versions) {
        lines.push(format!("earlier version {number}"));
        lines.extend(contents(vault, version, call.reveals));
    }
    lines
}

fn contents(vault: &Vault, entry: &Entry, reveals: bool) -> Vec<String> {
    let mut lines = Vec::new();
    for field in &entry.fields {
        let name = shown(&field.name);
        if field.is_protected && !reveals {
            let state = if field.value.is_empty() { "(empty)" } else { "(hidden, `--reveal` prints it)" };
            lines.push(format!("  {name}: {state}"));
            continue;
        }
        let mut parts = field.value.split(|byte| *byte == b'\n').map(shown);
        lines.push(format!("  {name}: {}", parts.next().unwrap_or_default()));
        lines.extend(parts.map(|part| format!("    {part}")));
    }
    for attachment in &entry.attachments {
        let count = vault.binaries[attachment.binary].len();
        lines.push(format!("  attachment: {}, {count} bytes", shown(&attachment.name)));
    }
    lines
}

fn print(lines: &[String]) -> Result<(), Failure> {
    let mut out = BufWriter::new(io::stdout().lock());
    let written = lines.iter().try_for_each(|line| writeln!(out, "{line}")).and_then(|()| out.flush());
    written.map_err(|error| Failure::from(format!("the output can't be written: {error}")))
}

fn in_words(error: Error) -> String {
    let words = match error {
        Error::NotKeePass => "this is no KeePass file",
        Error::Version { major, minor } => {
            return format!("this is a KeePass file of version {major}.{minor}. Only 4.0 and 4.1 can be read");
        }
        Error::WrongKey => {
            "the password or the key file is wrong. (Or somebody changed the start of the file so that it looks whole.)"
        }
        Error::KeyFile => "the key file is one of KeePass, but it is damaged or of an unknown version",
        Error::Damaged(place) => {
            return format!("the file is damaged, so nothing of it is shown: {}", place_in_words(place));
        }
        Error::Unsupported(feature) => {
            let what = match feature {
                Feature::Twofish => "it is encrypted with Twofish",
                Feature::Cipher => "it is encrypted with an unknown cipher",
                Feature::Derivation => "its key is derived in an unknown way",
                Feature::Argon2 => "it uses Argon2 of the old version 0x10, or with a secret of its own",
                Feature::Compression => "it is packed in an unknown way",
                Feature::Gzip => "it is packed by gzip with optional fields in front",
                Feature::Stream => "its protected values are encrypted with another cipher than ChaCha20",
                Feature::MixedText => "its document has text in a place where KeePass writes none",
            };
            return format!("this file can't be read: {what}");
        }
        Error::TooCostly(excess) => {
            let what = match excess {
                Excess::Memory => "more than 1 GiB of memory for its key",
                Excess::Mixing => "Argon2 over more than 32 GiB for its key",
                Excess::Rounds => "more than 100 million rounds of AES for its key",
                Excess::Content => "more than 512 MiB for its content",
            };
            return format!("the file asks for {what}, which is refused");
        }
    };
    words.to_string()
}

fn place_in_words(place: Place) -> String {
    let words = match place {
        Place::Header => "its header is not what was written",
        Place::Block(number) => return format!("the password is right, and block {number} is not what was written"),
        Place::End => "there is something behind its end",
        Place::Packing => "the content can't be unpacked",
        Place::Fields => "the fields of the content don't fit together",
        Place::Document => "the document inside is not one that KeePass writes",
        Place::Protected => "a protected value can't be decrypted",
    };
    words.to_string()
}
