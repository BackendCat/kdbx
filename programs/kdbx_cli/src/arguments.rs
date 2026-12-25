//! What the program is asked to do.

use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

pub const USAGE: &str = "\
usage: kdbx_cli list [OPTIONS] FILE
       kdbx_cli find [OPTIONS] FILE TEXT
       kdbx_cli show [OPTIONS] [--reveal] [--history] FILE ENTRY
       kdbx_cli show [OPTIONS] [--reveal] [--history] --number N FILE

FILE is a KeePass file of version 4.0 or 4.1. Nothing is written into it.
TEXT is looked for in paths, in all fields but the protected ones, and in the names of attachments. Capitals and small
letters are the same, character by character.
ENTRY is a title or a path, as `list` prints it. N is the number that `list` and `find` print in front of it.
What follows `--` is no option.

options: --key-file PATH  the key file that belongs to the password
         --no-password    the file has no password, only a key file
         --number N       show the entry with this number
         --reveal         print protected values too, such as the password
         --history        print the earlier versions of the entry too, and their earlier versions
         --help           print this

The password is the first line of the input. A terminal has to hide what is typed: `kdbx.sh` beside this program sees to
that.
Control characters are printed as \\u{...}, and then a backslash as two. In paths and names a backslash is always printed as
two, in values only behind the word `escaped`.

ends with 0  it was done
          1  nothing was found, or more than one entry
          2  it was not done, and the standard error says why
          3  the password or the key file is wrong";

pub enum Request {
    Help,
    Read(Call),
}

pub struct Call {
    pub task: Task,
    pub file: PathBuf,
    pub key_file: Option<PathBuf>,
    pub has_password: bool,
}

pub enum Task {
    List,
    Find(Vec<u8>),
    Show { entry: Selector, reveals: bool, with_history: bool },
}

/// How the user names an entry.
pub enum Selector {
    /// A title or a path, as they are printed.
    Printed(Vec<u8>),
    /// Counted from 1 in the list.
    Number(usize),
}

/// `None` if the program doesn't take these arguments.
pub fn request(arguments: Vec<OsString>) -> Option<Request> {
    let (mut key_file, mut has_password, mut reveals, mut with_history) = (None, true, false, false);
    let mut number = None;
    let mut words = Vec::new();
    let mut rest = arguments.into_iter();
    while let Some(argument) = rest.next() {
        match argument.as_bytes() {
            b"--help" => return Some(Request::Help),
            b"--key-file" => key_file = Some(PathBuf::from(rest.next()?)),
            b"--no-password" => has_password = false,
            b"--number" => number = Some(rest.next()?.to_str()?.parse().ok()?),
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
    let command = words.next()?;
    let file = PathBuf::from(words.next()?);
    let text = words.next().map(|word| word.as_bytes().to_vec());
    if words.next().is_some() || (!has_password && key_file.is_none()) {
        return None;
    }
    let only_for_show = reveals || with_history || number.is_some();
    let task = match (command.as_bytes(), text, number) {
        (b"list", None, _) if !only_for_show => Task::List,
        (b"find", Some(text), _) if !only_for_show => Task::Find(text),
        (b"show", Some(text), None) => Task::Show { entry: Selector::Printed(text), reveals, with_history },
        (b"show", None, Some(number)) => Task::Show { entry: Selector::Number(number), reveals, with_history },
        _ => return None,
    };
    Some(Request::Read(Call { task, file, key_file, has_password }))
}
