//! What the program is asked to do.

use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

pub const USAGE: &str = "\
usage: kdbx_cli list [OPTIONS] FILE
       kdbx_cli find [OPTIONS] FILE TEXT
       kdbx_cli show [OPTIONS] [--reveal] [--history] FILE ENTRY
       kdbx_cli add [OPTIONS] [--group PATH] [--user-name TEXT] [--url TEXT] [--generate] FILE TITLE
       kdbx_cli edit [OPTIONS] [--title TEXT] [--user-name TEXT] [--url TEXT] [--password | --generate] FILE ENTRY
       kdbx_cli remove [OPTIONS] FILE ENTRY
       kdbx_cli generate [--length N]

FILE is a KeePass file of version 4.0 or 4.1.
TEXT of `find` is looked for in paths, in all fields but the hidden ones, and in the names of attachments. Capitals and
small letters are the same, character by character.
ENTRY is a title or a path, as `list` prints it. A path of exactly one entry goes before a title. `--number N`, the number that
`list` and `find` print, can stand in its place, or beside it, and then both have to fit. Numbers are good until the next change
of the file, also by a sync. What follows `--` is no option.
Protected fields and `Password` are hidden. An entry with a protected title has only its number, and so has one with two
titles. `(protected)` and `(more than one title)` stand for these, so a title that ends in one of them needs its number too.
`show` says on the standard error if a value only refers to another entry, by {REF:...}. It does not say if an entry has expired.
A path cannot tell you whether an entry is in the recycle bin. A merge can leave two groups with that name.

options: --key-file PATH  the key file that belongs to the password
         --no-password    the file has no password, only a key file
         --number N       the entry with this number, and with this title or path if that is given too
         --reveal         print hidden values too, such as the password
         --history        print the earlier versions of the entry too, and their earlier versions
         --group PATH     add the entry to this group, and not to the outermost one
         --password       change the password of the entry
         --generate       draw the password of the entry at random
         --length N       draw this many characters, 20 if it isn't said. Each is one of 64: letters, digits, `-` and `_`
         --help           print this

The password of the file is the first line of the input, and may end at EOF. A new one of an entry is a line of its own.
End it with LF or CRLF: an empty or unfinished line is refused, and spaces stay. No password is taken as an argument, since
other programs can see those. A terminal has to hide what is typed: `kdbx.sh` beside this program sees to that.
`add`, `edit` and `remove` refuse an input that goes on behind these lines, as with a password of two lines the second would
be taken for the new one. So they wait until the input ends, as long as another program keeps it open. A program such as
`pass show` prints notes below the password. Take its first line: `file_password=$(pass show NAME | head -n 1)`.

`add`, `edit` and `remove` write a new file, open it again and compare, and only then give it the name of the old one. The old
file stays beside it, as FILE.20261225-062001.bak with the time of the save in UTC. No save replaces or removes such a file, so
old versions and old passwords are there until you delete them. Each opens with the password that FILE had then. If that got
out, a new one protects neither these files nor their copies in a cloud. `edit` keeps the entry as it was among its earlier
versions, as many as the file wants, and says how many went. It writes nothing if all is so already. `remove` moves the
entry to the recycle bin.

Close all other editors of the file and pause what syncs it, before you change it. Two saves at the same time can go unseen,
even with status 0. After status 4 or an interruption, copy FILE, each FILE.*.bak and each hidden .FILE.saving-... first.
A hidden file can hold this change, the old file, another save or only part of a file. Open the copies before you try again,
or a second `add` makes a second entry. If FILE is gone, give a copy of the right one the name. A save, and an edit that
changes nothing, name such files and leave them there: delete them when you have what you need.

A merge in KeePassXC can lose a password, an earlier version or an attachment without a word, also with right clocks. So keep
both copies until you have compared every changed entry in them and in the merged file, by `show --history --reveal`. An entry
that changes gets a later time than it had. If `edit` or `remove` says that it is ahead of the clock, a change of this entry
in another program can be lost in a merge until then.

Control characters are printed as \\u{...}, bytes that are no UTF-8 as \\x{...}, and then a backslash as two. In paths and
names a backslash is always printed as two, in values only behind the word `escaped`.

ends with 0  it was done
          1  nothing was found, more than one entry, or one that has another number
          2  this command did not save FILE
          3  the file could not be opened with this key
          4  names changed and the save or its report failed, so check FILE and its copies before retrying";

const USUAL_LENGTH: usize = 20;
const MOST_LENGTH: usize = 1024;

pub enum Request {
    Help,
    Generate { length: usize },
    Open(Call),
}

pub struct Call {
    pub task: Task,
    pub file: PathBuf,
    pub key_file: Option<PathBuf>,
    pub has_password: bool,
}

impl Call {
    /// Whether the input has the password of an entry behind that of the file.
    pub fn reads_new_password(&self) -> bool {
        match &self.task {
            Task::Add { values, .. } | Task::Edit { values, .. } => values.password == NewPassword::FromInput,
            _ => false,
        }
    }
}

pub enum Task {
    List,
    Find(Vec<u8>),
    Show { entry: Selector, reveals: bool, with_history: bool },
    /// `group` is a path as it is printed. `None` is the outermost group.
    Add { group: Option<Vec<u8>>, title: Vec<u8>, values: Values },
    Edit { entry: Selector, title: Option<Vec<u8>>, values: Values },
    Remove(Selector),
}

/// New values for an entry.
pub struct Values {
    pub user_name: Option<Vec<u8>>,
    pub url: Option<Vec<u8>>,
    pub password: NewPassword,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum NewPassword {
    AsItWas,
    FromInput,
    Generated { length: usize },
}

/// How the user names an entry: in one of these ways, or in both, which have to fit.
pub struct Selector {
    /// Counted from 1 in the list.
    pub number: Option<usize>,
    /// A title or a path, as they are printed.
    pub text: Option<Vec<u8>>,
}

/// The options, each of which only some commands take. What a command takes out is `None` or `false` afterwards.
#[derive(Default)]
struct Options {
    number: Option<usize>,
    length: Option<usize>,
    group: Option<Vec<u8>>,
    title: Option<Vec<u8>>,
    user_name: Option<Vec<u8>>,
    url: Option<Vec<u8>>,
    reveals: bool,
    with_history: bool,
    asks: bool,
    generates: bool,
}

impl Options {
    fn is_used_up(&self) -> bool {
        let has_text = self.group.is_some() || self.title.is_some() || self.user_name.is_some() || self.url.is_some();
        let has_flag = self.reveals || self.with_history || self.asks || self.generates;
        !has_text && !has_flag && self.number.is_none() && self.length.is_none()
    }

    fn selector(&mut self, text: &mut Option<Vec<u8>>) -> Option<Selector> {
        let selector = Selector { number: self.number.take(), text: text.take() };
        if selector.number.is_some() || selector.text.is_some() { Some(selector) } else { None }
    }

    fn length(&mut self) -> Option<usize> {
        let length = self.length.take().unwrap_or(USUAL_LENGTH);
        if (1..=MOST_LENGTH).contains(&length) { Some(length) } else { None }
    }

    fn values(&mut self, otherwise: NewPassword) -> Option<Values> {
        let password = match (std::mem::take(&mut self.asks), std::mem::take(&mut self.generates)) {
            (false, false) => otherwise,
            (true, false) => NewPassword::FromInput,
            (false, true) => NewPassword::Generated { length: self.length()? },
            (true, true) => return None,
        };
        Some(Values { user_name: self.user_name.take(), url: self.url.take(), password })
    }
}

/// `None` if the program doesn't take these arguments.
pub fn request(arguments: Vec<OsString>) -> Option<Request> {
    let (mut key_file, mut has_password) = (None, true);
    let mut options = Options::default();
    let mut words = Vec::new();
    let mut rest = arguments.into_iter();
    while let Some(argument) = rest.next() {
        let mut text = || rest.next().map(|word| word.as_bytes().to_vec());
        match argument.as_bytes() {
            b"--help" => return Some(Request::Help),
            b"--key-file" => key_file = Some(PathBuf::from(rest.next()?)),
            b"--no-password" => has_password = false,
            b"--number" => options.number = Some(rest.next()?.to_str()?.parse().ok()?),
            b"--length" => options.length = Some(rest.next()?.to_str()?.parse().ok()?),
            b"--group" => options.group = Some(text()?),
            b"--title" => options.title = Some(text()?),
            b"--user-name" => options.user_name = Some(text()?),
            b"--url" => options.url = Some(text()?),
            b"--reveal" => options.reveals = true,
            b"--history" => options.with_history = true,
            b"--password" => options.asks = true,
            b"--generate" => options.generates = true,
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
    if command.as_bytes() == b"generate" {
        let length = options.length()?;
        let is_all = words.next().is_none() && options.is_used_up() && key_file.is_none() && has_password;
        return is_all.then_some(Request::Generate { length });
    }

    let file = PathBuf::from(words.next()?);
    let mut text = words.next().map(|word| word.as_bytes().to_vec());
    if words.next().is_some() || (!has_password && key_file.is_none()) {
        return None;
    }
    let task = match command.as_bytes() {
        b"list" => Task::List,
        b"find" => Task::Find(text.take()?),
        b"show" => Task::Show {
            entry: options.selector(&mut text)?,
            reveals: std::mem::take(&mut options.reveals),
            with_history: std::mem::take(&mut options.with_history),
        },
        // It has a password in any case, so `--password` would say nothing.
        b"add" if !options.asks => {
            Task::Add { title: text.take()?, group: options.group.take(), values: options.values(NewPassword::FromInput)? }
        }
        b"edit" => {
            let entry = options.selector(&mut text)?;
            let (title, values) = (options.title.take(), options.values(NewPassword::AsItWas)?);
            let has_text = title.is_some() || values.user_name.is_some() || values.url.is_some();
            if !has_text && values.password == NewPassword::AsItWas {
                return None;
            }
            Task::Edit { entry, title, values }
        }
        b"remove" => Task::Remove(options.selector(&mut text)?),
        _ => return None,
    };
    if text.is_some() || !options.is_used_up() {
        return None;
    }
    Some(Request::Open(Call { task, file, key_file, has_password }))
}
