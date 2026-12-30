//! What the program is asked to do.

use super::shown::shown;
use std::ffi::OsString;
use std::os::unix::ffi::OsStrExt;
use std::path::PathBuf;

pub const USAGE: &str = "\
usage: kdbx_cli list [OPTIONS] [--numbers] FILE
       kdbx_cli lost [OPTIONS] FILE
       kdbx_cli lost [--all] [OPTIONS] A [OPTIONS] B ... [OPTIONS] MERGED
       kdbx_cli find [OPTIONS] FILE TEXT
       kdbx_cli show [OPTIONS] [--reveal] [--history] FILE ENTRY
       kdbx_cli add [OPTIONS] [--group PATH] [--user-name TEXT] [--url TEXT] [--generate] FILE TITLE
       kdbx_cli edit [OPTIONS] [--title TEXT] [--user-name TEXT] [--url TEXT] [--password | --generate] FILE ENTRY
       kdbx_cli remove [OPTIONS] FILE ENTRY
       kdbx_cli generate [--length N]

`lost` checks fields and attachments individually and together, including history, for one merge.
With one file it looks for values put back, live IDs marked deleted and newly empty
or missing passwords or one-time code secrets. An empty attachment also counts if
the previous version had data under the same name.
Give A and B as they were before it, then the separate result. Supply file passwords in order, even when equal.
Check each merge with its own originals. See `lost --help` for file options and statuses.

FILE is a KeePass file of version 4.0 or 4.1.
`add` needs an existing file. Create a new one in KeePassXC and choose KDBX 4.
TEXT of `find` is looked for in paths, in all fields but the hidden ones, and in the names of attachments. Capitals and
small letters are the same, character by character.
ENTRY is a title or a path, as `list` prints it. For `2  Work/Mail` use `show FILE Work/Mail` or `show FILE --number 2`.
A path of exactly one entry goes before a title. `--number N`, the number that `list` and `find` print, can stand in its
place, or beside it, and then both have to fit. Numbers are good until the next change of the file, also by a sync.
What follows `--` is no option.
Protected group, field and attachment names are hidden from output and search. Use `show --reveal FILE --number N`
in a private terminal to see them along with passwords. With a hidden group in a path, use the full listed path
or the number for titles containing a slash. Protected values and `Password` are hidden by default.
An entry with a protected title has only its number, and so has one with two
titles. `(protected)` and `(more than one title)` stand for these, so a title that ends in one of them needs its number too.
`show` says on the standard error if a value only refers to another entry, by {REF:...}. It does not say if an entry has expired.
A path cannot tell you whether an entry is in the recycle bin. A merge can leave two groups with that name.

options: --key-file PATH  the key file that belongs to the password
         --no-password    the file has no password, only a key file
         --numbers        list only numbers. If paths exceed 64 MiB, use this and then show FILE --number N
         --number N       the entry with this number, and with this title or path if that is given too
         --reveal         print hidden names and text values too, including passwords
         --history        print the earlier versions of the entry too, and their earlier versions
         --group PATH     add the entry to this group, and not to the outermost one
         --password       change the password of the entry
         --generate       draw the password of the entry at random
         --length N       draw this many characters, 20 if it isn't said. Each is one of 64: letters, digits, `-` and `_`
         --help           print this
         --version        print the name and the version

The password of the file is the first line of the input, and may end at EOF. A new one of an entry is a line of its own.
End it with LF or CRLF: an empty or unfinished line is refused, and spaces stay. No password is taken as an argument, since
other programs can see those. A terminal has to hide what is typed: `kdbx.sh` beside this program sees to that.
At a terminal a new entry password can have at most 4094 bytes. For longer ones use a pipe.
Outside a terminal, `lost`, `add`, `edit` and `remove` wait for EOF after the last password and refuse extra input.
With no password to read they leave input alone. In Bash, take only the password and stop if `pass show` fails:
`file_password=$(set -o pipefail && pass show NAME | sed -n '1p') || exit 1`.

`add`, `edit` and `remove` write a new file, open it again and compare, and only then give it the name of the old one. The old
file stays beside it, as FILE.20261225-062001.bak with the time of the save in UTC. No save replaces or removes such a file, so
old versions and old passwords are there until you delete them. Each opens with the password that FILE had then. If that got
out, a new one protects neither these files nor their copies in a cloud. `edit` keeps the entry as it was among its earlier
versions, as many as the file wants, and says how many went. If the one just replaced went too, as with an attachment above
the limit in bytes, only that .bak has the old password. It writes nothing if all is so already. `remove` moves the entry to
the recycle bin.

Close all other editors of the file and pause what syncs it, before you change it. Two saves at the same time can go unseen,
even with status 0. After status 4 or an interruption, copy FILE, each FILE.*.bak and each hidden .FILE.saving-... first.
A hidden file can hold this change, the old file, another save or only part of a file. Open the copies before you try again,
or a second `add` makes a second entry. If FILE is gone, give a copy of the right one the name. A save, and an edit that
changes nothing, name such files and leave them there: delete them when you have what you need.

A merge in KeePassXC can lose a password, an earlier version or an attachment without a word, also with right clocks. So keep
both originals outside sync. Use `lost A B MERGED` to check current and earlier versions. An edit advances the entry's
own modification time. A move also advances its last move time. If the entry itself is ahead of the clock, a change in
another program can lose until then. History does not set the time.
If `edit` or `remove` warns about history, a copy with that version current can bring back the old password.
If it wins, set the desired password on a fresh copy of the result with KeePassXC. Check the copy and use it
to replace all working files without another merge.

In paths and names, control characters appear as \\u{...}, bytes outside UTF-8 as \\x{...} and each backslash as two.
A text value marked `escaped` uses the same escapes within each line. Other text values keep their backslashes.
Even with `--reveal`, a value outside UTF-8 shows only its byte count.

For commands other than `lost` the program
ends with 0  it was done
          1  nothing was found, more than one entry, or one that has another number
          2  this command did not save FILE
          3  the file could not be opened with this key
          4  names changed and the save or its report failed, so check FILE and its copies before retrying";

const USUAL_LENGTH: usize = 20;
const MOST_LENGTH: usize = 1024;

pub enum Request {
    Help,
    Version,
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
    Numbers,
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
    numbers: bool,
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
    /// One that the command left.
    fn left(&self) -> Option<&'static str> {
        let given = [
            (self.group.is_some(), "--group"),
            (self.title.is_some(), "--title"),
            (self.user_name.is_some(), "--user-name"),
            (self.url.is_some(), "--url"),
            (self.reveals, "--reveal"),
            (self.with_history, "--history"),
            (self.asks, "--password"),
            (self.generates, "--generate"),
            (self.numbers, "--numbers"),
            (self.number.is_some(), "--number"),
            (self.length.is_some(), "--length"),
        ];
        given.into_iter().find(|it| it.0).map(|it| it.1)
    }

    fn selector(&mut self, text: &mut Option<Vec<u8>>) -> Result<Selector, String> {
        let selector = Selector { number: self.number.take(), text: text.take() };
        if selector.number.is_some() || selector.text.is_some() { Ok(selector) } else { Err(missing("ENTRY")) }
    }

    fn length(&mut self) -> Result<usize, String> {
        let length = self.length.take().unwrap_or(USUAL_LENGTH);
        if (1..=MOST_LENGTH).contains(&length) { Ok(length) } else { Err(format!("`--length` goes from 1 to {MOST_LENGTH}")) }
    }

    fn values(&mut self, otherwise: NewPassword) -> Result<Values, String> {
        let password = match (std::mem::take(&mut self.asks), std::mem::take(&mut self.generates)) {
            (false, false) => otherwise,
            (true, false) => NewPassword::FromInput,
            (false, true) => NewPassword::Generated { length: self.length()? },
            (true, true) => return Err("only one of `--password` and `--generate` can be given".to_string()),
        };
        Ok(Values { user_name: self.user_name.take(), url: self.url.take(), password })
    }
}

fn missing(what: &str) -> String {
    format!("{what} is missing")
}

/// What is asked for, or why the program doesn't take these arguments.
pub fn request(arguments: Vec<OsString>) -> Result<Request, String> {
    let (mut key_file, mut has_password) = (None, true);
    let mut options = Options::default();
    let mut words = Vec::new();
    let mut rest = arguments.into_iter();
    while let Some(argument) = rest.next() {
        let name = shown(argument.as_bytes());
        let mut value = || rest.next().ok_or_else(|| format!("`{name}` needs a value behind it"));
        let count = |word: OsString| word.to_str().and_then(|it| it.parse().ok()).ok_or_else(|| format!("`{name}` needs a number"));
        match argument.as_bytes() {
            b"--help" => return Ok(Request::Help),
            b"--version" => return Ok(Request::Version),
            b"--key-file" => key_file = Some(PathBuf::from(value()?)),
            b"--no-password" => has_password = false,
            b"--numbers" => options.numbers = true,
            b"--number" if options.number.is_some() => return Err("give `--number` only once".to_string()),
            b"--number" => options.number = Some(count(value()?)?),
            b"--length" => options.length = Some(count(value()?)?),
            b"--group" if options.group.is_some() => return Err("give `--group` only once".to_string()),
            b"--group" => options.group = Some(bytes(value()?)),
            b"--title" => options.title = Some(bytes(value()?)),
            b"--user-name" => options.user_name = Some(bytes(value()?)),
            b"--url" => options.url = Some(bytes(value()?)),
            b"--reveal" => options.reveals = true,
            b"--history" => options.with_history = true,
            b"--password" => options.asks = true,
            b"--generate" => options.generates = true,
            b"--" => {
                words.extend(rest);
                break;
            }
            [b'-', _, ..] => return Err(format!("there is no option `{name}`. If it is a file or a title, put `--` before it")),
            _ => words.push(argument),
        }
    }

    let mut words = words.into_iter();
    let command = words.next().ok_or_else(|| missing("the command"))?;
    let name = shown(command.as_bytes());
    let left = |options: &Options| options.left().map_or(Ok(()), |it| Err(format!("`{name}` doesn't take `{it}` here")));
    if command.as_bytes() == b"generate" {
        let length = options.length()?;
        left(&options)?;
        if words.next().is_some() || key_file.is_some() || !has_password {
            return Err("`generate` takes only `--length`".to_string());
        }
        return Ok(Request::Generate { length });
    }
    if command.as_bytes() == b"create" {
        return Err("to create a file, use KeePassXC and choose KDBX 4. `add` puts an entry in an existing file".to_string());
    }
    if !matches!(command.as_bytes(), b"list" | b"find" | b"show" | b"add" | b"edit" | b"remove") {
        return Err(format!("there is no command `{name}`"));
    }

    let file = PathBuf::from(words.next().ok_or_else(|| missing("FILE"))?);
    let mut text = words.next().map(bytes);
    if words.next().is_some() {
        return Err("there are too many words. One with spaces needs quotes".to_string());
    }
    if !has_password && key_file.is_none() {
        return Err("`--no-password` needs `--key-file`".to_string());
    }
    let task = match command.as_bytes() {
        b"list" if std::mem::take(&mut options.numbers) => Task::Numbers,
        b"list" => Task::List,
        b"find" => Task::Find(text.take().ok_or_else(|| missing("TEXT"))?),
        b"show" => Task::Show {
            entry: options.selector(&mut text)?,
            reveals: std::mem::take(&mut options.reveals),
            with_history: std::mem::take(&mut options.with_history),
        },
        b"add" => {
            if options.asks {
                return Err("omit `--password` with `add`. It reads the entry password unless you use `--generate`".to_string());
            }
            let title = text.take().ok_or_else(|| missing("TITLE"))?;
            Task::Add { title, group: options.group.take(), values: options.values(NewPassword::FromInput)? }
        }
        b"edit" => {
            let entry = options.selector(&mut text)?;
            let (title, values) = (options.title.take(), options.values(NewPassword::AsItWas)?);
            let has_text = title.is_some() || values.user_name.is_some() || values.url.is_some();
            if !has_text && values.password == NewPassword::AsItWas {
                return Err("`edit` needs what to change: `--title`, `--user-name`, `--url`, `--password` or `--generate`".to_string());
            }
            Task::Edit { entry, title, values }
        }
        _ => Task::Remove(options.selector(&mut text)?),
    };
    left(&options)?;
    if text.is_some() {
        return Err(format!("`{name}` takes only FILE"));
    }
    Ok(Request::Open(Call { task, file, key_file, has_password }))
}

fn bytes(word: OsString) -> Vec<u8> {
    word.as_bytes().to_vec()
}
