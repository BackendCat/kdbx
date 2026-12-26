//! How a changed file takes the place of the old one.
//!
//! Nothing that is on the disk is replaced here. The new file is written beside the old one and reaches the disk before the two
//! change their names with each other, so at every moment the name stands for a whole file. What had the name before gets one
//! of its own as a backup, whatever it is. Only the file that this program made is ever removed, and only as long as no name
//! was changed: after that another program may have it open. At the end the files are read again, and if one is not what it
//! should be, a person reads what each name holds.

use crate::renaming::{Renamed, exchange, rename_new};
use crate::rights::Rights;
use crate::shown::shown;
use kdbx::new_id;
use std::ffi::OsString;
use std::fs::{self, File, Metadata, OpenOptions, TryLockError};
use std::io::{self, ErrorKind, Read, Seek, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// The owner may write.
const WRITABLE: u32 = 0o200;
/// How many saves of one file in one second find a name for their backup.
const MOST_NAMES: u32 = 1000;

/// What stands behind the file's name in that of the new file, before 32 hexadecimal digits.
const SAVING: &str = ".saving-";

const THIS_CHANGE: &str = "this change";
const AS_OPENED: &str = "the file as it was opened";

/// Why a save did not end as it should.
pub enum Trouble {
    /// No name was changed, so the file is as it was.
    NotDone(String),
    /// Names were changed. The text says what failed and what each name holds, and a person has to look.
    Unclear(String),
}

impl From<String> for Trouble {
    fn from(message: String) -> Trouble {
        Trouble::NotDone(message)
    }
}

/// What there is beside the file after a save.
pub struct Saved {
    /// The file as it was.
    pub backup: PathBuf,
    /// The hidden files of earlier saves that were cut short.
    pub left_over: io::Result<Vec<PathBuf>>,
}

/// A file that is going to be changed.
pub struct Target {
    /// Without links, so that the file is changed and not a link to it.
    path: PathBuf,
    folder: PathBuf,
    /// While they have the database open, KeePassXC keeps `.FILE.lock` and KeePass can keep `FILE.lock`: beside the file, or beside
    /// the link to it.
    locks: [PathBuf; 4],
    pub old: Vec<u8>,
}

impl Target {
    /// Reads the file, if it can be changed and no other program has it open.
    pub fn read(path: &Path, key_path: Option<&Path>) -> Result<Target, String> {
        let real_path = fs::canonicalize(path).map_err(|error| at(path, &error))?;
        let folder = real_path.parent().ok_or("this is a folder")?.to_path_buf();
        let locks = [
            beside(&real_path, ".", ".lock"),
            beside(path, ".", ".lock"),
            beside(&real_path, "", ".lock"),
            beside(path, "", ".lock"),
        ];
        let mut target = Target { path: real_path, folder, locks, old: Vec::new() };

        let status = target.changeable()?;
        if let Some(key_path) = key_path {
            if identity(&fs::metadata(key_path).map_err(|error| at(key_path, &error))?) == identity(&status) {
                return Err("the key file and the database are the same file".to_string());
            }
        }
        target.old = fs::read(&target.path).map_err(|error| at(&target.path, &error))?;
        target.refuse_if_open()?;
        Ok(target)
    }

    /// Puts a new file in the place of the old one, and tells which name the old one has then. `check` says what is wrong
    /// with the new one, once it is written and read again. `now` is in seconds since 1970.
    pub fn replace(&self, new: &[u8], now: u64, check: impl FnOnce(&[u8]) -> Result<(), String>) -> Result<Saved, Trouble> {
        let folder = self.lock_folder()?;
        let id = new_id().map_err(|_| "the system gives no random bytes".to_string())?;
        let digits: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
        let made = beside(&self.path, ".", &format!("{SAVING}{digits}"));

        self.changeable()?;
        let rights = self.rights()?;
        let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&made).map_err(|error| at(&made, &error))?;
        let own = identity(&file.metadata().map_err(|error| format!("{}. This empty file is left over", at(&made, &error)))?);
        let is_ready = write_whole(&mut file, new, &rights).map_err(|error| at(&made, &error)).and_then(|()| {
            if !File::open(&made).and_then(|copy| same_bytes(&copy, new)).map_err(|error| at(&made, &error))? {
                return Err("the new file reads otherwise than it was written, so it was not used".to_string());
            }
            check(new)?;
            self.changeable()?;
            self.refuse_if_open()?;
            self.still_current()?;
            let given = Rights::of(&file).map_err(|error| at(&made, &error))?;
            if given != rights || self.rights()? != rights {
                return Err(format!("others may do another thing with the new file than with {}, so it was not used", shown_path(&self.path)));
            }
            exchange(&made, &self.path).map_err(|error| failed("the exchange of the two files", &self.path, &error))
        });
        let is_exchanged = is_ready.map_err(|reason| reason + &removed(&made, own))?;

        if !is_exchanged {
            // Find out whether this folder can be synced while the original still has its name.
            folder.sync_all().map_err(|error| failed("waiting for the disk", &self.folder, &error) + &removed(&made, own))?;
        }
        let mut errors = Vec::new();
        let backup = match self.back_up(if is_exchanged { &made } else { &self.path }, &stamp(now)) {
            Ok(backup) => Some(backup),
            Err(reason) if !is_exchanged => return Err(Trouble::NotDone(reason + &removed(&made, own))),
            Err(reason) => {
                errors.push(reason);
                None
            }
        };
        if !is_exchanged {
            // FILE is absent. Wait for the backup name before giving the new file its final name.
            if let Err(error) = folder.sync_all() {
                errors.push(failed("waiting for the backup", &self.folder, &error));
            } else if let Err(error) = rename_new(&made, &self.path).and_then(or_taken) {
                errors.push(failed("naming the new file", &self.path, &error));
            }
        }
        errors.extend(folder.sync_all().err().map(|error| failed("waiting for the disk", &self.folder, &error)));
        let backup = self.look_again(&made, backup, new, errors)?;
        Ok(Saved { backup, left_over: self.left_over() })
    }

    /// Even "already so" must still be true after the password was typed. A failed scan is only a warning.
    pub fn unchanged(&self) -> Result<io::Result<Vec<PathBuf>>, String> {
        let _folder = self.lock_folder()?;
        self.still_current()?;
        Ok(self.left_over())
    }

    fn still_current(&self) -> Result<(), String> {
        if !File::open(&self.path).and_then(|file| same_bytes(&file, &self.old)).map_err(|error| at(&self.path, &error))? {
            return Err(format!("{} changed meanwhile, so it was left as it is", shown_path(&self.path)));
        }
        Ok(())
    }

    fn lock_folder(&self) -> Result<File, String> {
        let folder = File::open(&self.folder).map_err(|error| at(&self.folder, &error))?;
        // This keeps out another save by this program. Others don't look at it.
        match folder.try_lock() {
            Ok(()) => Ok(folder),
            Err(TryLockError::WouldBlock) => Err("this folder is locked, as it is during another save. Nothing was changed".to_string()),
            Err(TryLockError::Error(error)) => Err(at(&self.folder, &error)),
        }
    }

    /// The hidden files of saves by this program that were cut short. While the folder is locked, no such save is running.
    fn left_over(&self) -> io::Result<Vec<PathBuf>> {
        let start = beside(&self.path, ".", SAVING);
        let start = start.file_name().unwrap_or_default().as_bytes();
        let mut paths = Vec::new();
        for entry in fs::read_dir(&self.folder)? {
            let entry = entry?;
            let name = entry.file_name();
            let digits = name.as_bytes().strip_prefix(start).unwrap_or_default();
            if digits.len() == 32 && digits.iter().all(u8::is_ascii_hexdigit) {
                paths.push(entry.path());
            }
        }
        paths.sort();
        Ok(paths)
    }

    /// Gives a file the first name for a backup that nothing has.
    fn back_up(&self, displaced: &Path, stamp: &str) -> Result<PathBuf, String> {
        for number in 1..=MOST_NAMES {
            let count = if number == 1 { String::new() } else { format!("-{number}") };
            let backup = beside(&self.path, "", &format!(".{stamp}{count}.bak"));
            match rename_new(displaced, &backup) {
                Ok(Renamed::Done) => return Ok(backup),
                Ok(Renamed::IsTaken) => {}
                Err(error) => return Err(failed("naming the backup", &backup, &error)),
            }
        }
        Err("no name is free for a backup".to_string())
    }

    /// Reads all files of a save. Another program may have replaced one, or have written to one that it had open. Nobody can
    /// see what comes later than this look.
    fn look_again(&self, made: &Path, backup: Option<PathBuf>, new: &[u8], mut errors: Vec<String>) -> Result<PathBuf, Trouble> {
        // Keep the same open file for both comparisons. Each match
        // requires every byte and EOF, even if a writer changed its size.
        let found = |path: &Path| match File::open(path).and_then(|file| Ok((same_bytes(&file, new)?, file))) {
            Ok((true, _)) => THIS_CHANGE.to_string(),
            Ok((false, file)) => match same_bytes(&file, &self.old) {
                Ok(true) => AS_OPENED.to_string(),
                Ok(false) => "something else".to_string(),
                Err(error) => format!("can't be read: {error}"),
            },
            Err(error) if error.kind() == ErrorKind::NotFound => "nothing".to_string(),
            Err(error) => format!("can't be read: {error}"),
        };
        let (now_there, kept) = (found(&self.path), backup.as_deref().map(found));
        let is_right = errors.is_empty() && now_there == THIS_CHANGE && kept.as_deref() == Some(AS_OPENED);
        if let Some(backup) = backup.as_ref().filter(|_| is_right) {
            return Ok(backup.clone());
        }

        if errors.is_empty() {
            errors.push("the look at the files after the save did not find what it should".to_string());
        }
        errors.push(format!("{}: {now_there}", shown_path(&self.path)));
        errors.extend(backup.iter().zip(kept).map(|(path, kept)| format!("{}: {kept}", shown_path(path))));
        errors.push(format!("{}: {}", shown_path(made), found(made)));
        Err(Trouble::Unclear(errors.join("\n")))
    }

    fn rights(&self) -> Result<Rights, String> {
        File::open(&self.path).and_then(|file| Rights::of(&file)).map_err(|error| at(&self.path, &error))
    }

    /// The status of the file, if a save changes all of it that there is, and its owner lets it be changed.
    fn changeable(&self) -> Result<Metadata, String> {
        let status = fs::symlink_metadata(&self.path).map_err(|error| at(&self.path, &error))?;
        let path = shown_path(&self.path);
        if !status.is_file() {
            return Err(format!("{path}: only a regular file can be changed"));
        }
        if status.nlink() != 1 {
            return Err(format!("{path} has more than one name (hard links), and the others would keep the old file"));
        }
        if status.mode() & WRITABLE == 0 {
            return Err(format!("{path} is read-only. Make it writable first, if it is to be changed"));
        }
        Ok(status)
    }

    /// The other program would write over a change, or not see it.
    fn refuse_if_open(&self) -> Result<(), String> {
        for lock in &self.locks {
            match fs::symlink_metadata(lock) {
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(at(lock, &error)),
                Ok(_) => {
                    return Err(format!(
                        "KeePassXC or KeePass has this file open, or it crashed: {} is there. Close the file there first. After a crash, open and close it there once",
                        shown_path(lock)
                    ));
                }
            }
        }
        Ok(())
    }
}

/// A path in the same folder, with the file's name between these two texts.
fn beside(path: &Path, before: &str, after: &str) -> PathBuf {
    let mut name = OsString::from(before);
    name.push(path.file_name().unwrap_or_default());
    name.push(after);
    path.with_file_name(name)
}

/// Removes the file that this program made, if the name still stands for that. The text is empty, or says what is left.
fn removed(made: &Path, own: (u64, u64)) -> String {
    let is_removed = fs::symlink_metadata(made).and_then(|status| {
        if identity(&status) == own { fs::remove_file(made) } else { Err(io::Error::other("it is another file now")) }
    });
    match is_removed {
        Ok(()) => String::new(),
        Err(error) => format!(". {} was not removed: {error}", shown_path(made)),
    }
}

fn or_taken(renamed: Renamed) -> io::Result<()> {
    match renamed {
        Renamed::Done => Ok(()),
        Renamed::IsTaken => Err(io::Error::other("something else has this name")),
    }
}

/// Seconds since 1970 as a date and a time of UTC: 20261225-062001.
pub fn stamp(seconds: u64) -> String {
    let (year, month, day, hour, minute, second) = calendar(seconds, 1970);
    if year > 9999 {
        return format!("{year}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02}");
    }
    format!("{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}")
}

/// A KDBX modification time counts from 0001-01-01, even before the Unix epoch.
pub fn version_date(seconds: u64) -> String {
    let (year, month, day, hour, minute, second) = calendar(seconds, 1);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}:{second:02} UTC")
}

fn calendar(seconds: u64, start: u64) -> (u64, u64, u64, u64, u64, u64) {
    const DAY: u64 = 24 * 60 * 60;
    let (mut days, time) = (seconds / DAY, seconds % DAY);
    let is_leap = |year: u64| (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    // An entry can be dated hundreds of billions of years ahead. The Gregorian calendar repeats every 400 years.
    let mut year = start + (days / 146097) * 400;
    days %= 146097;
    while days >= if is_leap(year) { 366 } else { 365 } {
        days -= if is_leap(year) { 366 } else { 365 };
        year += 1;
    }
    let mut month = 1;
    for length in [31, if is_leap(year) { 29 } else { 28 }, 31, 30, 31, 30, 31, 31, 30, 31, 30] {
        if days < length {
            break;
        }
        days -= length;
        month += 1;
    }
    (year, month, days + 1, time / 3600, time / 60 % 60, time % 60)
}

/// Two paths lead to the same file if these are the same.
fn identity(status: &Metadata) -> (u64, u64) {
    (status.dev(), status.ino())
}

/// Gives the new file the rights of the old one while it is empty, and waits until it is on the disk.
fn write_whole(file: &mut File, bytes: &[u8], rights: &Rights) -> io::Result<()> {
    rights.give(file)?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn failed(what: &str, path: &Path, error: &io::Error) -> String {
    format!("{what} failed: {}", at(path, error))
}

fn at(path: &Path, error: &io::Error) -> String {
    format!("{}: {error}", shown_path(path))
}

pub fn shown_path(path: &Path) -> String {
    shown(path.as_os_str().as_bytes())
}

fn same_bytes(mut file: &File, bytes: &[u8]) -> io::Result<bool> {
    if file.metadata()?.len() != bytes.len() as u64 {
        return Ok(false);
    }
    file.rewind()?;
    let mut buffer = [0; 32768];
    for part in bytes.chunks(buffer.len()) {
        let here = &mut buffer[..part.len()];
        file.read_exact(here)?;
        if here != part {
            return Ok(false);
        }
    }
    Ok(file.read(&mut buffer[..1])? == 0)
}
