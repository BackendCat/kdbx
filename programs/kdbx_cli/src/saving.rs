//! How a changed file takes the place of the old one.
//!
//! Nothing that is on the disk is replaced or removed here, but for the file that this program made itself. The new file is
//! written beside the old one and reaches the disk before the two change their names with each other. So at every moment the
//! name stands for a whole file. What comes out under the other name is looked at: if it is the file that was opened, it gets
//! a name of its own as a backup, and else its old name back.

use crate::renaming::{Renamed, exchange, rename_new};
use crate::shown::shown;
use kdbx::new_id;
use std::ffi::OsString;
use std::fs::{self, File, Metadata, OpenOptions, TryLockError};
use std::io::{self, ErrorKind, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, fchown};
use std::path::{Path, PathBuf};

/// The owner may write.
const WRITABLE: u32 = 0o200;
/// How many saves of one file in one second find a name for their backup.
const MOST_NAMES: u32 = 1000;

/// Why a save did not end as it should. Each text says which name holds what.
pub enum Trouble {
    /// The change is not in the file, or the disk may not have it.
    NotDone(String),
    /// Another program saved the file too, and a person has to look at both.
    Conflict(String),
}

impl From<String> for Trouble {
    fn from(message: String) -> Trouble {
        Trouble::NotDone(message)
    }
}

impl Trouble {
    fn and(self, note: &str) -> Trouble {
        match self {
            Trouble::NotDone(message) => Trouble::NotDone(message + note),
            Trouble::Conflict(message) => Trouble::Conflict(message + note),
        }
    }
}

/// A file that is going to be changed.
pub struct Target {
    /// Without links, so that the file is changed and not a link to it.
    path: PathBuf,
    folder: PathBuf,
    /// KeePassXC keeps one of these while it has the database open: beside the file, or beside the link to it.
    locks: [PathBuf; 2],
    pub old: Vec<u8>,
}

impl Target {
    /// Reads the file, if it can be changed and KeePassXC doesn't have it open.
    pub fn read(path: &Path, key_path: Option<&Path>) -> Result<Target, String> {
        let real_path = fs::canonicalize(path).map_err(|error| at(path, &error))?;
        let folder = real_path.parent().ok_or("this is a folder")?.to_path_buf();
        let locks = [beside(&real_path, ".", ".lock"), beside(path, ".", ".lock")];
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

    /// Puts a new file in the place of the old one, and gives the name that the old one has then. `check` says what is wrong
    /// with the new one, once it is written and read again. `now` is in seconds since 1970.
    pub fn replace(&self, new: &[u8], now: u64, check: impl FnOnce(&[u8]) -> Result<(), String>) -> Result<PathBuf, Trouble> {
        let folder = File::open(&self.folder).map_err(|error| at(&self.folder, &error))?;
        // This keeps out another save by this program. Others don't look at it.
        match folder.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(Trouble::NotDone("another program is saving in this folder. Nothing was changed".to_string()));
            }
            Err(TryLockError::Error(error)) => return Err(Trouble::NotDone(at(&self.folder, &error))),
        }
        let id = new_id().map_err(|_| "the system gives no random bytes".to_string())?;
        let digits: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
        let made = beside(&self.path, ".", &format!(".saving-{digits}"));

        let status = self.changeable()?;
        // From here on `made` is a file of this program, so it may be removed.
        let file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&made).map_err(|error| at(&made, &error))?;
        let is_ready = write_whole(file, new, &status).map_err(|error| at(&made, &error)).and_then(|()| {
            if fs::read(&made).map_err(|error| at(&made, &error))? != new {
                return Err("the disk did not keep the new file as it was written, so it was not used".to_string());
            }
            check(new)?;
            self.changeable()?;
            self.refuse_if_open()?;
            if fs::read(&self.path).map_err(|error| at(&self.path, &error))? != self.old {
                return Err(format!("another program changed {} meanwhile, so it was left as it is", shown_path(&self.path)));
            }
            Ok(())
        });
        if let Err(reason) = is_ready {
            return Err(Trouble::NotDone(reason + &removed(&made)));
        }

        let stamp = stamp(now);
        let outcome = match exchange(&made, &self.path) {
            Ok(true) => self.keep_displaced(&made, new, &stamp),
            Ok(false) => self.replace_in_two_steps(&made, &stamp),
            Err(error) => Err(Trouble::NotDone(at(&self.path, &error) + &removed(&made))),
        };
        let synced = folder.sync_all().map_err(|error| format!("the disk may not have the new names yet: {error}"));
        match (outcome, synced) {
            (Ok(backup), synced) => {
                self.look_again(&backup, new)?;
                synced.map_err(|reason| format!("the file is changed, but {reason}"))?;
                Ok(backup)
            }
            (Err(trouble), Ok(())) => Err(trouble),
            (Err(trouble), Err(reason)) => Err(trouble.and(&format!(". Also, {reason}"))),
        }
    }

    /// The new file has the name, and what had it before is at `made`. That becomes the backup, if it is the file that was
    /// opened. Else it gets its name back.
    fn keep_displaced(&self, made: &Path, new: &[u8], stamp: &str) -> Result<PathBuf, Trouble> {
        let reason = match self.wrong_with(made) {
            None => match self.back_up(made, stamp) {
                Ok(backup) => return Ok(backup),
                Err(reason) => reason,
            },
            Some(reason) => reason,
        };
        let (path, other) = (shown_path(&self.path), shown_path(made));
        match exchange(made, &self.path) {
            Ok(true) => {}
            Ok(false) => return Err(Trouble::Conflict(format!("{reason}. {path} holds this change, and {other} what was there before"))),
            Err(error) => {
                return Err(Trouble::Conflict(format!(
                    "{reason}. It could not get its name back ({error}): {path} holds this change, and {other} what was there before"
                )));
            }
        }
        match fs::read(made) {
            Ok(bytes) if bytes == new => {
                Err(Trouble::NotDone(format!("{reason}. {path} holds again what was there, without this change{}", removed(made))))
            }
            Ok(_) => Err(Trouble::Conflict(format!(
                "{reason}. {path} holds again what was there, and {other} what another program saved right after this change"
            ))),
            Err(error) => Err(Trouble::Conflict(format!(
                "{reason}. {path} holds again what was there. {other} was not removed, since it can't be read: {error}"
            ))),
        }
    }

    /// For file systems that can't exchange two names. For a moment nothing has the name.
    fn replace_in_two_steps(&self, made: &Path, stamp: &str) -> Result<PathBuf, Trouble> {
        let backup = self.back_up(&self.path, stamp).map_err(|reason| reason + &removed(made))?;
        let (path, other) = (shown_path(&self.path), shown_path(&backup));
        let reason = match self.wrong_with(&backup) {
            Some(reason) => reason,
            None => match rename_new(made, &self.path) {
                Ok(Renamed::Done) => return Ok(backup),
                Ok(Renamed::IsTaken) => {
                    return Err(Trouble::Conflict(format!(
                        "another program saved the file meanwhile. {path} holds its save, without this change, and {other} the file \
                         as it was{}",
                        removed(made)
                    )));
                }
                Err(error) => at(&self.path, &error),
            },
        };
        let note = removed(made);
        match rename_new(&backup, &self.path) {
            Ok(Renamed::Done) => Err(Trouble::NotDone(format!("{reason}. {path} holds again what was there, without this change{note}"))),
            Ok(Renamed::IsTaken) => Err(Trouble::Conflict(format!(
                "{reason}. {path} holds what another program saved after that, and {other} what was there before{note}"
            ))),
            Err(error) => Err(Trouble::Conflict(format!(
                "{reason}. It could not get its name back ({error}): what was at {path} is at {other} now{note}"
            ))),
        }
    }

    /// Why the file that had the name is not the one that was opened.
    fn wrong_with(&self, displaced: &Path) -> Option<String> {
        match fs::read(displaced) {
            Ok(bytes) if bytes == self.old => None,
            Ok(_) => Some("another program saved the file meanwhile".to_string()),
            Err(error) => Some(format!("the file that was there can't be read again: {error}")),
        }
    }

    /// Gives a file the first name for a backup that nothing has.
    fn back_up(&self, displaced: &Path, stamp: &str) -> Result<PathBuf, String> {
        for number in 1..=MOST_NAMES {
            let count = if number == 1 { String::new() } else { format!("-{number}") };
            let backup = beside(&self.path, "", &format!(".{stamp}{count}.bak"));
            match rename_new(displaced, &backup) {
                Ok(Renamed::Done) => return Ok(backup),
                Ok(Renamed::IsTaken) => {}
                Err(error) => return Err(at(&backup, &error)),
            }
        }
        Err("no name is free for a backup".to_string())
    }

    /// A program that had the old file open may have written to it after it lost its name, and another one may have replaced
    /// the new file. Nobody can see what comes later than this look.
    fn look_again(&self, backup: &Path, new: &[u8]) -> Result<(), Trouble> {
        let holds = |path: &Path, bytes: &[u8], own: &str, others: &str| match fs::read(path) {
            Ok(found) if found == bytes => (true, format!("{} holds {own}", shown_path(path))),
            Ok(_) => (false, format!("{} holds {others}", shown_path(path))),
            Err(error) => (false, format!("{} can't be read: {error}", shown_path(path))),
        };
        let (is_new, changed) = holds(&self.path, new, "this change", "its save, without this change");
        let (is_old, kept) = holds(backup, &self.old, "the file as it was", "what it wrote to the old file, without this change");
        if is_new && is_old {
            return Ok(());
        }
        Err(Trouble::Conflict(format!("another program saved the file at the same time. {changed}. {kept}")))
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

    /// KeePassXC would write over a change, or not see it.
    fn refuse_if_open(&self) -> Result<(), String> {
        for lock in &self.locks {
            match fs::symlink_metadata(lock) {
                Err(error) if error.kind() == ErrorKind::NotFound => {}
                Err(error) => return Err(at(lock, &error)),
                Ok(_) => {
                    return Err(format!(
                        "KeePassXC has this file open, or it crashed: {} is there. Lock or close it there first",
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

/// Removes a file that this program made. The text is empty, or says that the file is still there.
fn removed(made: &Path) -> String {
    match fs::remove_file(made) {
        Ok(()) => String::new(),
        Err(error) => format!(". {} is left over and can be deleted: {error}", shown_path(made)),
    }
}

/// Seconds since 1970 as a date and a time of UTC: 20261225-062001.
fn stamp(seconds: u64) -> String {
    const DAY: u64 = 24 * 60 * 60;
    let (mut days, time) = (seconds / DAY, seconds % DAY);
    let is_leap = |year: u64| (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let mut year = 1970;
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
    format!("{year:04}{month:02}{:02}-{:02}{:02}{:02}", days + 1, time / 3600, time / 60 % 60, time % 60)
}

/// Two paths lead to the same file if these are the same.
fn identity(status: &Metadata) -> (u64, u64) {
    (status.dev(), status.ino())
}

/// Nobody else may read the file until it has the owner and the mode of the old one. Waits for the disk.
fn write_whole(mut file: File, bytes: &[u8], old: &Metadata) -> io::Result<()> {
    let own = file.metadata()?;
    if (own.uid(), own.gid()) != (old.uid(), old.gid()) {
        fchown(&file, Some(old.uid()), Some(old.gid()))?;
    }
    file.set_permissions(old.permissions())?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn at(path: &Path, error: &io::Error) -> String {
    format!("{}: {error}", shown_path(path))
}

pub fn shown_path(path: &Path) -> String {
    shown(path.as_os_str().as_bytes())
}
