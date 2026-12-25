//! How a changed file takes the place of the old one.
//!
//! At every moment the name stands for a whole file, whatever stops the program, and the old file is in the folder. The new
//! one is written beside it and reaches the disk before the two change their names with each other. What comes out under the
//! other name is looked at, so a file that another program has saved meanwhile is seen, and gets its name back.

use crate::exchange::exchange;
use crate::shown::shown;
use kdbx::new_id;
use std::ffi::OsString;
use std::fs::{self, File, Metadata, OpenOptions, TryLockError};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, fchown};
use std::path::{Path, PathBuf};

/// The first bytes of a KeePass file.
const SIGNATURE: [u8; 4] = [0x03, 0xd9, 0xa2, 0x9a];

const CHANGED: &str = "somebody else changed the file meanwhile, so it was left as it is";

/// A file that is going to be replaced.
pub struct Target {
    /// Without links, so that the file is replaced and not a link to it.
    path: PathBuf,
    folder: PathBuf,
    /// It must not be a file that a save touches.
    key_path: Option<PathBuf>,
    pub old: Vec<u8>,
}

impl Target {
    /// Reads the file, unless a save could harm another one, or KeePassXC has it open.
    pub fn read(path: &Path, key_path: Option<&Path>) -> Result<Target, String> {
        let path = fs::canonicalize(path).map_err(|error| at(path, &error))?;
        let folder = path.parent().ok_or("this is a folder")?.to_path_buf();
        let mut target = Target { path, folder, key_path: key_path.map(Path::to_path_buf), old: Vec::new() };
        target.refuse_if_shared()?;
        target.old = fs::read(&target.path).map_err(|error| at(&target.path, &error))?;
        target.refuse_if_open()?;
        Ok(target)
    }

    /// The name of the old file after a save.
    pub fn backup(&self) -> PathBuf {
        self.beside("", ".bak")
    }

    /// Puts a new file in the place of the old one. `check` says what is wrong with it, once it is written and read again.
    pub fn replace(&self, new: &[u8], check: impl FnOnce(&[u8]) -> Result<(), String>) -> Result<(), String> {
        let folder = File::open(&self.folder).map_err(|error| at(&self.folder, &error))?;
        // This keeps out another save by this program. Others don't look at it.
        match folder.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err("another program is saving in this folder. Nothing was changed".to_string()),
            Err(TryLockError::Error(error)) => return Err(at(&self.folder, &error)),
        }
        let id = new_id().map_err(|_| "the system gives no random bytes")?;
        let digits: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
        let beside = self.beside(".", &format!(".saving-{digits}"));

        let status = self.status()?;
        let is_ready = write_whole(&beside, new, &status).map_err(|error| at(&beside, &error)).and_then(|()| {
            if fs::read(&beside).map_err(|error| at(&beside, &error))? != new {
                return Err("the disk did not keep the new file as it was written, so it was not used".to_string());
            }
            check(new)?;
            self.refuse_if_shared()?;
            self.refuse_if_open()?;
            if fs::read(&self.path).map_err(|error| at(&self.path, &error))? == self.old { Ok(()) } else { Err(CHANGED.to_string()) }
        });
        if let Err(reason) = is_ready {
            // It is not there if it could not be made.
            let _ = fs::remove_file(&beside);
            return Err(reason);
        }
        match exchange(&beside, &self.path) {
            Ok(true) => self.keep_displaced(&beside, new)?,
            Ok(false) => self.replace_without_exchange(&beside, &status, &digits)?,
            Err(error) => {
                let _ = fs::remove_file(&beside);
                return Err(at(&self.path, &error));
            }
        }
        folder.sync_all().map_err(|error| format!("the file is changed, but the disk may not have its new name yet: {error}"))
    }

    /// The new file has the name, and what had it before is at `beside`. That becomes the backup, if it is the file that was
    /// opened. Else it gets its name back.
    fn keep_displaced(&self, beside: &Path, new: &[u8]) -> Result<(), String> {
        let reason = match fs::read(beside) {
            Ok(displaced) if displaced == self.old => match fs::rename(beside, self.backup()) {
                Ok(()) => return Ok(()),
                Err(error) => at(&self.backup(), &error),
            },
            Ok(_) => CHANGED.to_string(),
            Err(error) => at(beside, &error),
        };
        let is_back = exchange(beside, &self.path);
        // Only the file of this program may go. If a third save came between, nobody else has what lies there now.
        if matches!(is_back, Ok(true)) && fs::read(beside).is_ok_and(|bytes| bytes == new) {
            let _ = fs::remove_file(beside);
            return Err(reason);
        }
        Err(format!("{reason}. Look at {} too: it is a version of the file that has no other name", shown_path(beside)))
    }

    /// For file systems that can't exchange two names. A save by another program in the moment before the last step is lost
    /// here.
    fn replace_without_exchange(&self, beside: &Path, status: &Metadata, digits: &str) -> Result<(), String> {
        let copy = self.beside(".", &format!(".bak-{digits}"));
        let done = write_whole(&copy, &self.old, status).map_err(|error| at(&copy, &error)).and_then(|()| {
            if fs::read(&self.path).map_err(|error| at(&self.path, &error))? != self.old {
                return Err(CHANGED.to_string());
            }
            fs::rename(&copy, self.backup()).map_err(|error| at(&self.backup(), &error))?;
            fs::rename(beside, &self.path).map_err(|error| at(&self.path, &error))
        });
        if done.is_err() {
            for path in [beside, &copy] {
                // It is not there if the failure came first, or if it has its name already.
                let _ = fs::remove_file(path);
            }
        }
        done
    }

    fn status(&self) -> Result<Metadata, String> {
        fs::symlink_metadata(&self.path).map_err(|error| at(&self.path, &error))
    }

    /// A save gives the name `FILE.bak` to the old file, so whatever had that name is gone. This refuses unless that is
    /// nothing, or an old backup that nobody needs under another name.
    fn refuse_if_shared(&self) -> Result<(), String> {
        let status = self.status()?;
        if !status.is_file() {
            return Err(format!("{}: only a regular file can be changed", shown_path(&self.path)));
        }
        if status.nlink() != 1 {
            return Err(format!("{} has more than one name (hard links), and the others would keep the old file", shown_path(&self.path)));
        }
        let key = match &self.key_path {
            Some(path) => Some(identity(&fs::metadata(path).map_err(|error| at(path, &error))?)),
            None => None,
        };
        if key == Some(identity(&status)) {
            return Err("the key file and the database are the same file".to_string());
        }

        let backup = self.backup();
        let status = match fs::symlink_metadata(&backup) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(()),
            found => found.map_err(|error| at(&backup, &error))?,
        };
        let backup_name = shown_path(&backup);
        if key == Some(identity(&status)) {
            return Err(format!("the key file is {backup_name}, where the old file has to go. Give it another name first"));
        }
        if !status.is_file() || status.nlink() != 1 {
            return Err(format!("{backup_name} is a link or no regular file, and the old file has to go there"));
        }
        let mut start = [0; 4];
        let is_read = File::open(&backup).and_then(|mut file| file.read_exact(&mut start));
        if is_read.is_err() || start != SIGNATURE {
            return Err(format!("{backup_name} is no KeePass file, and the old file has to go there. Give it another name first"));
        }
        Ok(())
    }

    /// KeePassXC keeps this file while it has the database open. It would write over a change, or not see it.
    fn refuse_if_open(&self) -> Result<(), String> {
        let lock = self.beside(".", ".lock");
        match fs::symlink_metadata(&lock) {
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(at(&lock, &error)),
            Ok(_) => Err(format!(
                "KeePassXC has this file open, or it crashed: {} is there. Lock or close it there first",
                shown_path(&lock)
            )),
        }
    }

    /// A path in the same folder, with the file's name between these two texts.
    fn beside(&self, before: &str, after: &str) -> PathBuf {
        let mut name = OsString::from(before);
        name.push(self.path.file_name().unwrap_or_default());
        name.push(after);
        self.folder.join(name)
    }
}

/// Two paths lead to the same file if these are the same.
fn identity(status: &Metadata) -> (u64, u64) {
    (status.dev(), status.ino())
}

/// Makes a file that nobody else may read until it has the owner and the mode of the old one, and waits for the disk.
fn write_whole(path: &Path, bytes: &[u8], old: &Metadata) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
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
