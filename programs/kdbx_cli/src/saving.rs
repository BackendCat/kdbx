//! How a changed file takes the place of the old one.
//!
//! At every moment the name stands for the whole old file or for the whole new one, whatever stops the program. The new file
//! is written beside the old one and reaches the disk before it gets the name.

use crate::shown::shown;
use kdbx::new_id;
use std::ffi::OsString;
use std::fs::{self, File, Metadata, OpenOptions, TryLockError};
use std::io::{self, ErrorKind, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, fchown};
use std::path::{Path, PathBuf};

/// A file that is going to be replaced.
pub struct Target {
    /// Without links, so that the file is replaced and not a link to it.
    path: PathBuf,
    folder: PathBuf,
    pub old: Vec<u8>,
}

impl Target {
    /// Reads the file, unless KeePassXC has it open.
    pub fn read(path: &Path) -> Result<Target, String> {
        let path = fs::canonicalize(path).map_err(|error| at(path, &error))?;
        let folder = path.parent().ok_or("this is a folder")?.to_path_buf();
        if !fs::metadata(&path).map_err(|error| at(&path, &error))?.is_file() {
            return Err(format!("{}: only a regular file can be changed", shown_path(&path)));
        }
        let old = fs::read(&path).map_err(|error| at(&path, &error))?;
        let target = Target { path, folder, old };
        target.refuse_if_open()?;
        Ok(target)
    }

    /// The name of the old file after a save.
    pub fn backup(&self) -> PathBuf {
        self.beside("", ".bak")
    }

    /// Puts a new file in the place of the old one. `check` says what is wrong with it, once it is
    /// written and read again.
    pub fn replace(&self, new: &[u8], check: impl FnOnce(&[u8]) -> Result<(), String>) -> Result<(), String> {
        let id = new_id().map_err(|_| "the system gives no random bytes")?;
        let digits: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
        let new_path = self.beside(".", &format!(".new-{digits}"));
        let copy_path = self.beside(".", &format!(".bak-{digits}"));
        let done = self.replace_by(new, &new_path, &copy_path, check);
        if done.is_err() {
            for path in [&new_path, &copy_path] {
                // It is not there if the failure came first, or if it has its name already.
                let _ = fs::remove_file(path);
            }
        }
        done
    }

    fn replace_by(
        &self,
        new: &[u8],
        new_path: &Path,
        copy_path: &Path,
        check: impl FnOnce(&[u8]) -> Result<(), String>,
    ) -> Result<(), String> {
        let folder = File::open(&self.folder).map_err(|error| at(&self.folder, &error))?;
        // Two of this program can't come between each other's last look at the file and its new name.
        match folder.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err("another program is saving in this folder. Nothing was changed".to_string()),
            Err(TryLockError::Error(error)) => return Err(at(&self.folder, &error)),
        }
        let status = fs::metadata(&self.path).map_err(|error| at(&self.path, &error))?;
        write_whole(new_path, new, &status).map_err(|error| at(new_path, &error))?;
        let written = fs::read(new_path).map_err(|error| at(new_path, &error))?;
        if written != new {
            return Err("the disk did not keep the new file as it was written, so it was not used".to_string());
        }
        check(&written)?;
        write_whole(copy_path, &self.old, &status).map_err(|error| at(copy_path, &error))?;

        self.refuse_if_open()?;
        if fs::read(&self.path).map_err(|error| at(&self.path, &error))? != self.old {
            return Err("somebody else changed the file meanwhile, so it was left as it is".to_string());
        }
        fs::rename(copy_path, self.backup()).map_err(|error| at(&self.backup(), &error))?;
        fs::rename(new_path, &self.path).map_err(|error| at(&self.path, &error))?;
        folder.sync_all().map_err(|error| format!("the file is changed, but the disk may not have its new name yet: {error}"))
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
