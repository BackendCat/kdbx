//! Who may read and write a file: its owner, its group, its mode and its access list.

use std::fs::{File, Permissions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::linux;
use std::os::unix::fs::{MetadataExt, PermissionsExt, fchown};

/// With its zero at the end.
const ACCESS_LIST: &[u8; 24] = b"system.posix_acl_access\0";
/// Linux keeps no longer attributes.
const MOST_LIST_BYTES: usize = 65536;

const NO_DATA: i32 = 61;
const NOT_SUPPORTED: i32 = 95;

#[derive(PartialEq, Eq)]
pub struct Rights {
    owner: u32,
    group: u32,
    /// What owner, group and others may do. If there is a list, the part of the group is the most that the list can give, and
    /// not what the group may do.
    mode: u32,
    /// `None` if the file has no access list, or if the file system knows none.
    list: Option<Vec<u8>>,
}

impl Rights {
    pub fn of(file: &File) -> io::Result<Rights> {
        let status = file.metadata()?;
        let mut list = vec![0; MOST_LIST_BYTES];
        let answer = linux::fgetxattr(descriptor(file), ACCESS_LIST, &mut list);
        let list = if is_lacking(answer) {
            None
        } else {
            list.truncate(count(answer)?);
            Some(list)
        };
        Ok(Rights { owner: status.uid(), group: status.gid(), mode: status.mode() & 0o777, list })
    }

    /// Gives them to a new file that only its owner may read so far. No step lets in anybody who is not in these rights. A
    /// new file can have a list too: that of its folder for new files.
    pub fn give(&self, file: &File) -> io::Result<()> {
        let status = file.metadata()?;
        if (status.uid(), status.gid()) != (self.owner, self.group) {
            fchown(file, Some(self.owner), Some(self.group))?;
        }
        // Before the mode, which would open a list that is there already to those who are in it.
        match &self.list {
            Some(list) => {
                if list.is_empty() {
                    return Err(io::Error::other("its access list is empty"));
                }
                count(linux::fsetxattr(descriptor(file), ACCESS_LIST, Some(list), list.len(), 0))?;
            }
            None => {
                let answer = linux::fremovexattr(descriptor(file), ACCESS_LIST);
                if !is_lacking(answer) {
                    count(answer)?;
                }
            }
        }
        file.set_permissions(Permissions::from_mode(self.mode))
    }
}

fn descriptor(file: &File) -> u32 {
    file.as_raw_fd().cast_unsigned()
}

/// Whether the system says that there is no list.
fn is_lacking(answer: isize) -> bool {
    answer == -(NO_DATA as isize) || answer == -(NOT_SUPPORTED as isize)
}

/// What a call gives, if that is no error.
fn count(answer: isize) -> io::Result<usize> {
    usize::try_from(answer).map_err(|_| io::Error::from_raw_os_error(answer.wrapping_neg() as i32))
}
