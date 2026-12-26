//! The lines that are printed for entries.

use crate::Failure;
use crate::report::print;
use crate::shown::{contains, print_value, shown, shown_len};
use kdbx::{Entry, EntryField, Vault};

/// What stands in a path for a protected title, and for two of them.
const HIDDEN: &[u8] = b"(protected)";
const MANY: &[u8] = b"(more than one title)";

/// Bytes of the paths of all groups and entries together. Each repeats the names of the groups around it, so a small file
/// could print gigabytes.
pub const MOST_PATHS: usize = 64 * 1024 * 1024;

pub fn has_short_paths(vault: &Vault) -> bool {
    let mut lengths: Vec<usize> = Vec::with_capacity(vault.groups.len());
    let mut all = 0;
    for group in &vault.groups {
        // A group comes behind the one that it is in. The outermost one is in no path.
        let length = group.parent.map_or(0, |parent| lengths[parent] + group.name.as_deref().map_or(0, shown_len) + 1);
        lengths.push(length);
        all += length;
        if all > MOST_PATHS { return false; }
    }
    for entry in vault.entries.iter().filter(|entry| entry.version_of.is_none()) {
        all += lengths[entry.group] + shown_len(path_title(&entry.fields));
        if all > MOST_PATHS { return false; }
    }
    true
}

/// An entry as the list has it, without its earlier versions.
#[derive(Clone, Copy)]
pub struct Row {
    /// Counted from 1.
    pub number: usize,
    pub index: usize,
}

pub fn rows(vault: &Vault) -> Vec<Row> {
    let current = (0..vault.entries.len()).filter(|index| vault.entries[*index].version_of.is_none());
    (1..).zip(current).map(|(number, index)| Row { number, index }).collect()
}

/// A line for each row: its number and its path.
pub fn each_line(vault: &Vault, rows: &[Row], write: impl FnMut(String) -> Result<(), Failure>) -> Result<(), Failure> {
    let width = rows.last().map(|row| row.number.to_string().len()).unwrap_or_default();
    let line = |row: &Row| format!("{:width$}  {}", row.number, printed_path(vault, &vault.entries[row.index]));
    rows.iter().map(line).try_for_each(write)
}

pub fn has_text(vault: &Vault, entry: &Entry, text: &[u8]) -> bool {
    let in_fields = entry.fields.iter().any(|field| {
        let is_own_name = !matches!(field.name.as_slice(), b"Title" | b"UserName" | b"Password" | b"URL" | b"Notes");
        (is_own_name && contains(&field.name, text)) || (!is_hidden(field) && contains(&field.value, text))
    });
    let mut names = group_names(vault, entry.group);
    if let Title::Of(title) = title(&entry.fields) {
        names.push(title);
    }
    in_fields || contains(&names.join(&b'/'), text) || entry.attachments.iter().any(|attachment| contains(&attachment.name, text))
}

/// The entries that the user can mean by this text. If it is the path of exactly one entry, that is meant, and none that has
/// it as its title in another group. An entry whose title is not printed has only its number, and so has one whose title looks
/// like that.
pub fn named(vault: &Vault, rows: &[Row], text: &[u8]) -> Vec<Row> {
    if is_label(text) {
        return Vec::new();
    }
    let is_path = |row: &&Row| printed_path(vault, &vault.entries[row.index]).as_bytes() == text;
    let by_path: Vec<Row> = rows.iter().filter(is_path).copied().collect();
    if by_path.len() == 1 {
        return by_path;
    }
    rows.iter().filter(|row| is_printed_as(vault, &vault.entries[row.index], text)).copied().collect()
}

/// Whether this text is the title or the path of the entry, as they are printed.
pub fn is_printed_as(vault: &Vault, entry: &Entry, text: &[u8]) -> bool {
    let is_title = matches!(title(&entry.fields), Title::Of(title) if shown(title).as_bytes() == text);
    is_title || printed_path(vault, entry).as_bytes() == text
}

/// Whether a text ends as the path of an entry does whose title is not printed.
pub fn is_label(text: &[u8]) -> bool {
    text.ends_with(HIDDEN) || text.ends_with(MANY)
}

/// The groups whose path is printed as this text. The outermost group has no path, so it is not among them.
pub fn groups_at(vault: &Vault, text: &[u8]) -> Vec<usize> {
    let is_meant = |index: &usize| {
        vault.groups[*index].parent.is_some() && shown(&group_names(vault, *index).join(&b'/')).as_bytes() == text
    };
    (0..vault.groups.len()).filter(is_meant).collect()
}

/// Whether the value is only printed on demand. A password is one whatever the file says about it.
fn is_hidden(field: &EntryField) -> bool {
    field.is_protected || field.name == b"Password"
}

enum Title<'a> {
    Of(&'a [u8]),
    Hidden,
    /// Programs differ in which of them they show.
    Many,
}

fn title(fields: &[EntryField]) -> Title<'_> {
    let mut titles = fields.iter().filter(|field| field.name == b"Title");
    match (titles.next(), titles.next()) {
        (None, _) => Title::Of(&[]),
        (Some(field), None) => if is_hidden(field) { Title::Hidden } else { Title::Of(&field.value) },
        _ => Title::Many,
    }
}

pub fn printed_path(vault: &Vault, entry: &Entry) -> String {
    path(vault, entry.group, &entry.fields)
}

/// The path of an entry with these fields in this group, as it is printed: the names of the groups and the title, with `/`
/// between them. The outermost group is left out, as it has them all.
pub fn path(vault: &Vault, group: usize, fields: &[EntryField]) -> String {
    let mut names = group_names(vault, group);
    names.push(path_title(fields));
    shown(&names.join(&b'/'))
}

fn path_title(fields: &[EntryField]) -> &[u8] {
    match title(fields) {
        Title::Of(title) => title,
        Title::Hidden => HIDDEN,
        Title::Many => MANY,
    }
}

fn group_names<'a>(vault: &'a Vault, index: usize) -> Vec<&'a [u8]> {
    let mut names = Vec::new();
    let mut group = &vault.groups[index];
    while let Some(parent) = group.parent {
        names.push(group.name.as_deref().unwrap_or_default());
        group = &vault.groups[parent];
    }
    names.reverse();
    names
}

/// The path of an entry and all that is in it.
pub fn details(vault: &Vault, index: usize, label: String, reveals: bool, with_history: bool) -> Result<(), Failure> {
    let entry = &vault.entries[index];
    print(label)?;
    contents(vault, entry, reveals)?;

    let versions = versions(vault, index);
    if versions.is_empty() {
        return Ok(());
    }
    if !with_history {
        print(format!("earlier versions: {}, which `--history` prints", versions.len()))?;
        return Ok(());
    }
    for (number, version) in (1..).zip(&versions) {
        print(match version.of {
            Some(newer) => format!("earlier version {number}, of version {newer}"),
            None => format!("earlier version {number}"),
        })?;
        contents(vault, version.entry, reveals)?;
    }
    Ok(())
}

/// A line for each printed value that is not what it looks like: it refers to a value of another entry, which is not looked up.
/// This says nothing of what a hidden value is beside that.
pub fn references(vault: &Vault, index: usize, with_history: bool) -> Vec<String> {
    let line = |place: String, field: &EntryField| {
        format!("{place}{} is no value of its own: it refers to another entry by {{REF:...}}, which is not looked up here", shown(&field.name))
    };
    let own = &vault.entries[index].fields;
    let mut lines: Vec<String> = own.iter().filter(|it| refers(&it.value)).map(|it| line(String::new(), it)).collect();
    if with_history {
        for (number, version) in (1..).zip(&versions(vault, index)) {
            let those = version.entry.fields.iter().filter(|it| refers(&it.value));
            lines.extend(those.map(|it| line(format!("earlier version {number}: "), it)));
        }
    }
    lines
}

/// Whether the value has a reference of KeePass in it: `{REF:P@I:...}` with the field that it stands for, and the field to
/// look for the text in.
fn refers(value: &[u8]) -> bool {
    value.windows(9).any(|it| {
        it[0] == b'{' && it[..5].eq_ignore_ascii_case(b"{ref:") && b"tupani".contains(&it[5].to_ascii_lowercase())
            && it[6] == b'@' && b"tupanio".contains(&it[7].to_ascii_lowercase()) && it[8] == b':'
    })
}

struct Version<'a> {
    entry: &'a Entry,
    /// The number of the version that this is an earlier version of. `None` stands for the entry itself.
    of: Option<usize>,
}

/// All earlier versions of an entry, also those of its versions. They follow it in the vault, before any other entry.
fn versions<'a>(vault: &'a Vault, index: usize) -> Vec<Version<'a>> {
    let mut versions = Vec::new();
    for entry in &vault.entries[index + 1..] {
        let Some(newer) = entry.version_of else { break };
        versions.push(Version { entry, of: if newer == index { None } else { Some(newer - index) } });
    }
    versions
}

fn contents(vault: &Vault, entry: &Entry, reveals: bool) -> Result<(), Failure> {
    for field in &entry.fields {
        let name = shown(&field.name);
        if is_hidden(field) && !reveals {
            let state = if field.value.is_empty() { "(empty)" } else { "(hidden, `--reveal` prints it)" };
            print(format!("  {name}: {state}"))?;
            continue;
        }
        let Ok(value) = str::from_utf8(&field.value) else {
            print(format!("  {name}: (no UTF-8 text, {} bytes)", field.value.len()))?;
            continue;
        };
        print_value(&name, value)?;
    }
    for attachment in &entry.attachments {
        let count = vault.binaries[attachment.binary].len();
        print(format!("  attachment: {}, {count} bytes", shown(&attachment.name)))?;
    }
    Ok(())
}
