//! The lines that are printed for entries.

use crate::Failure;
use crate::report::print;
use crate::shown::{contains, print_value, shown, shown_len};
use kdbx::{Entry, EntryField, ProtectedNames, Vault};

/// What stands in a path for a protected title, and for two of them.
const HIDDEN: &[u8] = b"(protected)";
const MANY: &[u8] = b"(more than one title)";

/// Bytes of the paths of all groups and entries together. Each repeats the names of the groups around it, so a small file
/// could print gigabytes.
pub const MOST_PATHS: usize = 64 * 1024 * 1024;

pub fn has_short_paths(vault: &Vault, marks: &ProtectedNames) -> bool {
    let mut lengths: Vec<usize> = Vec::with_capacity(vault.groups.len());
    let mut all = 0;
    for (index, group) in vault.groups.iter().enumerate() {
        // A group comes behind the one that it is in. The outermost one is in no path.
        let length = group.parent.map_or(0, |parent| lengths[parent] + shown_len(group_name(vault, marks, index, NameUse::Display)) + 1);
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
pub fn each_line(vault: &Vault, marks: &ProtectedNames, rows: &[Row], write: impl FnMut(String) -> Result<(), Failure>) -> Result<(), Failure> {
    let width = rows.last().map(|row| row.number.to_string().len()).unwrap_or_default();
    let line = |row: &Row| format!("{:width$}  {}", row.number, printed_path(vault, marks, &vault.entries[row.index]));
    rows.iter().map(line).try_for_each(write)
}

pub fn has_text(vault: &Vault, marks: &ProtectedNames, index: usize, text: &[u8]) -> bool {
    let entry = &vault.entries[index];
    let in_fields = entry.fields.iter().enumerate().any(|(slot, field)| {
        let is_own_name = !matches!(field.name.as_slice(), b"Title" | b"UserName" | b"Password" | b"URL" | b"Notes");
        (is_own_name && !marks.fields.contains(&(index, slot)) && contains(&field.name, text)) || (!is_hidden(field) && contains(&field.value, text))
    });
    let mut names = group_names(vault, marks, entry.group, NameUse::Search);
    if let Title::Of(title) = title(&entry.fields) {
        names.push(title);
    }
    in_fields || contains(&names.join(&b'/'), text) || entry.attachments.iter().enumerate().any(|(slot, file)| {
        !marks.attachments.contains(&(index, slot)) && contains(&file.name, text)
    })
}

/// The entries that the user can mean by this text. If it is the path of exactly one entry, that is meant, and none that has
/// it as its title in another group. An entry whose title is not printed has only its number, and so has one whose title looks
/// like that.
pub fn named(vault: &Vault, marks: &ProtectedNames, rows: &[Row], text: &[u8]) -> Option<Vec<Row>> {
    if is_label(text) {
        return Some(Vec::new());
    }
    let is_path = |row: &&Row| printed_path(vault, marks, &vault.entries[row.index]).as_bytes() == text;
    let by_path: Vec<Row> = rows.iter().filter(is_path).copied().collect();
    if by_path.len() == 1 {
        return Some(by_path);
    }
    // A saved path from before group names were masked could otherwise
    // redirect an edit to an unrelated entry with that literal title.
    if by_path.is_empty() && text.contains(&b'/') && marks.groups.iter().any(|i| vault.groups[*i].parent.is_some()) {
        return None;
    }
    Some(rows.iter().filter(|row| is_printed_as(vault, marks, &vault.entries[row.index], text)).copied().collect())
}

/// Whether this text is the title or the path of the entry, as they are printed.
pub fn is_printed_as(vault: &Vault, marks: &ProtectedNames, entry: &Entry, text: &[u8]) -> bool {
    let is_title = matches!(title(&entry.fields), Title::Of(title) if shown(title).as_bytes() == text);
    is_title || printed_path(vault, marks, entry).as_bytes() == text
}

/// Whether a text ends as the path of an entry does whose title is not printed.
pub fn is_label(text: &[u8]) -> bool {
    text.ends_with(HIDDEN) || text.ends_with(MANY)
}

/// The groups whose path is printed as this text. The outermost group has no path, so it is not among them.
pub fn groups_at(vault: &Vault, marks: &ProtectedNames, text: &[u8]) -> Vec<usize> {
    let is_meant = |index: &usize| {
        vault.groups[*index].parent.is_some() && shown(&group_names(vault, marks, *index, NameUse::Display).join(&b'/')).as_bytes() == text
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

pub fn printed_path(vault: &Vault, marks: &ProtectedNames, entry: &Entry) -> String {
    path(vault, marks, entry.group, &entry.fields, false)
}

/// The path of an entry with these fields in this group, as it is printed: the names of the groups and the title, with `/`
/// between them. The outermost group is left out, as it has them all.
pub fn path(vault: &Vault, marks: &ProtectedNames, group: usize, fields: &[EntryField], reveal: bool) -> String {
    let mode = if reveal { NameUse::Reveal } else { NameUse::Display };
    let mut names = group_names(vault, marks, group, mode);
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

#[derive(Clone, Copy)]
enum NameUse { Display, Search, Reveal }

fn group_name<'a>(vault: &'a Vault, marks: &ProtectedNames, index: usize, mode: NameUse) -> &'a [u8] {
    if marks.groups.contains(&index) {
        match mode {
            NameUse::Display => return HIDDEN,
            NameUse::Search => return b"",
            NameUse::Reveal => {}
        }
    }
    vault.groups[index].name.as_deref().unwrap_or_default()
}

fn group_names<'a>(vault: &'a Vault, marks: &ProtectedNames, mut index: usize, mode: NameUse) -> Vec<&'a [u8]> {
    let mut names = Vec::new();
    while let Some(parent) = vault.groups[index].parent {
        names.push(group_name(vault, marks, index, mode));
        index = parent;
    }
    names.reverse();
    names
}

/// The path of an entry and all that is in it.
pub fn details(vault: &Vault, marks: &ProtectedNames, index: usize, label: String, reveals: bool, with_history: bool) -> Result<(), Failure> {
    print(label)?;
    contents(vault, marks, index, reveals)?;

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
        contents(vault, marks, index + number, reveals)?;
    }
    Ok(())
}

/// A line for each printed value that is not what it looks like: it refers to a value of another entry, which is not looked up.
/// This says nothing of what a hidden value is beside that.
pub fn references(vault: &Vault, marks: &ProtectedNames, index: usize, with_history: bool) -> Vec<String> {
    let mut lines = Vec::new();
    let count = if with_history { versions(vault, index).len() } else { 0 };
    for number in 0..=count {
        let place = if number == 0 { String::new() } else { format!("earlier version {number}: ") };
        for (slot, field) in vault.entries[index + number].fields.iter().enumerate() {
            if refers(&field.value) {
                let name = field_name(marks, index + number, slot, field, false);
                lines.push(format!("{place}{name} is no value of its own: it refers to another entry by {{REF:...}}, which is not looked up here"));
            }
        }
    }
    lines
}

/// Whether the value has a reference of KeePass in it: `{REF:P@I:...}` with the field that it stands for, and the field to
/// look for the text in.
fn refers(value: &[u8]) -> bool {
    let Some(end) = value.iter().rposition(|&byte| byte == b'}') else { return false };
    value[..end].windows(10).any(|it| {
        it[0] == b'{' && it[..5].eq_ignore_ascii_case(b"{ref:") && b"tupani".contains(&it[5].to_ascii_lowercase())
            && it[6] == b'@' && b"tupanio".contains(&it[7].to_ascii_lowercase()) && it[8] == b':' && it[9] != b'}'
    })
}

struct Version {
    /// The number of the version that this is an earlier version of. `None` stands for the entry itself.
    of: Option<usize>,
}

/// All earlier versions of an entry, also those of its versions. They follow it in the vault, before any other entry.
fn versions(vault: &Vault, index: usize) -> Vec<Version> {
    let mut versions = Vec::new();
    for entry in &vault.entries[index + 1..] {
        let Some(newer) = entry.version_of else { break };
        versions.push(Version { of: if newer == index { None } else { Some(newer - index) } });
    }
    versions
}

fn field_name(marks: &ProtectedNames, index: usize, slot: usize, field: &EntryField, reveal: bool) -> String {
    if !reveal && marks.fields.contains(&(index, slot)) {
        format!("(protected field {})", slot + 1)
    } else {
        shown(&field.name)
    }
}

fn contents(vault: &Vault, marks: &ProtectedNames, index: usize, reveals: bool) -> Result<(), Failure> {
    let entry = &vault.entries[index];
    for (slot, field) in entry.fields.iter().enumerate() {
        let name = field_name(marks, index, slot, field, reveals);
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
    for (slot, attachment) in entry.attachments.iter().enumerate() {
        let count = vault.binaries[attachment.binary].len();
        let name = if !reveals && marks.attachments.contains(&(index, slot)) {
            format!("(protected attachment {})", slot + 1)
        } else {
            shown(&attachment.name)
        };
        print(format!("  attachment: {name}, {count} bytes"))?;
    }
    Ok(())
}
