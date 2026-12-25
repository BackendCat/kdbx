//! The lines that are printed for entries.

use crate::shown::{contains, shown, shown_lines};
use kdbx::{Entry, EntryField, Vault};

/// What stands in a path for a protected title, and for two of them.
const HIDDEN: &[u8] = b"(protected)";
const MANY: &[u8] = b"(more than one title)";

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
pub fn lines_of(vault: &Vault, rows: &[Row]) -> Vec<String> {
    let width = rows.last().map(|row| row.number.to_string().len()).unwrap_or_default();
    let line = |row: &Row| format!("{:width$}  {}", row.number, shown(&path(vault, &vault.entries[row.index])));
    rows.iter().map(line).collect()
}

pub fn has_text(vault: &Vault, entry: &Entry, text: &[u8]) -> bool {
    let in_fields = entry.fields.iter().any(|field| {
        let is_own_name = !matches!(field.name.as_slice(), b"Title" | b"UserName" | b"Password" | b"URL" | b"Notes");
        (is_own_name && contains(&field.name, text)) || (!is_hidden(field) && contains(&field.value, text))
    });
    let mut names = group_names(vault, entry.group);
    if let Title::Of(title) = title(entry) {
        names.push(title);
    }
    in_fields || contains(&names.join(&b'/'), text) || entry.attachments.iter().any(|attachment| contains(&attachment.name, text))
}

/// Whether the list prints this title or this path for the entry. An entry whose title is not printed has only its number, and
/// so has one whose title looks like that.
pub fn is_printed_as(vault: &Vault, entry: &Entry, text: &[u8]) -> bool {
    let Title::Of(title) = title(entry) else { return false };
    !is_label(title) && (shown(title).as_bytes() == text || shown(&path(vault, entry)).as_bytes() == text)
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

fn title(entry: &Entry) -> Title<'_> {
    let mut titles = entry.fields.iter().filter(|field| field.name == b"Title");
    match (titles.next(), titles.next()) {
        (None, _) => Title::Of(&[]),
        (Some(field), None) => if is_hidden(field) { Title::Hidden } else { Title::Of(&field.value) },
        _ => Title::Many,
    }
}

/// The names of the groups and the title, with `/` between them. The outermost group is left out, as it has them all.
fn path(vault: &Vault, entry: &Entry) -> Vec<u8> {
    let mut names = group_names(vault, entry.group);
    names.push(match title(entry) {
        Title::Of(title) => title,
        Title::Hidden => HIDDEN,
        Title::Many => MANY,
    });
    names.join(&b'/')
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
pub fn details(vault: &Vault, index: usize, reveals: bool, with_history: bool) -> Vec<String> {
    let entry = &vault.entries[index];
    let mut lines = vec![shown(&path(vault, entry))];
    lines.extend(contents(vault, entry, reveals));

    let versions = versions(vault, index);
    if versions.is_empty() {
        return lines;
    }
    if !with_history {
        lines.push(format!("earlier versions: {}, which `--history` prints", versions.len()));
        return lines;
    }
    for (number, version) in (1..).zip(&versions) {
        lines.push(match version.of {
            Some(newer) => format!("earlier version {number}, of version {newer}"),
            None => format!("earlier version {number}"),
        });
        lines.extend(contents(vault, version.entry, reveals));
    }
    lines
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

fn contents(vault: &Vault, entry: &Entry, reveals: bool) -> Vec<String> {
    let mut lines = Vec::new();
    for field in &entry.fields {
        let name = shown(&field.name);
        if is_hidden(field) && !reveals {
            let state = if field.value.is_empty() { "(empty)" } else { "(hidden, `--reveal` prints it)" };
            lines.push(format!("  {name}: {state}"));
            continue;
        }
        let Ok(value) = str::from_utf8(&field.value) else {
            lines.push(format!("  {name}: (no UTF-8 text, {} bytes)", field.value.len()));
            continue;
        };
        let value = shown_lines(value);
        let mark = if value.is_escaped { ", escaped" } else { "" };
        let mut parts = value.lines.iter();
        lines.push(format!("  {name}{mark}: {}", parts.next().map(String::as_str).unwrap_or_default()));
        lines.extend(parts.map(|part| format!("    {part}")));
    }
    for attachment in &entry.attachments {
        let count = vault.binaries[attachment.binary].len();
        lines.push(format!("  attachment: {}, {count} bytes", shown(&attachment.name)));
    }
    lines
}
