//! Check the reopened merge. No file names, titles, keys or values enter the report.

use crate::listing::{Row, rows};
use crate::{Failure, password, print};
use kdbx::{Disposition, Inventory, Limits, Secret, Survival, compare, disposition, inventory_with_names, ProtectedNames, open, read_content};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, IsTerminal, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;

const USAGE: &str = "\
usage: kdbx.sh lost [OPTIONS] FILE
       kdbx.sh lost [--all] [OPTIONS] A [OPTIONS] B ... [OPTIONS] MERGED
In FILE or MERGED check for live IDs marked deleted, values put back and newly empty
or missing passwords or one-time code secrets. An empty attachment also counts if
the previous version had data under the same name.
With one file return 5 for these signs, otherwise 0.
Short or pruned history can hide a loss.
Check one merge against the files as they were before it. Pause sync, close editors and merge into a new file.
In KeePassXC use Save As before merging. Autosave can overwrite the original.
Check each merge with its own originals.
Before each file use --key-file PATH and, if needed, --no-password.
Copy 1 is A, copy 2 is B. Give each file its own password in order, even when equal. MERGED comes last.
Skip key-only files. After the last password, scripts must end input. Extra input gives status 2.
With no passwords to read, input stays untouched. Use -- before paths that start with a dash.
Compare every current field and attachment by UUID, name and bytes. Use --all for current matches too.
Check each combination of fields and attachments together, including earlier versions under that UUID.
Combinations ignore order, group, time and protection. An absent standard field counts as empty
for combinations and versions only. Individual field checks still require the field.
Find earlier versions with show --history FILE --number N. Keep both originals.
Use list --numbers on the unchanged files for entry numbers. Check reference targets and clocks separately.
Exit 5: at least one original lacks a sign found in MERGED, a current value or combination is gone from MERGED
and its history, a value went back, an older edit won by date, or MERGED has a version no source has.
Exit 1: both copies changed a value that MERGED keeps in history, an entry moved into a bin,
missing values or combinations from source history, repeated sources, a copy holding
every MERGED version or a sign above that every original already shows. Exit 5 takes priority.
Exit 0: all combinations survive. Each value is current or in MERGED history after an apparent replacement.
An earlier merge can look like a later edit. If a password named here is the one you use now, take it back from
history. Use --all to check other replacements.
Earlier merges can hide a loss.
Exit 3 for wrong credentials, 2 for other failures. Discard any partial output.";

const REVIEW: u8 = 1;
const CHECK: u8 = 5;
const ONE_FILE: &str = "Use a private terminal. `show --history --reveal FILE ENTRY` prints passwords on the screen. If the old password is missing, check the dated .bak from before the edit.";
const SCOPE: &str = "This covers this merge only. If A or B was merged before, even by autosave, a value can be gone already.";
// Entries count seconds from year 1, files from 1970.
const YEAR_1970: u64 = 62135596800;
const STANDARD: [&[u8]; 5] = [b"Title", b"UserName", b"Password", b"URL", b"Notes"];

struct Input {
    path: PathBuf,
    key: Option<PathBuf>,
    asks: bool,
}

struct Bytes(Vec<u8>);

struct CopyView<'a> {
    names: ProtectedNames,
    items: Inventory<'a>,
    places: Disposition,
    current: BTreeMap<Vec<u8>, Row>,
    stamps: Vec<Option<u64>>,
    // No edit in this file can be later: when it was saved, or now.
    latest: u64,
    bins: Vec<usize>,
}

#[derive(Default)]
struct Summary {
    all: bool,
    lines: Vec<String>,
    checked: usize,
    history: usize,
    missing: usize,
    // Kept in history, and the change is seen in another copy.
    replaced: usize,
    // Those without a line of their own.
    quiet: usize,
    moved: bool,
    possible_overwrite: bool,
    warned: bool,
    urgent: Vec<String>,
    absent: Vec<String>,
    signs: Vec<String>,
    known: Vec<String>,
    earlier: Vec<String>,
}

pub fn run(arguments: Vec<OsString>) -> Result<u8, Failure> {
    if arguments.len() == 2 && arguments[1] == "--help" {
        print(USAGE.to_string())?;
        return Ok(0);
    }
    let parsed = inputs(arguments);
    let single = parsed.as_ref().is_some_and(|(_, files)| files.len() == 1);
    check_files(parsed).map_err(|mut error| {
        error.message.push_str("\n");
        error.message.push_str(if single { ONE_FILE } else { SCOPE });
        error
    })
}

fn check_files(parsed: Option<(bool, Vec<Input>)>) -> Result<u8, Failure> {
    let (all, files) = parsed.ok_or("expected `lost FILE` or `lost [--all] A B MERGED`. See `lost --help` for file options".to_string())?;
    let last = files.len() - 1;
    // Compare identities on the same handles we will read, before prompting.
    let mut handles = Vec::new();
    let mut ids = Vec::new();
    let mut latest = Vec::new();
    let now = crate::now()?;
    for (i, input) in files.iter().enumerate() {
        let handle = File::open(&input.path).map_err(|_| at_file(&label(i, last), "cannot open the database".to_string().into()))?;
        let meta = handle.metadata().map_err(|_| at_file(&label(i, last), "cannot identify the database".to_string().into()))?;
        ids.push((meta.dev(), meta.ino()));
        // Two seconds are the steps of a FAT time and the wait of an edit.
        latest.push(YEAR_1970 + now.min(meta.mtime().max(0) as u64) + 2);
        handles.push(handle);
    }
    for i in 0..last {
        if ids[i] == ids[last] {
            return Err(at_file(&label(i, last), "same file as MERGED. What it held before the merge can no longer be seen. Look for a backup from before the merge.".to_string().into()));
        }
    }
    let mut readers = Vec::new();
    for (index, file) in files.iter().enumerate() {
        let label = label(index, last);
        readers.push(unlock(file, &label).map_err(|error| at_file(&label, error))?);
    }
    if files.iter().any(|file| file.asks) {
        crate::password::check_end("extra input after the last file password. Supply one line per password")
            .map_err(|error| format!("Check incomplete. Keep the copies. {error}"))?;
    }

    // Each source can explain a difference in any other source.
    let mut summary = Summary { all, ..Summary::default() };
    for i in 1..last {
        if let Some(first) = ids[..i].iter().position(|id| id == &ids[i]) {
            summary.possible_overwrite = true;
            summary.lines.push(format!("Copies {} and {} are the same file. Check that you supplied both originals.", first + 1, i + 1));
        }
    }
    let result_label = label(last, last);
    let target = read(&mut handles[last]).map_err(|error| at_file(&result_label, error))?;
    let content = decrypt(&files[last], &readers[last].take(), &target).map_err(|error| at_file(&result_label, error))?;
    let mut merged = view(&content, latest[last], &mut summary.warned).map_err(|error| at_file(&result_label, error))?;
    if last == 0 {
        summary.check_result(&merged, &[]);
        summary.look_back(&merged, &[]);
        if summary.signs.is_empty() {
            summary.lines.push("No return to an older value found.".to_string());
        }
        summary.lines.push("Only one file was checked. Short or pruned history can hide a loss.".to_string());
        return summary.finish(true);
    }
    let mut contents = Vec::new();
    let mut identical = Vec::new();
    for i in 0..last {
        let encrypted = read(&mut handles[i]).map_err(|error| at_file(&label(i, last), error))?;
        identical.push(encrypted == target);
        contents.push(decrypt(&files[i], &readers[i].take(), &encrypted).map_err(|error| at_file(&label(i, last), error))?);
    }
    drop(target);
    let mut sources = Vec::new();
    for (i, bytes) in contents.iter().enumerate() {
        let source = view(bytes, latest[i], &mut summary.warned).map_err(|error| at_file(&label(i, last), error))?;
        if identical[i] || source.contains_result(&merged) {
            summary.possible_overwrite = true;
            let reason = if identical[i] {
                "has the same bytes as MERGED."
            } else {
                "has every entry version in MERGED. It may already hold the merge, or the merge added nothing new."
            };
            summary.lines.push(format!("Copy {} {reason} Check for a backup from before the merge.", i + 1));
        }
        if let Some(bin) = source.places.bin {
            for (group, id) in &source.places.groups {
                if *group == bin {
                    for (j, other) in &merged.places.groups {
                        if id == other && !merged.bins.contains(j) {
                            merged.bins.push(*j);
                        }
                    }
                }
            }
        }
        sources.push(source);
    }
    for (i, source) in sources.iter().enumerate() {
        summary.check(i + 1, source, &merged, &sources);
    }
    summary.check_result(&merged, &sources);
    summary.look_back(&merged, &sources);
    summary.check_versions(&merged, &sources);
    drop(sources);
    drop(contents);
    drop(merged);
    drop(content);
    summary.finish(false)
}

fn read(file: &mut File) -> Result<Vec<u8>, Failure> {
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|_| "cannot read the database".to_string())?;
    Ok(bytes)
}

fn inputs(arguments: Vec<OsString>) -> Option<(bool, Vec<Input>)> {
    let mut files = Vec::new();
    let mut words = arguments.into_iter().skip(1);
    let (mut all, mut options, mut asks, mut key) = (false, true, true, None);
    while let Some(word) = words.next() {
        if options && word.as_bytes().starts_with(b"-") {
            match word.as_bytes() {
                b"--" => options = false,
                b"--all" if !all => all = true,
                b"--key-file" if key.is_none() => key = Some(PathBuf::from(words.next()?)),
                b"--no-password" if asks => asks = false,
                _ => return None,
            }
            continue;
        }
        if !asks && key.is_none() {
            return None;
        }
        files.push(Input { path: PathBuf::from(word), key: key.take(), asks });
        asks = true;
    }
    if files.is_empty() || files.len() == 2 || key.is_some() || !asks { None } else { Some((all, files)) }
}

fn label(index: usize, last: usize) -> String {
    match index {
        0 if last == 0 => "FILE".to_string(),
        0 => "Copy 1 (A)".to_string(),
        1 => "Copy 2 (B)".to_string(),
        i if i == last => "MERGED".to_string(),
        i => format!("Copy {}", i + 1),
    }
}

fn at_file(label: &str, error: Failure) -> Failure {
    Failure { status: error.status, message: format!("Check incomplete. Keep the copies. {label}: {}", error.message) }
}

fn unlock(file: &Input, label: &str) -> Result<Option<Bytes>, Failure> {
    if !file.asks {
        return Ok(None);
    }
    if io::stdin().is_terminal() {
        write!(io::stderr(), "{label} ").map_err(|_| "cannot write the prompt".to_string())?;
    }
    Ok(Some(Bytes(password()?)))
}

fn decrypt(file: &Input, answer: &Option<Bytes>, encrypted: &[u8]) -> Result<Bytes, Failure> {
    let key = match &file.key {
        Some(path) => Some(Bytes(std::fs::read(path).map_err(|_| "cannot read the key file".to_string())?)),
        None => None,
    };
    let secret = Secret {
        password: answer.as_ref().map(|it| it.0.as_slice()),
        key_file: key.as_ref().map(|it| it.0.as_slice()),
    };
    Ok(Bytes(open(encrypted, &secret, &Limits::USUAL)?.content))
}

fn view<'a>(bytes: &'a Bytes, latest: u64, warned: &mut bool) -> Result<CopyView<'a>, Failure> {
    let content = read_content(&bytes.0)?;
    let places = disposition(&content).map_err(|error| match error {
        kdbx::Error::Unsupported(kdbx::Feature::Setting(name)) => format!("cannot tell which entries are in the recycle bin. Check {name}"),
        _ => "cannot read group, recycle bin or deletion record UUIDs".to_string(),
    })?;
    if !*warned && (places.current >= 2000 || places.stamps.len() >= 20000) {
        writeln!(io::stderr(), "comparing {} entries, this can take minutes", places.current)
            .map_err(|_| "cannot write the progress message".to_string())?;
        *warned = true;
    }
    let (items, names) = inventory_with_names(&content).map_err(|_| "cannot read every entry and UUID".to_string())?;
    let mut bins = Vec::new();
    if let Some(group) = places.bin {
        bins.push(group);
    }
    let mut stamps = vec![None; items.ids.len()];
    let mut seen = vec![false; items.ids.len()];
    for &(index, seconds) in &places.stamps {
        if index >= stamps.len() {
            return Err("cannot match an entry to its modification time".to_string().into());
        }
        stamps[index] = if seen[index] { None } else { seconds };
        seen[index] = true;
    }
    let mut view = CopyView { names, items, places, current: BTreeMap::new(), stamps, latest, bins };
    for row in rows(&view.items.vault) {
        if let Some(other) = view.current.insert(view.items.ids[row.index].clone(), row) {
            return Err(format!("entries {} and {} share a UUID", other.number, row.number).into());
        }
    }
    // History belongs to the enclosing entry even after duplication with a new UUID.
    for (index, entry) in view.items.vault.entries.iter().enumerate() {
        if let Some(parent) = entry.version_of {
            view.items.ids[index] = view.items.ids[parent].clone();
        }
    }
    Ok(view)
}

// Resealing changes the encrypted bytes. Compare the values instead,
// including unprotected fields and the bytes behind attachment references.
// Sorting borrowed pairs preserves duplicate names and ignores their order.
#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct Version<'a> {
    time: Option<u64>,
    combination: Combination<'a>,
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct Combination<'a> {
    fields: Vec<(&'a [u8], &'a [u8])>,
    files: Vec<(&'a [u8], &'a [u8])>,
}

impl CopyView<'_> {
    fn version(&self, index: usize) -> Version<'_> {
        let vault = &self.items.vault;
        let entry = &vault.entries[index];
        let mut fields: Vec<_> = entry.fields.iter().map(|f| (f.name.as_slice(), f.value.as_slice())).collect();
        let mut files: Vec<_> = entry.attachments.iter().map(|f| (f.name.as_slice(), vault.binaries[f.binary])).collect();
        // KeePassXC writes absent standard fields as empty on save.
        for name in STANDARD {
            if !fields.iter().any(|&(key, _)| key == name) {
                fields.push((name, b""));
            }
        }
        fields.sort_unstable();
        files.sort_unstable();
        Version { time: self.stamps[index], combination: Combination { fields, files } }
    }

    fn versions(&self, index: usize) -> impl Iterator<Item = Version<'_>> {
        std::iter::once(index).chain(self.history(index)).map(|i| self.version(i))
    }

    // A source can have extra versions that were pruned in the merge.
    fn contains_result(&self, merged: &Self) -> bool {
        merged.current.iter().all(|(id, row)| {
            let Some(source) = self.current.get(id) else { return false };
            let mut known: Vec<_> = self.versions(source.index).collect();
            known.sort_unstable();
            merged.versions(row.index).all(|v| known.binary_search(&v).is_ok())
        })
    }

    fn recycled(&self, index: usize) -> bool {
        let mut group = Some(self.items.vault.entries[index].group);
        while let Some(i) = group {
            if self.bins.contains(&i) {
                return true;
            }
            group = self.items.vault.groups[i].parent;
        }
        false
    }

    // History follows its current entry in document order, oldest first.
    fn history(&self, index: usize) -> std::ops::Range<usize> {
        let start = index + 1;
        let mut end = start;
        while end < self.items.ids.len() && self.items.vault.entries[end].version_of.is_some() {
            end += 1;
        }
        start..end
    }

    // Compare adjacent versions in document order, regardless of device clocks.
    fn previous(&self, index: usize) -> Option<usize> {
        self.history(index).rev().find(|&i| self.items.vault.entries[i].version_of == Some(index))
    }

    fn newly_empty(&self, index: usize, previous: usize, value: &Value<'_>) -> bool {
        let mut now = value.matches_at(self, index);
        let empty = if value.attachment { now.any(<[u8]>::is_empty) } else { now.all(<[u8]>::is_empty) };
        empty && value.matches_at(self, previous).any(|bytes| !bytes.is_empty())
    }

    fn field_kind(&self, index: usize, slot: usize) -> &'static str {
        if self.names.fields.contains(&(index, slot)) {
            return "protected field";
        }
        field_kind(&self.items.vault.entries[index].fields[slot])
    }

    fn slots(&self, index: usize) -> impl Iterator<Item = (&'static str, usize, Value<'_>)> {
        let vault = &self.items.vault;
        let entry = &vault.entries[index];
        let fields = entry.fields.iter().enumerate().map(move |(i, f)| {
            (self.field_kind(index, i), i + 1, Value { name: &f.name, bytes: &f.value, attachment: false })
        });
        fields.chain(entry.attachments.iter().enumerate().map(|(i, f)| {
            ("attachment", i + 1, Value { name: &f.name, bytes: vault.binaries[f.binary], attachment: true })
        }))
    }

    fn ordered(&self, index: usize) -> bool {
        let mut previous = None;
        for i in self.history(index).chain(std::iter::once(index)) {
            let Some(time) = self.stamps[i] else { return false };
            if previous.is_some_and(|t| t >= time) || (i != index && self.items.vault.entries[i].version_of != Some(index)) {
                return false;
            }
            previous = Some(time);
        }
        true
    }
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
struct Value<'a> {
    name: &'a [u8],
    bytes: &'a [u8],
    attachment: bool,
}

enum Change {
    // The named copy has this value in history, before the current one.
    Replaced { copy: usize, entry: usize, time: u64 },
    // The same, with a date that the clock of its device cannot have shown rightly.
    WrongDate { copy: usize, entry: usize, time: u64, older_won: bool },
    // The source remembers the current value as an older one.
    WentBack,
    // Changed apart. The dates in the files say which edit came last, or do not.
    OlderWon,
    LaterWon,
    Unclear,
}

fn field_kind(field: &kdbx::EntryField) -> &'static str {
    match field.name.as_slice() {
        b"Title" => "title at field",
        b"UserName" => "user name at field",
        b"Password" => "password at field",
        b"URL" => "address at field",
        b"Notes" => "notes at field",
        _ if field.is_protected => "protected field",
        _ => "custom field",
    }
}

impl Value<'_> {
    // Keep all matches until the caller decides whether it needs one, any or all.
    fn matches_at<'a, 'n>(&'n self, copy: &'a CopyView<'_>, index: usize) -> impl Iterator<Item = &'a [u8]> + 'n
    where 'a: 'n {
        let vault = &copy.items.vault;
        let entry = &vault.entries[index];
        let fields = if self.attachment { &[][..] } else { &entry.fields[..] };
        let files = if self.attachment { &entry.attachments[..] } else { &[][..] };
        let name = self.name;
        fields.iter().filter(move |f| f.name == name).map(|f| f.value.as_slice())
            .chain(files.iter().filter(move |f| f.name == name).map(move |f| vault.binaries[f.binary]))
    }

    fn unique_at<'a>(&self, copy: &'a CopyView<'_>, index: usize) -> Option<&'a [u8]> {
        let mut matches = self.matches_at(copy, index);
        let bytes = matches.next()?;
        if matches.next().is_some() { return None; }
        Some(bytes)
    }

    // As for a version, order can differ but multiplicity matters.
    fn all_at<'a>(&self, copy: &'a CopyView<'_>, index: usize) -> Vec<&'a [u8]> {
        let mut values: Vec<_> = self.matches_at(copy, index).collect();
        values.sort_unstable();
        values
    }

    // Read backwards past any edits that kept the current value.
    fn put_back(&self, copy: &CopyView<'_>, index: usize) -> bool {
        let mut different = false;
        for i in copy.history(index).rev() {
            // A repeated name is evidence of a change only if every value differs.
            let mut values = self.matches_at(copy, i);
            let Some(first) = values.next() else { continue };
            if first != self.bytes && !values.any(|bytes| bytes == self.bytes) {
                different = true;
            } else if different {
                return true;
            }
        }
        false
    }

    fn start_of_run(&self, copy: &CopyView<'_>, index: usize, bytes: &[u8]) -> usize {
        let mut first = index;
        for i in copy.history(index).rev() {
            if self.unique_at(copy, i) != Some(bytes) { break; }
            first = i;
        }
        first
    }

    // Equal seconds on different devices can also contradict a match.
    fn compatible(&self, source: &CopyView<'_>, index: usize, other: &CopyView<'_>, target: usize) -> bool {
        if !source.ordered(index) || !other.ordered(target) { return false; }
        let mut times = BTreeMap::new();
        for i in source.history(index).chain(std::iter::once(index)) {
            times.insert(source.stamps[i], i);
        }
        for i in other.history(target).chain(std::iter::once(target)) {
            if let Some(&j) = times.get(&other.stamps[i]) {
                if self.all_at(source, j) != self.all_at(other, i) { return false; }
            }
        }
        true
    }

    // When the current run of this value began. History can be cut, so the first
    // version left gives only the latest possible date: then the flag is false.
    fn since(&self, copy: &CopyView<'_>, index: usize, bytes: &[u8]) -> Option<(u64, bool)> {
        if !copy.ordered(index) { return None; }
        let first = self.start_of_run(copy, index, bytes);
        let oldest = copy.history(index).next().unwrap_or(index);
        Some((copy.stamps[first]?, first != oldest))
    }

    fn change(&self, source: &CopyView<'_>, index: usize, result: Option<&[u8]>, copies: &[CopyView<'_>]) -> Change {
        let Some(current) = result else { return Change::Unclear };
        if self.unique_at(source, index) != Some(self.bytes) {
            return Change::Unclear;
        }
        if source.history(index).any(|i| self.unique_at(source, i) == Some(current)) {
            return Change::WentBack;
        }
        // Find the start of the last uninterrupted run. A notes edit keeps
        // that version. Changing away and back starts a different one.
        let first = self.start_of_run(source, index, self.bytes);
        let mut winner: Option<(u64, bool)> = None;
        // Another original may contradict a plausible replacement.
        let mut replacement = None;
        let mut wrong_date = None;
        let mut unclear = false;
        for (number, other) in copies.iter().enumerate() {
            let Some(row) = other.current.get(&source.items.ids[index]) else { continue };
            if self.unique_at(other, row.index) != Some(current) { continue; }
            for j in other.history(row.index) {
                if self.unique_at(other, j) != Some(self.bytes) { continue; }
                if source.stamps[first] == other.stamps[j] && self.compatible(source, index, other, row.index) {
                    // Date the start of the winning run, not a later unrelated edit.
                    let start = self.start_of_run(other, row.index, current);
                    if let Some(time) = other.stamps[start] {
                        let (copy, entry) = (number + 1, row.number);
                        if time > other.latest {
                            wrong_date.get_or_insert((copy, entry, time));
                        } else if replacement.is_none() {
                            replacement = Some(Change::Replaced { copy, entry, time });
                        }
                        break;
                    }
                }
            }
            if let Some(since) = self.since(other, row.index, current) {
                winner = Some(winner.map_or(since, |it| it.min(since)));
            } else {
                unclear = true;
            }
        }
        // One ordered copy can show the older edit won even if another has bad dates.
        let start = self.since(source, index, self.bytes);
        let older_won = matches!((start, winner), (Some((lost, true)), Some((won, _))) if won < lost);
        if let Some((copy, entry, time)) = wrong_date {
            return Change::WrongDate { copy, entry, time, older_won };
        }
        if older_won { return Change::OlderWon; }
        if unclear { return Change::Unclear; }
        match (start, winner, replacement) {
            // Another original already had the winning value at or before the purported change.
            (Some((lost, _)), Some((won, _)), _) if won <= lost => Change::Unclear,
            (_, _, Some(change)) => change,
            (Some((lost, _)), Some((won, true)), _) if won > lost => Change::LaterWon,
            _ => Change::Unclear,
        }
    }
}

impl Summary {
    fn warning(&mut self, shared: bool, line: String) {
        if shared {
            self.known.push(format!("{line} Every original already shows this."));
        } else {
            self.signs.push(line);
        }
    }

    // The same UUID must be both live and marked deleted in each original.
    fn check_result(&mut self, result: &CopyView<'_>, sources: &[CopyView<'_>]) {
        let single = sources.is_empty();
        let group = if single { "Group" } else { "MERGED group" };
        let entry = if single { "Entry" } else { "MERGED entry" };
        let deleted: BTreeSet<_> = result.places.deleted.iter().collect();
        let mut groups = Vec::new();
        let mut entries = Vec::new();
        if !deleted.is_empty() {
            for source in sources {
                let records: BTreeSet<_> = source.places.deleted.iter().collect();
                let live = source.places.groups.iter().map(|(_, id)| id);
                groups.push(live.filter(|id| records.contains(*id)).collect::<BTreeSet<_>>());
                entries.push(records.into_iter().filter(|id| source.current.contains_key(*id)).collect::<BTreeSet<_>>());
            }
        }
        for (index, id) in &result.places.groups {
            if deleted.contains(id) {
                let shared = !single && groups.iter().all(|ids| ids.contains(id));
                self.warning(shared, format!("{group} {} also has a deletion record. Keep a separate copy before syncing.", index + 1));
            }
        }
        for row in rows(&result.items.vault) {
            let id = &result.items.ids[row.index];
            if deleted.contains(id) {
                let shared = !single && entries.iter().all(|ids| ids.contains(id));
                self.warning(shared, format!("{entry} {} also has a deletion record. Keep a separate copy before syncing.", row.number));
            }
            self.check_empty(result, &row, entry, sources);
        }
    }

    fn check_empty(&mut self, result: &CopyView<'_>, row: &Row, entry: &str, sources: &[CopyView<'_>]) {
        let Some(previous) = result.previous(row.index) else { return };
        let version = previous - row.index;
        let n = row.number;
        let shared = |value: &Value<'_>| !sources.is_empty() && sources.iter().all(|source| {
            let Some(other) = source.current.get(&result.items.ids[row.index]) else { return false };
            let Some(last) = source.previous(other.index) else { return false };
            source.newly_empty(other.index, last, value)
        });
        for (_, slot, value) in result.slots(row.index) {
            if value.attachment && value.bytes.is_empty() && result.newly_empty(row.index, previous, &value) {
                let line = if value.matches_at(result, previous).any(<[u8]>::is_empty) {
                    format!("{entry} {n}, attachment {slot} is empty. Check earlier version {version} for data under the same name.")
                } else {
                    format!("{entry} {n}, attachment {slot} is now empty. Check earlier version {version}.")
                };
                self.warning(shared(&value), line);
            }
        }
        for (_, slot, value) in result.slots(previous) {
            if value.attachment || value.bytes.is_empty() { continue; }
            let label = match value.name {
                b"Password" => "password",
                b"otp" | b"TOTP Seed" | b"TimeOtp-Secret" | b"TimeOtp-Secret-Hex"
                | b"TimeOtp-Secret-Base32" | b"TimeOtp-Secret-Base64" | b"HmacOtp-Secret"
                | b"HmacOtp-Secret-Hex" | b"HmacOtp-Secret-Base32" | b"HmacOtp-Secret-Base64" => "one-time code secret",
                _ => continue,
            };
            if result.newly_empty(row.index, previous, &value) {
                let label = if result.names.fields.contains(&(previous, slot - 1)) { "protected field" } else { label };
                self.warning(shared(&value), format!("{entry} {n}, {label} is now empty or absent. Check earlier version {version}, field {slot}."));
            }
        }
    }

    // A return that every original already shows is not the work of this merge.
    // Without a lower status one repair would give 5 at each later merge.
    fn look_back(&mut self, merged: &CopyView<'_>, sources: &[CopyView<'_>]) {
        let place = if sources.is_empty() { "Entry" } else { "MERGED entry" };
        let vault = &merged.items.vault;
        for row in rows(vault) {
            if merged.history(row.index).len() < 2 { continue; }
            for (kind, slot, value) in merged.slots(row.index) {
                if !value.put_back(merged, row.index) { continue; }
                let label = format!("{place} {}, {kind} {slot}", row.number);
                let shows = |source: &CopyView<'_>| source.current.get(&merged.items.ids[row.index])
                    .is_some_and(|it| {
                        let mut values = value.matches_at(source, it.index);
                        values.next() == Some(value.bytes) && values.all(|bytes| bytes == value.bytes)
                            && value.put_back(source, it.index)
                    });
                if !sources.is_empty() && sources.iter().all(shows) {
                    self.known.push(format!("{label}: an older value was current again in every copy before this merge. Check the history once."));
                } else {
                    self.signs.push(format!("{label}: an older value is current again. Check the history."));
                }
            }
        }
    }

    fn check_versions(&mut self, merged: &CopyView<'_>, sources: &[CopyView<'_>]) {
        for row in rows(&merged.items.vault) {
            let id = &merged.items.ids[row.index];
            let mut known = Vec::new();
            for source in sources {
                if let Some(other) = source.current.get(id) {
                    known.extend(source.versions(other.index));
                }
            }
            known.sort_unstable();
            if merged.versions(row.index).any(|v| known.binary_search(&v).is_err()) {
                self.signs.push(format!("MERGED entry {} has a version no source has. Check the originals and any later edits.", row.number));
            }
        }
    }

    fn check(&mut self, number: usize, source: &CopyView<'_>, merged: &CopyView<'_>, copies: &[CopyView<'_>]) {
        let mut shared = false;
        let mut row = 0;
        let counted = self.checked;
        let reports = compare(&source.items, &merged.items);
        for (index, report) in reports.iter().enumerate() {
            let Some(report) = report else { continue };
            row += 1;
            let label = format!("Copy {number}, entry {row}");
            let id = &source.items.ids[index];
            let found = merged.current.get(id);
            // A different version may witness each individual value. Require
            // one witness for the whole combination too, regardless of time.
            let mut seen = BTreeSet::new();
            if let Some(target) = found {
                seen.extend(merged.versions(target.index).map(|v| v.combination));
            }
            for (n, version) in source.versions(index).enumerate() {
                if seen.insert(version.combination) {
                    if n == 0 {
                        self.signs.push(format!("{label}: current combination missing from MERGED and its history."));
                    } else {
                        self.known.push(format!("{label}, earlier version {n}: combination missing from MERGED and its history."));
                    }
                }
            }
            // Current values already get a report, including those in another source.
            // Index only this UUID. Keep one location per missing value in this copy.
            if !source.history(index).is_empty() {
                let mut accounted = BTreeSet::new();
                for copy in copies {
                    if let Some(other) = copy.current.get(id) {
                        accounted.extend(copy.slots(other.index).map(|(_, _, v)| v));
                    }
                }
                if let Some(target) = found {
                    for i in std::iter::once(target.index).chain(merged.history(target.index)) {
                        accounted.extend(merged.slots(i).map(|(_, _, v)| v));
                    }
                }
                for i in source.history(index) {
                    for (kind, slot, value) in source.slots(i) {
                        if accounted.insert(value) {
                            let n = i - index;
                            self.earlier.push(format!("{label}, earlier version {n}, {kind} {slot}: missing from MERGED and its history"));
                        }
                    }
                }
            }
            let context;
            if let Some(target) = found {
                shared = true;
                let n = target.number;
                if merged.recycled(target.index) {
                    context = format!(" (merged entry {n} in recycle bin)");
                    if !source.recycled(index) {
                        self.moved = true;
                        self.lines.push(format!("{label} moved to the recycle bin (merged entry {n})"));
                    } else if self.all {
                        self.lines.push(format!("{label} is still in the recycle bin (merged entry {n})"));
                    }
                } else {
                    context = format!(" (merged entry {n})");
                }
            } else if merged.places.deleted.contains(id) {
                context = " (deletion recorded)".to_string();
                shared = true;
            } else {
                context = " (entry UUID absent)".to_string();
            }

            let mut item = |kind: &str, slot: usize, value: Value<'_>, verdict: Survival| {
                let is_secret = !value.attachment && (value.name == b"Password"
                    || source.names.fields.contains(&(index, slot - 1))
                    || source.items.vault.entries[index].fields[slot - 1].is_protected);
                self.checked += 1;
                let empty = if value.bytes.is_empty() { " (empty)" } else { "" };
                let state = match verdict {
                    Survival::Current => {
                        if self.all {
                            self.lines.push(format!("{label}, {kind} {slot}{empty}: current{context}"));
                        }
                        return;
                    }
                    Survival::History => {
                        let target = found.map(|it| it.index);
                        let version = target.and_then(|it| merged.history(it).rev().find(|&i| value.unique_at(merged, i) == Some(value.bytes)).map(|i| i - it));
                        version.map_or("only in MERGED history".to_string(), |n| format!("only in MERGED history, version {n}"))
                    }
                    Survival::Missing => "missing from MERGED and its history".to_string(),
                };
                let result = found.and_then(|target| value.unique_at(merged, target.index));
                let change = value.change(source, index, result, copies);
                let older = "an older edit won by date (check both)";
                let why = match change {
                    Change::Replaced { copy, entry, time } => {
                        let date = crate::saving::version_date(time);
                        // A previous merge can produce exactly this history.
                        format!("appears to have been replaced (copy {copy}, entry {entry}, {date})")
                    }
                    Change::WrongDate { copy, entry, time, older_won } => {
                        let date = crate::saving::version_date(time);
                        let warning = format!("appears to have been replaced at a date that cannot be right (check both, copy {copy}, entry {entry}, {date})");
                        if older_won { format!("{older}. In another copy the value {warning}") } else { warning }
                    }
                    Change::WentBack => "went back (check both)".to_string(),
                    Change::OlderWon => older.to_string(),
                    Change::LaterWon => "the later edit won by date (check both)".to_string(),
                    Change::Unclear => "the files cannot tell which edit is newer (check both)".to_string(),
                };
                let line = format!("{label}, {kind} {slot}{empty}: {why}, {state}{context}");
                if verdict == Survival::Missing { self.missing += 1; } else { self.history += 1; }
                if matches!(change, Change::WentBack | Change::OlderWon | Change::WrongDate { older_won: true, .. }) {
                    self.urgent.push(line);
                } else if verdict == Survival::Missing {
                    self.absent.push(line);
                } else if matches!(change, Change::Replaced { .. }) {
                    self.replaced += 1;
                    // A password that is no longer current is never only a number.
                    if self.all || is_secret { self.lines.push(line); } else { self.quiet += 1; }
                } else {
                    self.lines.push(line);
                }
            };
            let verdicts = report.fields.iter().chain(report.attachments.iter());
            for ((kind, slot, value), verdict) in source.slots(index).zip(verdicts) {
                item(kind, slot, value, *verdict);
            }
        }
        if self.checked == counted {
            self.lines.push(format!("Copy {number} has no current fields or attachments to check."));
        } else if !shared {
            self.lines.push(format!("Copy {number} shares no entry IDs with the result. Check the files or changed UUIDs."));
        }
    }

    fn finish(mut self, single: bool) -> Result<u8, Failure> {
        let unresolved = self.missing + self.history;
        let unclear = self.history + self.missing - self.replaced - self.urgent.len();
        let status = if self.missing > 0 || !self.urgent.is_empty() || !self.signs.is_empty() {
            CHECK
        } else if unclear > 0 || self.moved || self.possible_overwrite || !self.known.is_empty() || !self.earlier.is_empty() {
            REVIEW
        } else {
            0
        };
        let back = self.urgent.len();
        self.urgent.extend(self.absent);
        self.urgent.extend(self.signs);
        self.urgent.extend(self.known);
        let earlier = self.earlier.len();
        self.urgent.extend(self.earlier);
        self.urgent.extend(self.lines);
        if self.moved {
            self.urgent.push("Check the recycle bin before emptying it.".to_string());
        }
        if !single {
            if self.quiet > 0 {
                let (values, them) = if self.quiet == 1 { ("other value appears", "it") } else { ("other values appear", "them") };
                self.urgent.push(format!("{} {values} to have been replaced. An earlier merge can look like a later edit. Use --all to check {them} in MERGED history.", self.quiet));
            }
            if self.possible_overwrite {
                self.urgent.push("This check may be empty. Verify that you have both originals.".to_string());
            }
            if status == CHECK || unclear > 0 {
                self.urgent.push("Keep the copies. Use show FILE --number N for each reported entry. Recover into a separate copy of MERGED if needed.".to_string());
            }
            if self.checked == 0 {
                self.urgent.push("No current fields or attachments to check.".to_string());
            } else {
                let current = self.checked - unresolved;
                let mut totals = format!("{current} current, {back} older again, {} replaced, {unclear} unclear.", self.replaced);
                if back + unclear > 0 {
                    totals.push_str(&format!(" Of those needing a check, {} missing, {} only in history.", self.missing, self.history - self.replaced));
                }
                self.urgent.push(totals);
            }
            if earlier > 0 {
                self.urgent.push(format!("Missing values from earlier versions, counted once per copy and entry: {earlier}. Keep the originals."));
            }
        }
        self.urgent.push(if single { ONE_FILE } else { SCOPE }.to_string());
        self.urgent.into_iter().try_for_each(print).map_err(|error| Failure {
            status: error.status, message: format!("Check incomplete. Keep the copies. Discard partial output. {}", error.message),
        })?;
        Ok(status)
    }
}

// Limit the lifetime of plaintext owned here. Library and input buffers can still hold copies.
fn clear(bytes: &mut [u8]) {
    for byte in &mut *bytes {
        *byte = 0;
    }
    let _ = core::hint::black_box(bytes);
}

impl Drop for Bytes {
    fn drop(&mut self) {
        clear(&mut self.0);
    }
}

impl Drop for CopyView<'_> {
    fn drop(&mut self) {
        for entry in &mut self.items.vault.entries {
            for field in &mut entry.fields {
                clear(&mut field.name);
                clear(&mut field.value);
            }
            for file in &mut entry.attachments {
                clear(&mut file.name);
            }
        }
        for group in &mut self.items.vault.groups {
            if let Some(name) = &mut group.name {
                clear(name);
            }
        }
    }
}
