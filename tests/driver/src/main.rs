//! For tests: prints all that the library reads from a file, and tries damaged copies of a file.
//!
//! size=LIMIT FILE PASSWORD KEY_FILE    report content length under the given byte limit
//! dump FILE PASSWORD KEY_FILE    the vault, one fact a line, texts in hexadecimal digits
//! count FILE PASSWORD KEY_FILE   counts copies of the bytes of FILE.span in the decrypted content
//! save FILE PASSWORD KEY_FILE    makes the edits that FILE.edits has, one a line, and writes the document to FILE.new:
//!                                  set ENTRY NOW FIELD..    add GROUP ID NOW FIELD..    move ENTRY GROUP NOW
//!                                  recycle ENTRY ID NOW     rename GROUP NAME           group PARENT NAME ID NOW
//!                                where FIELD is NAME=VALUE or NAME*VALUE, protected
//! damage FILE PASSWORD KEY_FILE  opens each beginning of the file and each copy with one changed bit
//!
//! PASSWORD and the parts of an edit but for numbers are in hexadecimal digits. `-` stands for no password or no key file.

use kdbx::{
    Document, EntryField, Error, Excess, Feature, Fresh, Limits, Opened, Place, Secret, open, read_content, read_vault,
};
use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let [command, path, password, key_path] = arguments.as_slice() else {
        eprintln!("usage: driver dump|count|save|damage|size=LIMIT FILE PASSWORD KEY_FILE");
        return ExitCode::from(2);
    };
    let file = std::fs::read(path).unwrap();
    let password = if password == "-" { None } else { Some(encoding::from_hex(password.as_bytes()).unwrap()) };
    let key_file = if key_path == "-" { None } else { Some(std::fs::read(key_path).unwrap()) };
    let secret = Secret { password: password.as_deref(), key_file: key_file.as_deref() };
    if command == "damage" {
        damage(&file, &secret);
        return ExitCode::SUCCESS;
    }
    let mut limits = Limits::USUAL;
    let size = command.strip_prefix("size=");
    if let Some(value) = size {
        limits.content = value.parse().unwrap();
    }
    let done = open(&file, &secret, &limits).and_then(|opened| {
        if size.is_some() {
            println!("{}", opened.content.len());
            return Ok(());
        }
        match command.as_str() {
            "count" => {
                let span = std::fs::read(format!("{path}.span")).unwrap();
                println!("{}", opened.content.windows(span.len()).filter(|bytes| *bytes == span.as_slice()).count());
                Ok(())
            }
            "save" => save(&opened, &secret, path),
            _ => dump(&opened),
        }
    });
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            println!("error {}", name(error));
            ExitCode::from(1)
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    String::from_utf8(encoding::to_hex(bytes)).unwrap()
}

fn index(index: Option<usize>) -> String {
    index.map(|index| index.to_string()).unwrap_or("-".to_string())
}

fn dump(opened: &Opened) -> Result<(), Error> {
    let content = read_content(&opened.content)?;
    let vault = read_vault(&content)?;
    for group in &vault.groups {
        let name = group.name.as_ref().map(|name| hex(name)).unwrap_or("-".to_string());
        println!("group {} {name}", index(group.parent));
    }
    for entry in &vault.entries {
        println!("entry {} {}", entry.group, index(entry.version_of));
        for field in &entry.fields {
            println!("field {} {} {}", field.is_protected, hex(&field.name), hex(&field.value));
        }
        for attachment in &entry.attachments {
            let digest = hex(&sha256::sha256(vault.binaries[attachment.binary]));
            println!("attachment {} {} {digest}", hex(&attachment.name), attachment.binary);
        }
    }
    Ok(())
}

fn save(opened: &Opened, secret: &Secret, path: &str) -> Result<(), Error> {
    let content = read_content(&opened.content)?;
    let mut document = Document::from_content(&content)?;
    let edits = std::fs::read_to_string(format!("{path}.edits")).unwrap_or_default();
    for line in edits.lines() {
        document = edited(document, line, opened.header.minor)?;
    }
    let Ok(fresh) = Fresh::draw() else { panic!("no random bytes") };
    let file = document.seal(&opened.header, secret, &Limits::USUAL, fresh)?;
    std::fs::write(format!("{path}.new"), file).unwrap();
    Ok(())
}

fn edited<'a>(document: Document<'a>, line: &str, minor: u16) -> Result<Document<'a>, Error> {
    let words: Vec<&str> = line.split(' ').collect();
    let number = |place: usize| words[place].parse::<usize>().unwrap();
    let time = |place: usize| words[place].parse::<u64>().unwrap();
    let text = |place: usize| encoding::from_hex(words[place].as_bytes()).unwrap();
    let id = |place: usize| <[u8; 16]>::try_from(text(place).as_slice()).unwrap();
    match words[0] {
        "set" => match document.set_fields(number(1), fields(&words[3..]), &document.history_limits()?, time(2))? {
            Some(edit) => Ok(edit.document),
            None => Ok(document),
        },
        "add" => document.add_entry(number(1), fields(&words[4..]), &id(2), time(3)),
        "move" => document.move_entry(number(1), number(2), minor, time(3)),
        "recycle" => document.recycle(number(1), b"Recycle Bin", &id(2), minor, time(3)),
        "rename" => document.rename_group(number(1), &text(2), time(3)),
        "group" => document.add_group(number(1), &text(2), &id(3), time(4)),
        _ => panic!("no such edit"),
    }
}

fn fields(words: &[&str]) -> Vec<EntryField> {
    let field = |word: &&str| {
        let is_protected = word.contains('*');
        let (name, value) = word.split_once(['=', '*']).unwrap();
        let bytes = |digits: &str| encoding::from_hex(digits.as_bytes()).unwrap();
        EntryField { name: bytes(name), value: bytes(value), is_protected }
    };
    words.iter().map(field).collect()
}

fn damage(file: &[u8], secret: &Secret) {
    let mut tried = 0;
    let mut accepted = 0;
    let mut try_one = |copy: &[u8]| {
        tried += 1;
        if open(copy, secret, &Limits::USUAL).is_ok() {
            accepted += 1;
        }
    };
    for end in 0..file.len() {
        try_one(&file[..end]);
    }
    let mut copy = file.to_vec();
    for place in 0..file.len() {
        for bit in 0..8 {
            copy[place] ^= 1 << bit;
            try_one(&copy);
            copy[place] ^= 1 << bit;
        }
    }
    copy.push(0);
    try_one(&copy);
    println!("tried {tried} accepted {accepted}");
}

fn name(error: Error) -> String {
    match error {
        Error::NotKeePass => "not-keepass".to_string(),
        Error::Version { major, minor } => format!("version-{major}.{minor}"),
        Error::WrongKey => "wrong-key".to_string(),
        Error::KeyFile => "key-file".to_string(),
        Error::Unsupported(feature) => format!("unsupported-{}", match feature {
            Feature::Twofish => "twofish",
            Feature::Cipher => "cipher",
            Feature::Derivation => "derivation",
            Feature::Argon2 => "argon2",
            Feature::Compression => "compression",
            Feature::Dictionary => "dictionary",
            Feature::Gzip => "gzip",
            Feature::Stream => "stream",
            Feature::MixedText => "mixed-text",
            Feature::Entity => "entity",
            Feature::Encoding => "encoding",
            Feature::Namespace => "namespace",
            Feature::TwoFields => "two-fields",
            Feature::TextTime => "text-time",
            Feature::Setting(name) => return format!("unsupported-setting-{name}"),
            Feature::GroupId(group) => return format!("unsupported-group-id-{group}"),
            Feature::NoBin => "no-bin",
            Feature::InBin => "in-bin",
        }),
        Error::Damaged(place) => format!("damaged-{}", match place {
            Place::Header => "header".to_string(),
            Place::Block(number) => format!("block-{number}"),
            Place::End => "end".to_string(),
            Place::Packing => "packing".to_string(),
            Place::Fields => "fields".to_string(),
            Place::Document => "document".to_string(),
            Place::Protected => "protected".to_string(),
        }),
        Error::Unwritable => "unwritable".to_string(),
        Error::NotThere => "not-there".to_string(),
        Error::Character => "character".to_string(),
        Error::TooCostly(excess) => format!("too-costly-{}", match excess {
            Excess::Memory => "memory",
            Excess::Mixing => "mixing",
            Excess::Rounds => "rounds",
            Excess::Content => "content",
            Excess::Pieces => "pieces",
        }),
    }
}
