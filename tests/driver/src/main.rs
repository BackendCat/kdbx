//! For tests: prints all that the library reads from a file, and tries damaged copies of a file.
//!
//! dump FILE PASSWORD KEY_FILE    the vault, one fact a line, texts in hexadecimal digits
//! save FILE PASSWORD KEY_FILE    writes the same document as a new file, FILE.new
//! damage FILE PASSWORD KEY_FILE  opens each beginning of the file and each copy with one changed bit
//!
//! PASSWORD is in hexadecimal digits, and `-` stands for none, as for KEY_FILE.

use kdbx::{Document, Error, Excess, Feature, Fresh, Limits, Opened, Place, Secret, open, read_content, read_vault};
use std::env;
use std::process::ExitCode;

fn main() -> ExitCode {
    let arguments: Vec<String> = env::args().skip(1).collect();
    let [command, path, password, key_path] = arguments.as_slice() else {
        eprintln!("usage: driver dump|save|damage FILE PASSWORD KEY_FILE");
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
    let done = open(&file, &secret, &Limits::USUAL).and_then(|opened| {
        if command == "save" { save(&opened, &secret, &format!("{path}.new")) } else { dump(&opened) }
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
    let document = Document::from_content(&read_content(&opened.content)?)?;
    let Ok(fresh) = Fresh::draw() else { panic!("no random bytes") };
    let file = document.seal(&opened.header, secret, &Limits::USUAL, fresh)?;
    std::fs::write(path, file).unwrap();
    Ok(())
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
        Error::TooCostly(excess) => format!("too-costly-{}", match excess {
            Excess::Memory => "memory",
            Excess::Mixing => "mixing",
            Excess::Rounds => "rounds",
            Excess::Content => "content",
        }),
    }
}
