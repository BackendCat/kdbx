//! The errors of the library in words.

use kdbx::{Error, Excess, Feature, Place};

/// What the user reads for an error of the library.
pub fn in_words(error: Error) -> String {
    let words = match error {
        Error::NotKeePass => "this is no KeePass file",
        Error::Version { major, minor } => {
            let way = if major < 4 { ". KeePassXC can save it as KDBX 4: in its database settings, under encryption" } else { "" };
            return format!("this is a KeePass file of version {major}.{minor}. Only 4.0 and 4.1 can be read{way}");
        }
        Error::WrongKey => {
            "the password or the key file is wrong, or the file needs a hardware key too, which can't be used here. \
             (Or somebody changed the start of the file so that it looks whole.)"
        }
        Error::KeyFile => {
            "the key file is XML, but it is damaged, of an unknown version, or written in a way that KeePass does not use"
        },
        Error::Damaged(place) => {
            return format!("the file is damaged, so nothing of it is shown: {}", place_in_words(place));
        }
        Error::Unsupported(feature) => {
            let what = match feature {
                Feature::Twofish => "it is encrypted with Twofish",
                Feature::Cipher => "it is encrypted with an unknown cipher",
                Feature::Derivation => "its key is derived in an unknown way",
                Feature::Argon2 => "it uses Argon2 of another version than 0x13, or with a secret or associated data",
                Feature::Compression => "it is packed in an unknown way",
                Feature::Dictionary => "the parameters of its key are in a dictionary of another version than 1",
                Feature::Gzip => "its gzip header has flags or names a compression method other than deflate",
                Feature::Stream => "its protected values are encrypted with another cipher than ChaCha20",
                Feature::MixedText => "its document has CDATA, or a text beside elements or comments, which KeePass does not write",
                Feature::Entity => "its document has an entity in an attribute or in an encrypted value, which KeePass does not write",
                Feature::Encoding => {
                    return "the file's document says that it is not in UTF-8. Only US-ASCII is read beside that, and not changed".to_string();
                }
                Feature::Namespace => {
                    return "the place has names of an XML namespace, which KeePass does not write, so it is not changed".to_string();
                }
                Feature::TwoFields => return "the entry has two fields of this name, so neither is changed".to_string(),
                Feature::TextTime => return "the file has times as text, which version 4 does not write, so it is not changed".to_string(),
                Feature::Setting(name) => {
                    let refused = match name {
                        "HistoryMaxItems" | "HistoryMaxSize" => "no entry of it is edited",
                        "RecycleBinEnabled" | "RecycleBinUUID" => "nothing is removed from it",
                        _ => "no such field is added to it",
                    };
                    return format!("the file's setting {name} has a value that programs don't read alike, or is there twice, so {refused}");
                }
                Feature::GroupId(group) => {
                    return format!("the UUID of group {group} is not 16 bytes in Base64, so no entry is moved (the outermost group is 0)");
                }
                Feature::NoBin => {
                    return "the file wants no recycle bin (RecycleBinEnabled), and nothing is deleted for good here".to_string();
                }
                Feature::InBin => return "the entry is in the recycle bin already, and nothing is deleted for good here".to_string(),
            };
            return format!("this file can't be read: {what}");
        }
        Error::Unwritable => "the changed file did not pass its own check, so nothing was written. This is a bug",
        Error::NotThere => "this entry can't be changed. Check for a missing element such as Meta or for earlier versions with histories of their own",
        Error::Character => "a new text has a character that the file can't hold, such as a control character, or is not UTF-8",
        Error::TooCostly(excess) => {
            let what = match excess {
                Excess::Memory => "more than 1 GiB of memory for its key",
                Excess::Mixing => "Argon2 over more than 32 GiB for its key",
                Excess::Rounds => "more than 100 million rounds of AES for its key",
                Excess::Content => "more than 512 MiB for its content",
                Excess::Pieces => "more than 16,777,216 pieces for its document, which would take many GiB of memory",
            };
            return format!("the file asks for {what}, which is refused");
        }
    };
    words.to_string()
}

fn place_in_words(place: Place) -> String {
    let words = match place {
        Place::Header => "its header is malformed, or not what was written",
        Place::Block(number) => return format!("the password is right, and block {number} is not what was written"),
        Place::End => "there is something behind its end. Keep a copy of this file. If KeePassXC opens it, saving a change there drops the extra bytes",
        Place::Packing => "the content can't be unpacked",
        Place::Fields => "the fields of the content don't fit together",
        Place::Document => "the document inside is not one that KeePass writes",
        Place::Protected => "a protected value can't be decrypted",
    };
    words.to_string()
}
