//! The errors of the library in words.

use kdbx::{Error, Excess, Feature, Place};

/// What the user reads for an error of the library.
pub fn in_words(error: Error) -> String {
    let words = match error {
        Error::NotKeePass => "this is no KeePass file",
        Error::Version { major, minor } => {
            return format!("this is a KeePass file of version {major}.{minor}. Only 4.0 and 4.1 can be read");
        }
        Error::WrongKey => {
            "the password or the key file is wrong. (Or somebody changed the start of the file so that it looks whole.)"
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
                Feature::Gzip => "its gzip header has flags, such as for a file name, which KeePass does not write",
                Feature::Stream => "its protected values are encrypted with another cipher than ChaCha20",
                Feature::MixedText => "its document has CDATA, or a text beside elements or comments, which KeePass does not write",
                Feature::Entity => "its document has an entity in an attribute or in an encrypted value, which KeePass does not write",
            };
            return format!("this file can't be read: {what}");
        }
        Error::TooCostly(excess) => {
            let what = match excess {
                Excess::Memory => "more than 1 GiB of memory for its key",
                Excess::Mixing => "Argon2 over more than 32 GiB for its key",
                Excess::Rounds => "more than 100 million rounds of AES for its key",
                Excess::Content => "more than 512 MiB for its content",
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
        Place::End => "there is something behind its end",
        Place::Packing => "the content can't be unpacked",
        Place::Fields => "the fields of the content don't fit together",
        Place::Document => "the document inside is not one that KeePass writes",
        Place::Protected => "a protected value can't be decrypted",
    };
    words.to_string()
}
