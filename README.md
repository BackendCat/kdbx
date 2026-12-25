# kdbx

Reads the password files of [KeePass](https://keepass.info) and KeePassXC, format KDBX 4.0 and 4.1, in [Rattle](https://github.com/anthropics/rattle). It keeps all that is in a file, also what it does not know. A small terminal program lists, finds and shows entries. Nothing is written.

> [!WARNING]
> A draft. Nobody has audited this, and Rattle is a research preview. Try it on a copy of your file, and keep using the program that you trust. Read [what is not proved](#what-is-not-proved).

## The program

```text
$ kdbx.sh list passwords.kdbx
password:
1  Bank
2  Mail/Work
$ kdbx.sh show passwords.kdbx Bank
password:
Bank
  Title: Bank
  UserName: me
  Password: (hidden, `--reveal` prints it)
  attachment: scan.png, 1000 bytes
earlier versions: 1, which `--history` prints
```

| Call | |
|---|---|
| `list FILE` | All entries, with a number and a path each. |
| `find FILE TEXT` | Entries with this text in the path, in a field that is not protected, or in the name of an attachment. |
| `show FILE ENTRY` | One entry, by its title, path or number. `--reveal` prints protected values, `--history` earlier versions. |

`--key-file PATH` names a key file, and `--no-password` says that there is no password. The password is the first line of the input. Rattle's library can't hide what is typed, so [kdbx.sh](programs/kdbx_cli/kdbx.sh) does that around the program, and without it the program refuses a terminal that shows it.

`--reveal` leaves the password in the terminal's scrollback.

## The library

```rust
use kdbx::{Error, Limits, Secret, open, read_content, read_vault};

fn titles(file: &[u8], password: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let opened = open(file, &Secret { password: Some(password), key_file: None }, &Limits::USUAL)?;
    let content = read_content(&opened.content)?;
    let vault = read_vault(&content)?;

    let mut titles = Vec::new();
    for entry in &vault.entries {
        for field in &entry.fields {
            if field.name == b"Title" {
                titles.push(field.value.clone());
            }
        }
    }
    Ok(titles)
}
```

- `open` checks the header's hash and code, and each block's code before its bytes are used. Then it decrypts and unpacks.
- `read_content` gives the fields in front of the document, attachments among them, and the document as a list of pieces: tags, texts, comments, spaces. Both are what the file has, byte for byte.
- `read_vault` is a view: groups, entries with their fields, earlier versions and attachments. It leaves out what it doesn't know, such as icons, times and tags. The content has them.

| Read | Refused, with a name of its own |
|---|---|
| KDBX 4.0 and 4.1 | KDBX 3.1 and older. KeePassXC converts such a file in its database settings. |
| AES-256, ChaCha20 | Twofish |
| Argon2d, Argon2id, AES-KDF | Argon2 of version 0x10, or with a secret |
| Key files: XML 1.0 and 2.0, 32 bytes, 64 digits, any other file | Hardware keys: the message is that the key is wrong |

A file says itself how much work its key takes. `Limits::USUAL` refuses, before any of it, more than 1 GiB for Argon2, 32 GiB of mixing, 100 million rounds of AES, or 512 MiB of content.

## What is proved

In a build with proofs, AnTT checks these theorems without axioms or gaps. [container/specs](container/specs/Lib.antt) and [specs](specs/Lib.antt) state them.

- If `open` gives a result, the file is exactly the header, its SHA-256, its HMAC under this password and key file, and blocks with the right HMAC each, up to an empty one. Nothing is behind that. The content is what these blocks decrypt and unpack to. For AES that means: encrypting it again gives the blocks.
- The content is exactly the fields and pieces of `read_content`, written one after another. Tags match, and each piece is well formed.
- All protected values, in the document's order, are decrypted with one ChaCha20 stream, each at its place. Entities are read as XML 1.0 defines them.
- SHA-512, AES-256, ChaCha20, CRC-32 and gzip compute what the definitions in the `specs` folders say. SHA-256, HMAC and Argon2 are those of [passhash](https://github.com/BackendCat/passhash).
- No input makes the library panic or run without end, and no cost above the limits is accepted. If the system has too little memory, the program aborts.

## What is not proved

- That `read_vault` puts each value into the right entry, and shows every entry. It is only tested.
- That an error is the right one, or that every good file is read.
- That the definitions are those of the standards and of KeePass. Test vectors and other programs were compared.
- The terminal program, except that it is safe.
- That unpacking does nothing else besides computing. Rattle's `inflate` does not state its effects, so [Allows](container/specs/Allows.antt) can't exclude any for it and its callers.
- Which kind of key file a file is taken for. That is only tested.
- How long anything takes and which memory it touches, so nothing about side channels. Argon2d reads memory by the password, by definition.
- That passwords are gone from memory afterwards. They are not wiped.

## Tests

`tests/run.sh` builds the library without proofs and compares it with [pykeepass](https://github.com/libkeepass/pykeepass): files with all ciphers, derivations and kinds of key file, files that KeePassXC saved, and wrong files with the expected error. Each beginning of four small files and each copy with one changed bit is refused. It needs Python with pykeepass, and `keepassxc-cli`.
