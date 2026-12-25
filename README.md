# kdbx

Reads and writes the password files of [KeePass](https://keepass.info), KeePassXC and their relatives, format KDBX 4, in [Rattle](https://github.com/anthropics/rattle), with a small terminal program. **What you did not touch is in the new file exactly as it was, and that is proved,** even for elements that this library has never heard of.

[![proved build](https://github.com/BackendCat/kdbx/actions/workflows/proved.yml/badge.svg)](https://github.com/BackendCat/kdbx/actions/workflows/proved.yml)
[![Rattle at commit 3237c14](https://img.shields.io/badge/Rattle-3237c14-5cc8b8)](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56)
[![platform: x86-64 Linux](https://img.shields.io/badge/platform-x86--64%20Linux-e9a93c)](#install)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

> [!WARNING]
> Nobody has audited this, and Rattle is a research preview. Keep copies of your files. Read [what is not proved](#what-is-not-proved).

Not made or endorsed by the authors of KeePass or KeePassXC.

## The program

```text
$ ./kdbx.sh list passwords.kdbx
password:
1  Bank
2  Work/Mail
$ ./kdbx.sh show passwords.kdbx Work/Mail
password:
Work/Mail
  Title: Mail
  UserName: me
  Password: (hidden, `--reveal` prints it)
  attachment: scan.png, 1000 bytes
earlier versions: 1, which `--history` prints
```

| Call | |
|---|---|
| `list FILE`, `find FILE TEXT` | A number and a path for each entry, or for those with this text in anything that is not hidden. |
| `show FILE ENTRY` | One entry. `--reveal` prints hidden values too, `--history` the earlier versions. |
| `add FILE TITLE` | A new entry, in `--group PATH`, with `--user-name TEXT` and `--url TEXT`. |
| `edit FILE ENTRY` | Changes `--title`, `--user-name`, `--url` or the `--password`. |
| `remove FILE ENTRY` | Moves the entry to the recycle bin. Nothing is deleted for good. |
| `generate` | Prints a random password. `add` and `edit` take `--generate` to draw one, and all three `--length N`. |

ENTRY is a title or path as `list` prints it. `--help` has the rest, such as key files. Control characters are printed as `\u{...}`, so a title can't change what the terminal shows.

Passwords come from the input, never from arguments: first that of the file, then a new one. [kdbx.sh](programs/kdbx_cli/kdbx.sh) hides what is typed. Protected values and each `Password` are hidden.

**A save** writes the new file beside the old one, waits for the disk, reads it back, opens it and compares. Only then the two change names in one step, and the old file becomes `FILE.bak`. So the name always stands for a whole file, and if another program saved in between, the names change back. Where a file system has no such step, close other programs first. A save is refused while KeePassXC's lock file is there, if `FILE.bak` is your key file, a link or no KeePass file, or if FILE has a second hard link. A killed program can leave `.FILE.saving-...` or `.FILE.bak-...`, both encrypted. An old password stays in the entry's history and in `FILE.bak`.

## The library

From [examples/new_password](examples/new_password/src/main.rs), and [examples/titles](examples/titles/src/main.rs) only reads:

<!-- example: examples/new_password/src/main.rs 7-17 -->
```rust
/// The file with another password in the entry at `index`, which keeps the old one among its earlier versions.
fn with_password(file: &[u8], secret: &Secret, index: usize, new: &[u8], now: u64, fresh: Fresh) -> Result<Vec<u8>, Error> {
    let opened = open(file, secret, &Limits::USUAL)?;
    let content = read_content(&opened.content)?;
    let document = Document::from_content(&content)?;

    let field = EntryField { name: b"Password".to_vec(), value: new.to_vec(), is_protected: true };
    let changed = document.set_fields(index, vec![field], &document.history_limits()?, now)?;
    changed.seal(&opened.header, secret, &Limits::USUAL, fresh)
}

```

- `open` checks the header and each block before it decrypts, then unpacks. `read_content` gives all of the content, byte for byte: fields, and the document as pieces, such as tags, texts and comments.
- `read_vault` is a view of it: groups, entries, fields, attachments and earlier versions.
- `Document` can be changed: `set_fields`, `add_entry`, `move_entry`, `recycle`, `add_group`, `rename_group`. Each gives a new document, or an error. Nothing is ever written from the view.
- `seal` makes the file, under the same header and secret. Its random parts are new, from the kernel: `Fresh` can't be used twice. The key costs what it did.

## Install

You need x86-64 Linux and a processor with AVX2.

```sh
curl -LO https://github.com/BackendCat/kdbx/releases/download/v0.2.0/kdbx-0.2.0-linux-x86_64.tar.gz
curl -LO https://github.com/BackendCat/kdbx/releases/download/v0.2.0/kdbx-0.2.0-linux-x86_64.tar.gz.sha256
sha256sum -c kdbx-0.2.0-linux-x86_64.tar.gz.sha256 && tar -xf kdbx-0.2.0-linux-x86_64.tar.gz
```

Or build it, with all proofs:

1. You need [Bazelisk](https://bazel.build/install/bazelisk) as `bazel`, and Rattle at commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`. [rattle-prebuilt](https://github.com/BackendCat/rattle-prebuilt) has that already built. Put it in `.cache/upstream`.
2. `bazel build //programs/kdbx_cli` proves and compiles it. The first time takes up to 14 GiB.
3. `export KDBX_CLI=$PWD/bazel-bin/programs/kdbx_cli/kdbx_cli`, and run `programs/kdbx_cli/kdbx.sh`.

For the library, copy `.bazelversion` and `.bazelrc` from here, and add this to your `MODULE.bazel`. It has to name [passhash](https://github.com/BackendCat/passhash) too:

```starlark
bazel_dep(name = "kdbx")
git_override(
    module_name = "kdbx",
    remote = "https://github.com/BackendCat/kdbx.git",
    tag = "v0.2.0",
)

bazel_dep(name = "passhash")
git_override(
    module_name = "passhash",
    remote = "https://github.com/BackendCat/passhash.git",
    tag = "v0.1.0",
)

bazel_dep(name = "rattle")
local_path_override(
    module_name = "rattle",
    path = "/path/to/rattle/rattle",  # the rattle/ folder in the checkout
)
```

Then put `"@kdbx//:kdbx"` in your `deps`.

## Which files

What KeePass programs write should be read. Anything else is refused.

| | Read | Refused |
|---|---|---|
| Version | 4.0 and 4.1 | 3.1 and older |
| Cipher of the file | AES-256, ChaCha20 | Twofish |
| Cipher of protected values | ChaCha20 | Salsa20 |
| Key from the password | Argon2d, Argon2id, AES | Argon2 of version 0x10, with a secret or with associated data |
| Key files | XML 1.0 and 2.0 in UTF-8, 32 bytes, 64 hexadecimal characters, the hash of any other file | XML key files in UTF-16, or with comments, CDATA or entities |
| Packing | none, gzip | gzip with flags, or of several members |
| Encoding | UTF-8, and US-ASCII only to read | any other that the document names |
| Document | the five entities of XML, numbered characters | document types; CDATA, or comments inside a text; entities in attributes and in protected values |

A file that needs a hardware key gives the error for a wrong password. Attachments, the file's password and its costs stay. An edit is refused if the entry's times are text, if its earlier versions have some themselves, if two fields have the name, or near names of an XML namespace.

A file says itself what its key costs. `Limits::USUAL` refuses more than 1 GiB for Argon2, 32 GiB for memory times passes, 100 million rounds of AES, or 512 MiB of content.

## What is proved

AnTT checks these theorems, without axioms or gaps. [container/specs](container/specs/Lib.antt) and [specs](specs/Lib.antt) state them.

- **`open`:** the file is exactly the header, its SHA-256, its HMAC under this password and key file, and blocks with the right HMAC each. The content is what they decrypt and unpack to, within the limits.
- **`read_content`:** the fields and pieces, written one after another, are the content. Tags match.
- **`read_vault`:** all groups, entries, versions, fields and attachments of the document are there, in order, each value in its own field and entry.
- **`seal`:** the file is, by the same definition as for `open`, one with this secret and a content that has all fields and pieces of the document in their order. Only the protected values are encrypted anew, and they open to the same bytes. All header fields but the random ones are the old ones.
- **Edits:** each is a chain of steps, and a step keeps all pieces before and behind its place. It fills a value, name, time or setting of exactly this entry, group or file with exactly this text; adds an element, whose pieces [Elements](specs/Elements.antt) spells out; copies the entry to the end of its history; takes a whole old version out of that; or puts the whole entry elsewhere. Beside that, `<a/>` can become `<a></a>`. The view afterwards is the view before with exactly this edit, where the entry as it was is its last earlier version.
- **Parts:** hashes, ciphers and gzip compute what the `specs` folders define.
- No input makes the library panic or run without end. Without enough memory, it aborts.

## What is not proved

- That an error is the right one, that every good file is read, or that random is random.
- That a saved file can be read in only one way. So the program opens it again and compares.
- That the definitions are those of the standards and of KeePass. Tests compare whole files with [pykeepass](https://github.com/libkeepass/pykeepass) and KeePassXC.
- That the document is valid XML. Extended attributes of the file are not kept.
- That an edit writes its times, and how many old versions a limit in bytes leaves (the last one can go too). Tests compare both with KeePassXC.
- What the terminal program does. Tests kill it before each system call, let each call fail, and fill the disk.
- That unpacking and packing have no other effects, since Rattle's own code doesn't state them. See [Allows](container/specs/Allows.antt).
- Time and access to memory: Argon2 reads it by the password. Nothing is wiped.

## License

MIT, see [LICENSE](LICENSE). Ported code names its source at the top of its file, and the notices are in `licenses` folders beside it. The definition of AES is from [rattle-tls](https://github.com/mikekelly/rattle-tls).
