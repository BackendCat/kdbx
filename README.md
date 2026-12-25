# kdbx

Reads the password files of [KeePass](https://keepass.info), KeePassXC and their relatives, format KDBX 4, in [Rattle](https://github.com/anthropics/rattle). It only reads: it never writes or changes a file. A small terminal program lists, finds and shows entries. A proof says that the entries and fields that you get are those of the file, each in its place.

[![proved build](https://github.com/BackendCat/kdbx/actions/workflows/proved.yml/badge.svg)](https://github.com/BackendCat/kdbx/actions/workflows/proved.yml)
[![Rattle at commit 3237c14](https://img.shields.io/badge/Rattle-3237c14-5cc8b8)](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56)
[![platform: x86-64 Linux](https://img.shields.io/badge/platform-x86--64%20Linux-e9a93c)](#install)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

> [!WARNING]
> Nobody has audited this, and Rattle is a research preview. Keep the program that you trust, and use this one beside it. Read [what is not proved](#what-is-not-proved).

This is an independent project, not made or endorsed by the authors of KeePass or KeePassXC.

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
| `list FILE` | A number and a path for each entry, also for those in the recycle bin. Paths leave out the outermost group. |
| `find FILE TEXT` | The entries with this text in the path, in the value of a field that is not protected, in the name of a field of your own, or in the name of an attachment. Capitals count as small letters, one by one, so a Greek final sigma is not another sigma. |
| `show FILE ENTRY` | One entry, by its title or path as `list` prints it. |
| `show --number N FILE` | One entry, by its number in the list. |

- `--reveal` prints protected values, such as the password. They stay in the terminal's scrollback.
- `--history` prints all earlier versions.
- `--key-file PATH` names a key file, and `--no-password` says that there is no password.

The file's password is the first line of the input. Rattle's library can't hide what is typed, so [kdbx.sh](programs/kdbx_cli/kdbx.sh) does that around the program. Without it, the program refuses a terminal that shows what you type. `KDBX_CLI` names the program, if it is not beside the script.

Control characters, and those that turn the direction of text, are printed as `\u{...}`, so a title can't change what the terminal shows. In paths and names a backslash is printed as two. A value stays as it is, unless the word `escaped` stands before it.

It ends with 0 if it was done, 1 if there is no such entry or more than one, 2 if it was not done, and 3 if the password or the key file is wrong.

## The library

From [examples/titles](examples/titles/src/main.rs):

<!-- example: examples/titles/src/main.rs 3-21 -->
```rust
use kdbx::{Error, Limits, Secret, open, read_content, read_vault};
use std::process::ExitCode;

/// The titles of all entries, without those of their earlier versions.
fn titles(file: &[u8], password: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    let opened = open(file, &Secret { password: Some(password), key_file: None }, &Limits::USUAL)?;
    let content = read_content(&opened.content)?;
    let vault = read_vault(&content)?;

    let mut titles = Vec::new();
    for entry in &vault.entries {
        for field in &entry.fields {
            if entry.version_of.is_none() && field.name == b"Title" {
                titles.push(field.value.clone());
            }
        }
    }
    Ok(titles)
}
```

- `open` checks the header's hash and code, and each block's code before the block is decrypted. Then it unpacks.
- `read_content` gives all of the content, byte for byte: fields, and the document as pieces, such as tags, texts, comments and spaces.
- `read_vault` is a view: groups, entries with fields and attachments, and earlier versions, which are entries that say of which one. It leaves out what it does not know, such as icons, times and tags, and the content has them.

`Opened` also has the header's fields. The public custom data among them stays unread bytes. How the file was packed and cut into blocks is not kept.

## Install

For the program you need x86-64 Linux and a processor with AVX2. The archive has the program, its script and the licences, and needs no libraries:

```sh
curl -LO https://github.com/BackendCat/kdbx/releases/download/v0.1.0/kdbx-0.1.0-linux-x86_64.tar.gz
curl -LO https://github.com/BackendCat/kdbx/releases/download/v0.1.0/kdbx-0.1.0-linux-x86_64.tar.gz.sha256
sha256sum -c kdbx-0.1.0-linux-x86_64.tar.gz.sha256 && tar -xf kdbx-0.1.0-linux-x86_64.tar.gz
```

Or build it, with all proofs:

1. You need [Bazelisk](https://bazel.build/install/bazelisk) as `bazel`, and Rattle at commit `3237c1496bb7566637d2bacf51c67d8c984d4e56`. [rattle-prebuilt](https://github.com/BackendCat/rattle-prebuilt) has that already built, unofficially. Put it in `.cache/upstream`.
2. `bazel build //programs/kdbx_cli` proves and compiles it. The first time takes minutes and up to 14 GiB.
3. `export KDBX_CLI=$PWD/bazel-bin/programs/kdbx_cli/kdbx_cli`, and run `programs/kdbx_cli/kdbx.sh`.

For the library, copy `.bazelversion` and `.bazelrc` from here, and add this to your `MODULE.bazel`. It has to name [passhash](https://github.com/BackendCat/passhash) too, since Bazel ignores where a dependency takes its own dependencies from:

```starlark
bazel_dep(name = "kdbx")
git_override(
    module_name = "kdbx",
    remote = "https://github.com/BackendCat/kdbx.git",
    tag = "v0.1.0",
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

Then put `"@kdbx//:kdbx"` in the `deps` of your `rattle_binary`.

## Files that it reads

What real KeePass programs write should be read. Anything else is refused as a whole, never shown in part.

| | Read | Refused |
|---|---|---|
| Version | 4.0 and 4.1 | 3.1 and older. KeePassXC converts them in its database settings. |
| Cipher of the file | AES-256, ChaCha20 | Twofish |
| Cipher of protected values | ChaCha20 | Salsa20 |
| Key from the password | Argon2d, Argon2id, AES | Argon2 of version 0x10, with a secret or with associated data |
| Key files | XML 1.0 and 2.0 in UTF-8, 32 bytes, 64 hexadecimal characters, the hash of any other file | XML key files in UTF-16, or with comments, CDATA or entities |
| Packing | none, gzip | gzip with a file name or other flags, or of several members |
| Document | the five entities of XML, numbered characters | document types; CDATA, or comments inside a text; entities in attributes and in protected values |

A file that needs a hardware key gives the error for a wrong password.

A file says itself what its key costs. `Limits::USUAL` refuses, before that work, more than 1 GiB for Argon2, 32 GiB for memory times passes, or 100 million rounds of AES. The content may have 512 MiB, which is checked before unpacking. These are no limits on the memory of the process, which also holds the file and the parts of the document.

A file with 64 MiB of Argon2d, ten passes and two lanes opens in half a second on an Intel Core Ultra 9 285H. Lanes run one after another.

## What is proved

In a build with proofs, AnTT checks these theorems without axioms or gaps. [container/specs](container/specs/Lib.antt) and [specs](specs/Lib.antt) state them.

- **`open`:** the file is exactly the header, its SHA-256, its HMAC under this password and key file, and blocks with the right HMAC each. Nothing is behind them. The content is what they decrypt and unpack to. The costs and the length of the content are within the limits.
- **Key files:** which kind a file is, and which key it gives.
- **`read_content`:** the fields and pieces, written one after another, are the content. Tags match.
- **`read_vault`:** the vault is that of the document. All groups, entries, versions, fields and attachments that stand on their paths are there, in order, each value in its own field and entry. Protected values are decrypted at their place in the stream, also behind elements that are passed over.
- **Parts:** SHA-512, AES-256, ChaCha20, CRC-32 and gzip compute what the definitions in the `specs` folders say. SHA-256, HMAC and Argon2 are those of passhash.
- No input makes the library panic or run without end. If the system has too little memory, the program aborts.

## What is not proved

- That an error is the right one, or that every good file is read. This is tested.
- That the definitions are those of the standards and of KeePass. They are for you to read, and tests compare the results with [pykeepass](https://github.com/libkeepass/pykeepass) and KeePassXC.
- That the document is valid XML. It is taken apart, not validated: `]]>` in a text passes, for example.
- What the terminal program prints. It is only tested.
- That unpacking has no other effects. Rattle's `inflate` does not state its own, so [Allows](container/specs/Allows.antt) can't exclude any for it and its callers.
- Time, and which memory is read. Argon2 reads memory by the password: Argon2d always, Argon2id after the first half of the first pass.
- That passwords are gone from memory afterwards. Nothing is wiped.

[CONTRIBUTING](CONTRIBUTING.md) says how to run the tests.

## License

MIT, see [LICENSE](LICENSE). Ported code names its source at the top of its file. Notices are in [sealing](sealing/licenses), [hashing](hashing/licenses) and [container](container/licenses), and [sealing/third_party](sealing/third_party) has a definition of AES from [rattle-tls](https://github.com/mikekelly/rattle-tls).
