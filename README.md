# kdbx

> [!CAUTION]
> **Version 0.2.1 can store a wrong password when a script gives the input, and ends with status 0.** `add` and `edit --password` take the first line as the password of the file and the second as the new one, and ignore all that follows. If the program that prints the file's password prints two lines, such as a note below it, the second line is stored as the new password, and the one that you meant is stored nowhere.
>
> Until the next version is out, give exactly two lines, and look at the entry with `show --reveal` afterwards. Look at entries that a script has changed so far, too. What `edit` replaced is still among the earlier versions of the entry, which `show --history --reveal` prints, and in the `.bak` file beside yours.

Reads and writes the password files of [KeePass](https://keepass.info), KeePassXC and their relatives, format KDBX 4, in [Rattle](https://github.com/anthropics/rattle), with a small terminal program. **Each edit has a fixed list of steps, and every other piece of the opened document stays exactly as it was. That is proved,** even for elements that this library has never heard of.

[![proved build](https://github.com/BackendCat/kdbx/actions/workflows/proved.yml/badge.svg)](https://github.com/BackendCat/kdbx/actions/workflows/proved.yml)
[![Rattle at commit 3237c14](https://img.shields.io/badge/Rattle-3237c14-5cc8b8)](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56)
[![platform: x86-64 Linux](https://img.shields.io/badge/platform-x86--64%20Linux-e9a93c)](#install)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

> [!WARNING]
> Nobody has audited this, and Rattle is a research preview. Keep copies of your files. [What kdbx promises](docs/guarantees.md), what holds it, and what it doesn't.

Not made or endorsed by KeePass or KeePassXC.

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
| `list FILE`, `find FILE TEXT` | Number and path of each entry, or of those that show this text. |
| `show FILE ENTRY` | One entry. `--reveal` prints hidden values too, `--history` the earlier versions. |
| `add FILE TITLE` | A new entry, in `--group PATH`, with `--user-name TEXT` and `--url TEXT`. |
| `edit FILE ENTRY` | Changes `--title`, `--user-name`, `--url` or the `--password`. |
| `remove FILE ENTRY` | Moves the entry to the recycle bin. |
| `generate` | Prints a random password. `add` and `edit` take `--generate` to draw one, and all three `--length N`. |

ENTRY is a title or path as `list` prints it, `--number N`, or both, which must fit. List again after any change, sync or restore. Even the same number and title can now select another entry. A path alone cannot identify the recycle bin. `--help` has the rest.

Give the file password first unless you use `--no-password`. It can end at EOF. For `add` and `edit --password`, end the new entry password with LF or CRLF. Spaces stay. An empty or unfinished line is refused. [kdbx.sh](programs/kdbx_cli/kdbx.sh) hides what you type. Press Enter both times. `--generate` reads no entry password.

For a script, use the shell's built-in `printf` with single-line passwords. Keep tracing off and the variables private.

```sh
printf '%s\n%s\n' "$file_password" "$new_password" | ./kdbx.sh edit --password FILE ENTRY
```

If a program supplies the new password, wait for it to succeed before adding the newline. An unconditional `echo` could
turn a failed program's partial output into your password. This works whether or not the program ends its answer with LF.

```sh
new_password=$(the-program) &&
  printf '%s\n%s\n' "$file_password" "$new_password" | ./kdbx.sh edit --password FILE ENTRY
```

**After an edit**, check how many earlier versions the file removed and whether it kept the one you just replaced.
If it removed that one, keep the named `.bak` for recovery. Setting a missing URL or user name to empty leaves it absent.
With no change there is no new version, save or backup.

**Before merging**, keep both copies. A change here gets a later whole second than the entry it replaces, even if the clock went back.
If `edit` says the entry is ahead, wait until the other clock has passed the printed UTC time before editing there.
Another editor can date the next change earlier. A merge can then lose it even from history.
Changes on separate copies can also disappear. Check fields, earlier versions and attachments before deleting either copy.

**A save** writes the new file beside the old one, reads it back from the disk, opens it and compares. It exchanges names where possible. Otherwise it renames the old file first, so FILE can be absent briefly. The old file becomes `FILE.20261225-062001.bak`, by UTC. No other file is replaced or removed. Owner, group, mode and access list stay, other attributes get lost.

- **Close all other editors and pause sync first.** Two simultaneous saves can go unseen, even with status 0.
- Status 2 means this command did not save FILE. **Status 4 means names changed and the save or its report failed, so check FILE and its copies before retrying.** This holds even if neither output worked.
- Treat interruption like status 4. Copy FILE, its `.bak` files and each hidden `.FILE.saving-...` first. Open the copies before repeating `add` or you may get two entries. Even an unchanged edit looks for hidden files and leaves them in place.
- **Before a merge or a rewrite by another program**, [keep both copies and compare](docs/guarantees.md#two-computers). Even a successful merge can lose a password or attachment. Old copies still open with their old passwords.
- Refused: beside a lock file of KeePassXC or KeePass, for a read-only FILE or one with a second hard link, and on NFS and older FUSE.

## The library

From [examples/new_password](examples/new_password/src/main.rs):

<!-- example: examples/new_password/src/main.rs 7-19 -->
```rust
/// The file with another password in the entry at `index`, and the old one in an earlier version, if the file keeps any.
/// Don't write it over the old file: write it beside that, open it again and compare with `is_same_as`. Then rename.
fn with_password(file: &[u8], secret: &Secret, index: usize, new: &[u8], now: u64, fresh: Fresh) -> Result<Option<Vec<u8>>, Error> {
    let opened = open(file, secret, &Limits::USUAL)?;
    let content = read_content(&opened.content)?;
    let document = Document::from_content(&content)?;

    let field = EntryField { name: b"Password".to_vec(), value: new.to_vec(), is_protected: true };
    let Some(edit) = document.set_fields(index, vec![field], &document.history_limits()?, now)? else {
        return Ok(None);
    };
    edit.document.seal(&opened.header, secret, &Limits::USUAL, fresh).map(Some)
}
```

- `open` checks the header and each block before it decrypts, then unpacks. `read_content` gives all of the content, byte for byte: fields, and pieces of the document.
- `read_vault` views it as groups, entries, fields, attachments and earlier versions.
- `Document` can be changed: `set_fields`, `add_entry`, `move_entry`, `recycle`, `add_group`, `rename_group`. Pass a Unix time in seconds, also for a group rename. A change gives a new document.
- For `set_fields`, `Ok(None)` means there is nothing to save. In `Ok(Some(edit))`, `edit.document` has time `edit.modified` on the entry. `edit.dropped` counts all versions removed, including the one just replaced if `edit.replaced_dropped` is true.
- `seal` makes the file, under the header and secret that you give it. Its random parts are new: `Fresh` works once.
- A crash can leave a core file with passwords. Call `prctl_set_dumpable(4, 0)` first, as `kdbx_cli` does.

## Install

You need x86-64 Linux with AVX2.

```sh
curl -LO https://github.com/BackendCat/kdbx/releases/download/v0.2.1/kdbx-0.2.1-linux-x86_64.tar.gz
curl -LO https://github.com/BackendCat/kdbx/releases/download/v0.2.1/kdbx-0.2.1-linux-x86_64.tar.gz.sha256
sha256sum -c kdbx-0.2.1-linux-x86_64.tar.gz.sha256 && tar -xf kdbx-0.2.1-linux-x86_64.tar.gz
```

Or build and prove it:

1. Get [Bazelisk](https://bazel.build/install/bazelisk) as `bazel`, and Rattle at commit `3237c1496bb7566637d2bacf51c67d8c984d4e56` in `.cache/upstream`. [rattle-prebuilt](https://github.com/BackendCat/rattle-prebuilt) has it built.
2. `bazel build //programs/kdbx_cli`, which takes up to 14 GiB the first time.
3. `export KDBX_CLI=$PWD/bazel-bin/programs/kdbx_cli/kdbx_cli`, and run `programs/kdbx_cli/kdbx.sh`.

For the library, copy `.bazelversion` and `.bazelrc` from here, and add this to your `MODULE.bazel`:

```starlark
bazel_dep(name = "kdbx")
git_override(
    module_name = "kdbx",
    remote = "https://github.com/BackendCat/kdbx.git",
    tag = "v0.2.1",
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

| | Read | Refused |
|---|---|---|
| Version | 4.0 and 4.1 | 3.1 and older: save it as KDBX 4 in KeePassXC |
| Cipher of the file | AES-256, ChaCha20 | Twofish |
| Cipher of protected values | ChaCha20 | Salsa20 |
| Key from the password | Argon2d, Argon2id, AES | Argon2 of version 0x10, with a secret or with associated data |
| Key files | XML 1.0 and 2.0 in UTF-8, 32 bytes, 64 hexadecimal characters, the hash of any other file | XML key files in UTF-16, or with comments, CDATA or entities |
| Packing | none, gzip | gzip with flags, or of several members |
| Encoding | UTF-8, and US-ASCII only to read | any other that the document names |
| Document | the five entities of XML, numbered characters | document types; CDATA, or comments inside a text; entities in attributes and in protected values |

A file that needs a hardware key gives the error for a wrong password. Attachments and the file's own password can't be changed. Edits are refused if times of the entry are text, if its versions have versions, if two fields have the name to change, near names of an XML namespace, and at settings or ids that programs read differently.

`Limits::USUAL` refuses files that want more than 1 GiB for Argon2, 32 GiB for memory times passes, 100 million rounds of AES, or 512 MiB of content. A document of more than 16,777,216 pieces is refused too. **Memory can be more:** 20,000 entries with three earlier versions each took 1.0 GB to read and 2.1 GB to change, and a small hostile file [2.6 and 4.7 GB](docs/guarantees.md#how-much-memory).

**Choose Argon2 for the key.** With AES, KeePassXC's one second is about 40 seconds here, and a change takes three times that.

## What is proved

AnTT checks these theorems, without axioms or gaps. [container/specs](container/specs/Lib.antt) and [specs](specs/Lib.antt) state them.

- **`open`:** the file is exactly the header, its SHA-256, its HMAC under this password and key file, and blocks with the right HMAC each. The content is what they decrypt and unpack to, within limits.
- **`read_content`:** the fields and pieces, written one after another, are the content. Tags match.
- **`read_vault`:** all groups, entries, versions, fields and attachments of the document are there, in order, each value in its own field and entry.
- **`seal`:** the file is, as `open` defines it, one with this secret and all fields and pieces of the document in their order. Only the protected values are encrypted anew, and open to the same bytes. All header fields but the random ones are the old ones.
- **Edits:** each has the steps of [Edits](specs/Edits.antt), in this order, and a step keeps all pieces before and behind its place. The view afterwards is the one before with exactly this edit.
  - Across successive changes of one entry, each edit and move advances its stored modification time. A move also advances its location time.
  - A value goes into the field with its key. A name, time or setting goes into the only element for it, or a new one if there is none.
  - After a change of fields, the earlier versions are the end of the old list and one copy of the entry as it was, without its history. The limits can leave none.
  - The bin is the group whose id the settings have, if they want one, and the entry isn't in it. It is made only if there is none. From 4.1 on, the entry says where it was.
- **Parts:** hashes, ciphers and gzip compute what the `specs` folders define.
- No input makes the library panic or run forever. Without enough memory, it aborts by a signal.

## What is not proved

- What the terminal program does. [Tests](docs/guarantees.md#promises) kill it before each system call, let each fail, and simulate a full disk.
- That an error is the right one, that every good file is read, or that random is random.
- That the definitions are those of the standards and of KeePass. Tests compare with [pykeepass](https://github.com/libkeepass/pykeepass) and KeePassXC.
- Time and access to memory: Argon2 reads it by the password. Nothing is wiped.

## License

MIT, see [LICENSE](LICENSE). Ported code names its source, with the notices in `licenses` beside it. The definition of AES is from [rattle-tls](https://github.com/mikekelly/rattle-tls).
