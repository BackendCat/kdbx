# kdbx

Reads and writes the password files of [KeePass](https://keepass.info), KeePassXC and their relatives, format KDBX 4, in [Rattle](https://github.com/anthropics/rattle), with a small terminal program. **Each edit has a fixed list of steps, and every other piece of the opened document stays exactly as it was. That is proved,** even for elements that this library has never heard of.

If a phone and a laptop both changed the file, keep both originals outside sync.
[Check the result of one merge](docs/lost.md) with `./kdbx.sh lost A B MERGED`.
It names the entries to check without printing the passwords.

[![proved build](https://github.com/BackendCat/kdbx/actions/workflows/proved.yml/badge.svg)](https://github.com/BackendCat/kdbx/actions/workflows/proved.yml)
[![Rattle at commit 3237c14](https://img.shields.io/badge/Rattle-3237c14-5cc8b8)](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56)
[![platform: x86-64 Linux](https://img.shields.io/badge/platform-x86--64%20Linux-e9a93c)](#install)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

> [!WARNING]
> Nobody has audited this, and Rattle is a research preview. Keep copies of your files. [What kdbx promises](docs/guarantees.md), what holds it, and what it doesn't.

Not made or endorsed by KeePass or KeePassXC.

## The program

Use x86-64 Linux with AVX2, curl, GNU coreutils, tar and gzip. The download is ready to run.
Start in an empty folder. The archive includes `example.kdbx`. Everything in it is invented, including the attachment. Its password is `demo-only`. Never put real passwords in commands.

<!-- script -->
```sh
(
if test -e kdbx-0.8.1-linux-x86_64; then
  echo "kdbx-0.8.1-linux-x86_64 already exists. Start in an empty folder." >&2
  exit 1
fi
curl -fLO --fail-early "https://github.com/BackendCat/kdbx/releases/download/v0.8.1/kdbx-0.8.1-linux-x86_64.tar.gz{,.sha256}" &&
sha256sum --quiet -c kdbx-0.8.1-linux-x86_64.tar.gz.sha256 &&
tar -xf kdbx-0.8.1-linux-x86_64.tar.gz &&
cd kdbx-0.8.1-linux-x86_64 &&
printf 'demo-only\n' | ./kdbx_cli list example.kdbx &&
printf 'demo-only\n' | ./kdbx_cli show example.kdbx Work/Mail
)
```
<!-- output -->
```text
1  Bank
2  Work/Mail
Work/Mail
  Title: Mail
  UserName: me
  Password: (hidden, `--reveal` prints it)
  attachment: scan.png, 1000 bytes
earlier versions: 1, which `--history` prints
```

### Start a new file

`add` adds an entry to an existing file. **Never keep your own passwords in `example.kdbx`.**
Anyone who gets a copy knows how to open it. In KeePassXC create a database with its own password,
choose KDBX 4 in the encryption settings and close it. If you saved it as `Passwords.kdbx` in your home folder,
run these commands from the folder where you unpacked the release. Use a terminal so the script hides what you type.

    cd kdbx-0.8.1-linux-x86_64
    ./kdbx.sh add "$HOME/Passwords.kdbx" Backup
    ./kdbx.sh list "$HOME/Passwords.kdbx"

Type the file password once and the password for Backup twice. Give the file password again for `list`.
If this entry opens your backup, keep an encrypted copy of the file where you can open it without restoring the backup first.

### Try a copy from KeePassXC

KeePassXC can create a **3.1** file even today. If kdbx reports that version,
use the encryption settings in KeePassXC to save a separate copy in **4.0 or 4.1**.
Keep the original. Close the editor and pause sync before editing.

Start in the folder where you unpacked the release. Put a test copy named
`Phone copy.kdbx` there. In a terminal use the wrapper so that typing stays hidden.
Enter the file password at each prompt.

```sh
cd kdbx-0.8.1-linux-x86_64
./kdbx.sh list "../Phone copy.kdbx"
./kdbx.sh show "../Phone copy.kdbx" --number 1
```

If paths exceed 64 MiB, check the group in KeePassXC before editing by number.
Use a number that appeared in the list. If entry 1 is the one you want, run
`./kdbx.sh edit --password "../Phone copy.kdbx" --number 1`.
Type the file password once and the new entry password twice. Check the result
in KeePassXC and keep the dated backup beside the copy.

### Get an overwritten password back

Close other editors and pause sync. Keep a copy of the file and its dated backups.
`lost FILE` looks for a return to an older value. A password you just replaced may still be there even if it finds nothing.
In a private terminal, use the title or path from `list`. This prints the passwords on the screen.

    ./kdbx.sh show --history --reveal "$HOME/Passwords.kdbx" Backup

Look under `earlier version`. If it is gone, run `show` on the dated `.bak` from before the edit.
Restoring the whole old file would also undo changes to other entries. To put just that password back,
make a copy of the current file in a separate folder, here `$HOME/Recovery`. Run

    ./kdbx.sh edit --password "$HOME/Recovery/Passwords.kdbx" Backup

Give the file password and then the old entry password twice. Check the copy before replacing the working file.

### Commands

**Found a sync conflict copy?** Pause sync and close the editors on all devices.
Keep both files. [Follow the conflict example](docs/lost.md#before-merging)
to copy both outside sync, merge a third file and check it.
Running `lost` on just the merged file can give 0 even when a password is gone.

| Call | |
|---|---|
| `list FILE`, `find FILE TEXT` | Number and path of each entry, or of those that show this text. |
| `list --numbers FILE` | One entry number per line, even when paths are too long to list. |
| [`lost A B MERGED`](docs/lost.md) | Checks that the fields and attachments of each version survived together after one merge. |
| `lost FILE` | Checks for values put back, live entries or groups marked deleted and newly empty passwords, one-time code secrets or attachments. |
| `show FILE ENTRY` | One entry. `--reveal` prints hidden names and values too, `--history` the earlier versions. |
| `add FILE TITLE` | A new entry, in `--group PATH`, with `--user-name TEXT` and `--url TEXT`. |
| `edit FILE ENTRY` | Changes `--title`, `--user-name`, `--url` or the `--password`. |
| `remove FILE ENTRY` | Moves the entry to the recycle bin. |
| `generate` | Prints a random password. `add` and `edit` take `--generate` to draw one, and all three `--length N`. |

ENTRY is a title or path as `list` prints it, `--number N`, or both, which must fit. List again after any change or sync, as a number can be another entry then. `--help` has the rest.

`list` and `find` hide protected group, field and attachment names. `find` skips those names when searching.
To see them for entry 2, use `./kdbx.sh show --reveal FILE --number 2` in a private terminal. This also prints passwords.
Add `--history` for earlier versions. List again after upgrading. With protected group names in paths,
a title containing `/` needs the full listed path or the entry number.

If the [paths exceed 64 MiB](docs/guarantees.md#long-paths), run `./kdbx.sh list --numbers FILE`.
Use `./kdbx.sh show FILE --number 2` to check entry 2 before editing it.
In the example, that shows Work/Mail. You can also use the number alone with `edit` and `remove`.

Passwords come from standard input. To set an entry password, give it on its own line after the file password. If that is empty or has no newline at its end, it is refused, as a program that broke off looks the same. [kdbx.sh](programs/kdbx_cli/kdbx.sh) hides what is typed. At a terminal, give at most 4,094 bytes for a new entry password. Use a pipe for longer ones.

In scripts, `lost`, `add`, `edit` and `remove` wait for EOF after the last password and refuse extra input. With no password to read, they leave input alone. Take only the first line of `pass show` so a note cannot become the new password. Use Bash and keep both `&&` checks. With `pipefail` a failed `pass show` stops the edit even if it printed a password first. `sed` reads the rest so it does not close the pipe early.

Keep `--` before the file and entry names. Otherwise an entry named `--help` prints help and returns success without changing the password.

```bash
file_password=$(set -o pipefail && pass show NAME | sed -n '1p') &&
  new_password=$(the-program) &&
  printf '%s\n%s\n' "$file_password" "$new_password" | ./kdbx.sh edit --password -- FILE ENTRY
```

**Before updating**, [keep a checked copy outside sync](docs/guarantees.md#before-the-next-sync). Once kdbx 0.3 or later has saved a file, do not let a pre-0.3 version write it. Both 0.2 releases can silently drop the previous password when history is limited. Keep the `.bak`. Version 0.2.0 also drops the access list and can give the group new rights. Check the file and its copies if you used it.

**Three things can cost you a password:**

1. **Another editor or a sync at the same time.** Close and pause them first. Two simultaneous saves can go unseen, even with status 0.
2. **A `.bak` deleted too early.** `edit` says how many earlier versions the limits of the file removed, and if the one just replaced is among them. Then only the `.bak` has the old password. With an attachment above the limit in bytes, usually 6 MiB, that is so at every edit of the entry.
3. **A merge of copies from two computers.** Keep both originals outside sync. In KeePassXC use **Save As** before merging. [Check one merge](docs/lost.md) before editing the result.

In the unpacked Linux release, run `./lost-demo.sh` to try this check on three sample files. It takes no arguments. Expect status 5.

For example, we changed the Bank password in copy A of `example.kdbx`, then added a note to Bank in B.
KeePassXC 2.8.0 merged them into a third file without warning. We ran `./kdbx.sh lost A B MERGED`.
The first line explained why it returned 5.

```text
Copy 1, entry 1, password at field 3: went back (check both), only in MERGED history, version 2 (merged entry 1)
```

Bank had the note and the old password. Keep A and B and [recover into a separate copy](docs/lost.md#recover-into-a-separate-copy).
Status 5 means check now. A value may be missing, empty or old, or a deletion record may match a live entry or group. 1 means look when you have a minute.
At 1, review the choice of originals and any return to an older value already in every copy.
**Even 0 says nothing about earlier merges.** Autosave can already have overwritten an original.

If an entry is ahead of the clock, wait as directed before changing it elsewhere. A **date in history** is different. Another copy with that version current can bring the old password back. If it wins, [recover on a separate copy](docs/guarantees.md#two-computers) with KeePassXC. Check it, then replace all working copies without merging again.

**A save** writes the new file beside the old one, reads it back from the disk, opens it and compares. Then they exchange names, and the old file becomes `FILE.20261225-062001.bak`, by UTC. Where a file system can't exchange names, [FILE can be absent](docs/guarantees.md#if-the-file-system-cannot-exchange-names) between renames or after an interruption. Pause sync first. No other file is replaced or removed. Owner, group, mode and access list stay, other attributes get lost. An edit that changes nothing writes nothing.

- Status 2 means that FILE was not saved. If the save had begun, the hidden new file stays and is named: delete it once you have looked at it. **Status 4 means that names changed, and then the save or its report failed.** After it or a killed save, first copy FILE, its `.bak` files and each hidden `.FILE.saving-...`, and look into them before you try again: a second `add` makes a second entry.
- Each save leaves a full backup. It opens with the password that FILE had then. Leave room for the entire new file, which can be larger after compression.
- Refused: beside a lock file of KeePassXC or KeePass, for a read-only FILE or one with a second hard link, and on NFS and older FUSE. If the other program crashed, open and close FILE there once, so that its lock file goes.

## The library

Use the Rattle library with `bazel_dep(name = "kdbx")` and the
[overrides and caller](docs/first-use.md). Use `Document::view` and skip entries whose `version_of` is set.
In that project, `bazel build //:check && "$PWD/bazel-bin/check"` prints `cannot inventory this file`.
Check [what can change](docs/guarantees.md#using-another-release) before updating.

From [examples/new_password](examples/new_password/src/main.rs):

<!-- example: examples/new_password/src/main.rs 8-26 -->
```rust
/// The file with another password in the only entry of this title, and the old one in an earlier version, if the file keeps any.
/// Don't write it over the old file: write it beside that, open it again and compare with `is_same_as`. Then rename.
fn with_password(file: &[u8], secret: &Secret, title: &[u8], new: &[u8], now: u64, fresh: Fresh) -> Result<Option<Vec<u8>>, Error> {
    let opened = open(file, secret, &Limits::USUAL)?;
    let content = read_content(&opened.content)?;
    let document = Document::from_content(&content)?;

    // Earlier versions stand among the entries and count in the index, but they can't be changed.
    let is_meant = |it: &Entry| it.version_of.is_none() && it.fields.iter().any(|it| it.name == b"Title" && it.value == title);
    let vault = document.view()?;
    let mut found = vault.entries.iter().enumerate().filter(|(_, it)| is_meant(it)).map(|(index, _)| index);
    let (Some(index), None) = (found.next(), found.next()) else { return Err(Error::NotThere) };

    let field = EntryField { name: b"Password".to_vec(), value: new.to_vec(), is_protected: true };
    let Some(edit) = document.set_fields(index, vec![field], &document.history_limits()?, now)? else {
        return Ok(None);
    };
    edit.document.seal(&opened.header, secret, &Limits::USUAL, fresh).map(Some)
}
```

- `open` checks the header and each block before it decrypts, then unpacks. `read_content` gives all of the content, byte for byte: fields, and pieces of the document.
- `read_vault` and `Document::view` show it as `groups`, `entries` and `binaries`. An `Entry` has its `group`, `fields` and `attachments`, and an earlier version has the index of its entry in `version_of`.
- `Document` can be changed: `set_fields`, `add_entry`, `move_entry`, `recycle`, `add_group`, `rename_group`. Each takes the time in seconds since 1970 and gives a new document. New entries and groups need an id from `new_id`.
- **An index counts all `entries`, earlier versions too.** Leave those out only after counting, as above, or you change another entry. The index of an earlier version is an error. An edit can move the others, so look again after it.
- An edit uses the clock or one second after the current modification time, whichever is later. A move also has to be later than the last move. The result can be ahead of the clock. History does not set the time. Check `modified` of an `Edit`, and `move_time` before `move_entry` and `recycle`. Wait for it before you share the file.
- `set_fields` gives `None` if nothing changes. An `Edit` has the `document`, how many earlier versions were `dropped`, and whether the one just replaced is among them (`replaced_dropped`).
- `seal` makes the file, under the header and secret that you give it. Its random parts are new: `Fresh::draw` gets them from the system, for one file.
- A crash can leave a core file with passwords. Call `prctl_set_dumpable(4, 0)` first, as `kdbx_cli` does.

## Install

The [example](#the-program) checks the download against the supplied checksum. This alone cannot tell who built it. To check [the build](.github/workflows/release.yml) before unpacking, use [gh](https://cli.github.com) 2.68 or later with `gh auth login` and `gh attestation verify kdbx-0.8.1-linux-x86_64.tar.gz --repo BackendCat/kdbx --signer-workflow BackendCat/kdbx/.github/workflows/release.yml --source-ref refs/tags/v0.8.1`.

Or build and prove it:

1. Get [Bazelisk](https://bazel.build/install/bazelisk) as `bazel`, and Rattle at commit `3237c1496bb7566637d2bacf51c67d8c984d4e56` in `.cache/upstream`. [rattle-prebuilt](https://github.com/BackendCat/rattle-prebuilt) has it built.
2. `bazel build //programs/kdbx_cli`. The first build also builds the compiler and checks the proofs. Allow extra disk space.
3. `export KDBX_CLI=$PWD/bazel-bin/programs/kdbx_cli/kdbx_cli`, and run `programs/kdbx_cli/kdbx.sh`.

For the library, copy `.bazelversion` and `.bazelrc` from here, and add this to your `MODULE.bazel`:

```starlark
bazel_dep(name = "kdbx")
git_override(
    module_name = "kdbx",
    remote = "https://github.com/BackendCat/kdbx.git",
    tag = "v0.8.1",
)

bazel_dep(name = "passhash")
git_override(
    module_name = "passhash",
    remote = "https://github.com/BackendCat/passhash.git",
    tag = "v1.0.0",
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
| Packing | none, one gzip member, also with the ChaCha20 padding from gokeepasslib | gzip with flags or multiple members |
| Behind the last block | nothing, or exactly 36 zero bytes | anything else. Keep a copy of this file before saving a change in KeePassXC, which drops the extra bytes |
| Encoding | UTF-8, and US-ASCII only to read | any other that the document names |
| Document | the five entities of XML, numbered characters | document types; CDATA, or comments inside a text; entities in attributes and in protected values |

Opening a file cannot tell you whether it is the latest copy. Adding or removing the 36 zeros leaves the checks unchanged.

On a save, kdbx drops the extra 36 zeros and writes ChaCha20 without padding. Without gzip it treats all decrypted bytes as data. It cannot tell padding from trailing XML whitespace.

A file that needs a hardware key gives the error for a wrong password. Attachments and the file's own password can't be changed. Edits are refused if times of the entry or group are text, if its versions have versions, if two fields have the name to change, near names of an XML namespace, and at settings or ids that programs read differently.

`Limits::USUAL` refuses files that want more than 1 GiB for Argon2, 32 GiB for memory times passes, 100 million rounds of AES, or 512 MiB of content. A document of more than 16,777,216 pieces is refused too. [Memory measurements](docs/guarantees.md#how-much-memory) include a file with 20,000 entries and three earlier versions each. With 67,454,283 decrypted bytes and a small key cost, listing took 115,160 KiB and removing one entry took 184,544 KiB. A large key cost, an attachment or a single large field can need more.

**Choose Argon2 for the key.** The [AES key calculation](docs/guarantees.md#time-for-an-aes-key)
is faster in 0.6.1. KeePassXC is still faster on the file we imported.
Saving keeps the file's key settings.

## What is proved

AnTT checks these theorems, without axioms or gaps. [container/specs](container/specs/Lib.antt) and [specs](specs/Lib.antt) state them.

- **`open`:** the header has its SHA-256 and its HMAC under this password and key file. Every block through the empty one has its HMAC. After that block the reader accepts either no bytes or exactly 36 zero bytes. The content is what they decrypt and unpack to, within limits. No other header or content fits the file with the same secret and limits.
- **`read_content`:** the fields and pieces, written one after another, are the content. Tags match.
- **`read_vault`:** all groups, entries, versions, fields and attachments of the document are there, in order, each value in its own field and entry.
- **`seal`:** the file is, as `open` defines it, one with this secret and all fields and pieces of the document in their order. The writer stops at the empty block and adds padding only for AES. Protected values are encrypted anew and open to the same bytes. All header fields but the random ones are the old ones. `open` and `read_content` take the file again, and it is the same document.
- **Edits:** each has the steps of [Edits](specs/Edits.antt), in this order, and a step keeps all pieces before and behind its place. The view afterwards is the one before with exactly this edit.
  - An edit or move dates the entry later than its own modification time. A move also advances the time of the last move.
  - A value goes into the field with its key. A name, time or setting goes into the only element for it, or a new one if there is none.
  - After a change of fields, the earlier versions are the end of the old list and one copy of the entry as it was, without its history. The limits can leave none, and `Edit` says so. How many a limit in bytes leaves is only tested.
  - The bin is the group whose id the settings have, if they want one, and the entry isn't in it. It is made only if there is none. From 4.1 on, the entry says where it was.
- **Parts:** hashes, ciphers and gzip compute what the `specs` folders define.
- No input makes the library panic. The termination proof excludes `Fresh::draw` and `new_id`, which ask the system for random bytes. Without enough memory, it aborts by a signal.

## What is not proved

- What the terminal program does, but for two small decisions. [Tests](docs/guarantees.md#promises) kill it before each system call, let each fail, and simulate a full disk.
- That an error is the right one, that every good file of another program is read, or that random is random.
- That the definitions are those of the standards and of KeePass. Tests compare with [pykeepass](https://github.com/libkeepass/pykeepass) and KeePassXC.
- Time and access to memory: Argon2 reads it by the password. The library can leave passwords in memory.

## License

MIT, see [LICENSE](LICENSE). Ported code names its source, with the notices in `licenses` beside it. The definition of AES is from [rattle-tls](https://github.com/mikekelly/rattle-tls).

AI agents (Claude and Codex) wrote the code, the proofs and the texts. [docs/guarantees.md](docs/guarantees.md) says what is proved, what is tested and what is trusted.
