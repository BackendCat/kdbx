# Changelog

## 0.8.2

- `lost FILE` could miss an empty attachment when several attachments shared its name in the previous version.
  It now gives 5 if any of them had contents. If one was already empty, the warning no longer says it became empty.
  After a merge, this warning alone gives 1 if every original already shows it.
- `lost A B MERGED` could report a replacement date even when the originals disagreed at the same second.
  It now compares all values under the same name, including repeats. A conflict can turn 0 into 1. Check both copies.
- The [script example](README.md#commands) uses `--` so an entry named `--help` gets edited.
  Error messages explain how to handle extra input and when `add` reads a password.

## 0.8.1

- Protected group, field and attachment names could appear on screen without `--reveal`.
  The commands now hide them and skip them in searches. Use `show --reveal FILE --number N` in private.
- `lost A B MERGED` could return 0 when a password and recovery code survived only in separate versions.
  It now checks [whole combinations](docs/lost.md#read-the-result) too. A missing current combination gives 5.
  A missing earlier one gives 1 unless another warning gives 5. File formats are unchanged.
- Library callers displaying names can use `read_with_names`, `Document::view_with_names`,
  `Document::viewed_with_names` and `inventory_with_names`. Each returns the usual result
  together with `ProtectedNames`, indexed by position in that view.

## 0.8.0

- Files work in both 0.7.0 and 0.8.0. Keep a checked copy outside sync.
- `lost FILE` now gives 5 for a live entry or group marked deleted, an attachment that became empty,
  or a password or one-time code secret that became empty or disappeared.
  For empty values it points to the previous version, if the file still has it.
- [After a merge](docs/lost.md), `lost A B MERGED` gives 1 for each of these warnings
  if every original already shows it, and 5 if any original does not. A 5 takes priority.
- The `new_password` example refuses to overwrite an existing file. Choose a fresh output name.
- The build and caller examples now use passhash v1.0.0. Pin it once in the root module and rebuild.
- **A failed save could delete a file of another program.** If that program put its own file at the hidden name of the new one
  just as the save failed, the cleanup removed it. Now a failed save removes nothing. It leaves its hidden `.FILE.saving-...` and names it.

## 0.7.0

- Files work in both 0.6.1 and 0.7.0. Keep a checked copy outside sync.
- **`lost A B MERGED` warns less, and about more.** 5 is for a value that is gone, an older one that is
  current again, or an older edit that won. If the lost value is in history and the files cannot tell which
  edit is newer, or a date cannot be right, it gives 1. An entry moved into the bin gives 1 too. A value that a
  later edit replaced gives 0, where 0.6.1 gave 1. Replaced passwords and protected fields are still named.
- It names each value from the history of A or B that MERGED no longer has, with 1. Such a loss alone gave 0.
- [Merging a conflict copy](docs/lost.md) is written out from both file names to a checked repair.
- Without an exchange of names, the program now syncs the folder before each rename.
  FILE can be missing between them. [Recover from the backup and hidden file](docs/guarantees.md#if-the-file-system-cannot-exchange-names).
- `remove` can create the recycle bin with an empty `<Meta/>`.
  Edits drop adjacent old versions together when the history limit requires it.
- [A first library caller](docs/first-use.md) checks for current entries without printing their values.
- XML and 64-digit key files now use arithmetic instead of key-indexed lookups for hexadecimal and Base64.
  The reader compares all 32 bytes of each header and block authentication code. Existing files need no conversion.

## 0.6.1

- Files saved by 0.6.0 and 0.6.1 work in both versions. Keep a copy outside sync.
- The proved build derives an AES key on both blocks together with AVX2.
  [Listing a KeePassXC import](docs/guarantees.md#time-for-an-aes-key) took 0.62
  seconds, down from 2.49. KeePassXC is still faster. Choose Argon2 in KeePassXC.
  Saving keeps the file format and key settings.
- Editing an entry with many fields, tags, custom items or retained versions
  is faster. The program inserts the previous version in place. Removing
  many old versions can still take time.
- [Group and entry paths](docs/guarantees.md#long-paths) have a combined
  64 MiB limit after escaping. For longer paths use `list --numbers FILE`,
  then `show FILE --number N`. Numbers alone also work for `edit` and `remove`.
  Check the entry first. Numbers can change after an edit or sync.
- Check each merge with its own originals. The help now says so.

## 0.6.0

- At a terminal, `add` and `edit --password` refuse new entry passwords of
  4,095 bytes or more. Linux can silently cut longer lines to that size,
  even at confirmation. Check long passwords set this way in older versions.
  Use a pipe for long passwords. Opening a file is unchanged.
- From 0.5.0 you can use the same files in either version. Before the next
  sync, [make a checked copy](docs/guarantees.md#before-the-next-sync).
- [`lost A B MERGED`](docs/lost.md) compares the current fields and attachments
  of both originals with the result of **one merge**. At 5 keep every copy and
  check now. At 1 review likely replacements, the originals and any return to
  an old value already visible in every copy. Even 0 can miss an earlier loss.
- `lost FILE` only checks for a return to an older value. It gives 5 if it
  finds one. Short history can hide a loss.
- In a terminal, Ctrl+C in `kdbx.sh` restores echo and interrupts a calling
  Bash script. In 0.5.0 the next line could run after you cancelled.
- The library adds `inventory`, `compare` and `disposition` for checking copies.

## 0.5.0

- Moving one entry to the recycle bin in a 2 MiB file took 2,433 MiB of peak memory
  in 0.4.0 and 180 MiB in 0.5.0.
  The file held 20,000 entries with three earlier versions each. We took the highest
  peak of three runs per version, including the check before replacing the file.
  See the [measurements](docs/guarantees.md#how-much-memory) for the key cost and other files.
  Editing one entry with thousands of fields or versions can take longer.
  Gzip can produce a larger file. Each save still leaves a full backup.
- Library callers now get a `Tape` in `Content.pieces`. Walk it with `cursor()` and
  `split_first()`. Each `get` scans from the start. Use `to_vec()` for the old vector.
  `xml::read` and the existing edit methods remain available. `Document::viewed` lets
  you select and change an entry using the same checked view.
- In AnTT, `seal_container` gives `Writes`. Apply `written-holds` to get `Holds`.
  `Leaf`, `Event` and `Value` now take a type argument.
- Read KDBX 4 files from gokeepasslib with exactly 36 zero bytes after the empty block
  and ChaCha20 padding after gzip. A save omits both. Without gzip, all decrypted
  ChaCha20 bytes count as data. Keep a copy before resaving a file with other
  trailing bytes in KeePassXC.

## 0.4.0

- On a save, `edit` and `remove` warn on standard error about a future date in the entry's history
  unless they already warn about the current entry. Edits and moves keep the timing of 0.3.
  A copy with that version current can [bring back the old password](docs/guarantees.md#two-computers).
- The Linux archive includes a made-up database. The README shows how to try it.
- KDBX and vintage can share a binary. The label `//sealing/chacha20` stays.
  If you imported that crate directly, change `use chacha20::` to `use kdbx_chacha20::`
  and `Rattle.chacha20` to `Rattle.kdbx_chacha20` in AnTT.

## 0.3.0 - 2026-12-26

What was typed can be found again, and the status says what happened.

What breaks for users of the library:

- `rename_group` takes a time, as the others do, and writes it.
- `set_fields` returns an `Option` of the new `Edit`: `None` if nothing changes, else the document, its time, how many earlier versions the limits
  removed, and whether the one just replaced is among them. A field that isn't there and gets an empty value stays absent.
  In the 0.2 example, change the return type of `with_password` to `Result<Option<Vec<u8>>, Error>`.
  Replace the last two lines with these. On `Ok(None)` skip the write. On `Ok(Some(bytes))` write the bytes.

  ```rust
  let Some(edit) = document.set_fields(index, vec![field], &document.history_limits()?, now)? else {
      return Ok(None);
  };
  edit.document.seal(&opened.header, secret, &Limits::USUAL, fresh).map(Some)
  ```
- New refusals: a field, or content that gets packed, of 4 GiB or more, which no file can say; a change of an entry at the last time that the format
  has; and a new name for a group whose times are text.

What breaks for scripts:

- **A new password of an entry needs its newline.** Without one it is refused, as a program that broke off looks the same. The password of the file
  may still end without.
- **When `add`, `edit` or `remove` reads a password from a pipe, it waits for EOF and refuses extra input with status 2.**
  Close the pipe. With `--no-password` and no new password to read, the input stays untouched.
  A note below the file password could become the new password in 0.2.1. Take only the first line with `| head -n 1`.
  Check the entries your script changed.
- **Status 4 instead of 2 if FILE was saved and the report could not be written.** Status 2 now always means that this command did not save FILE.
  With status 4 the error text also has what the change did to the history.
- `generate`, `list`, `find`, `show` and `--help` return 2 if the output is closed or can't be written.
- A call that kdbx doesn't take gets one line with the reason on the standard error, and no longer the whole help.
- `edit` prints a line more: how many earlier versions went, and whether the one just replaced is among them.

What is new:

- `--version` prints the name and the version.
- Every change gives an entry a later time than it had, so a merge in KeePassXC prefers it to the version that it was made from, also within one
  second or after a wrong clock. `edit` and `remove` wait up to two seconds for that time, or say until when the entry is ahead. `move_time` tells it to users of the library.
- Two proofs: a file has only one reading, and `open` takes what `seal` wrote and reads the same document.
- An edit that changes nothing also looks for hidden files that a killed save left, and refuses if FILE changed meanwhile.
- Bytes of a path that are no UTF-8 are printed as `\x{..}`. Before, two such names could look the same.
- [What to do with copies on two computers](docs/guarantees.md#two-computers). The promises about merges, a full disk and killed saves
  are smaller than before, since those were not true in every case.

## 0.2.1 - 2026-12-25

What a user takes for granted and did not get. [docs/guarantees.md](docs/guarantees.md) lists all promises now, and what holds each.

- **A save keeps the access list of the file** (`setfacl`). Before, the list was lost and the group got the rights of its mask, so others could
  copy or overwrite the new file. If you changed such a file with 0.2.0, look at its rights. A list that the folder gives to new files is taken off.
- An empty new password is refused in `add` and `edit --password`. In a script that is a variable that nobody has set.
- `add`, `edit` and `remove` name the path of the entry, on a line of its own before that of the old file. `--number N` can stand beside a title or path,
  and is refused if they don't fit.
- A path that exactly one entry has goes before titles, so a new entry is found though a removed one has its title.
- A document of more than 16,777,216 pieces is refused, since a small file could take tens of GB. `read_content` proves the bound. A change takes
  about a fifth less memory. `Excess` has the new variant `Pieces`, `xml` has `read_within`, and reads no tag of more than 1,000 attributes.
- A crash of the program leaves no core file, and other programs of the user can't read its memory.
- A save names hidden files that an earlier one left when it was cut short. It refuses beside the lock file of KeePass, `FILE.lock`, too.
- `show` says if a value only refers to another entry by `{REF:...}`. Such notes are on the standard error.
- `kdbx.sh` can be called by a link. The messages for old versions and for a wrong password say more.

## 0.2.0 - 2026-12-25

It writes files too. Each edit has a fixed list of steps, and every piece of the document outside them stays exactly as it was. That is proved.

- `Document`: a content that can be changed, with `set_fields`, `add_entry`, `move_entry`, `recycle`, `add_group` and `rename_group`.
  Each is proved piece by piece, as steps in a fixed order that name their place and their text, and on the view.
- `seal` writes a document as a file, under the old header and new random values.
- `kdbx_cli`: `add`, `edit`, `remove` and `generate`. A save replaces no other file: the old one gets a name of its own, such as
  `FILE.20261225-062001.bak`. Status 4 says that something went wrong after names were changed, and what each name holds.
- `kdbx_cli` hides each `Password` and protected title, whatever the file says about a password.
- A document that says it is in another encoding than UTF-8 or US-ASCII is refused. 0.1.0 showed its texts wrongly.
- `Error` and `Feature` have new variants, so a `match` over all of them needs more arms.
- `container` has `seal_container`, `xml` has `write`, `gzip` has `pack`, `encoding` has `to_base64`.

## 0.1.0 - 2026-12-25

The first version. It reads KeePass files, KDBX 4.0 and 4.1, and never writes one.

- `open` checks, decrypts and unpacks a file within limits, with a password, a key file or both.
- `read_content` gives all that is in it, byte for byte: fields, and the pieces of the document.
- `read_vault` gives groups, entries, their earlier versions and attachments, and proves that they are those of the document.
- `kdbx_cli`: list, find and show in a terminal.
- Separate packages: `container`, `xml`, `gzip`, `encoding`, SHA-512, AES-256-CBC and ChaCha20.
