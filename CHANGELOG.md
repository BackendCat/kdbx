# Changelog

## Unreleased

- Edits and moves advance the entry's stored time even within one second or after a clock rollback.
  If `edit` warns about a future time, wait until the other clock has passed it before editing there.
  Keep both copies until you have checked the merge, including history and attachments.
- `edit` names the backup, counts the earlier versions removed and says whether that includes the one just replaced.
  Setting an absent field to empty leaves it absent. An unchanged entry costs no history and makes no backup.
- Library callers pass a Unix time to `rename_group`. `set_fields` returns `Ok(None)` for no change or
  `Ok(Some(Edit))` with the document, modification time, number dropped and flag for the replaced entry.
- A failed report after a save now returns 4, even if both outputs fail. Status 2 means this command did not save FILE.
  After 4 or an interruption, check FILE and its copies before retrying, especially before a second `add`.
- `generate`, `list`, `find`, `show` and `--help` now return 2 if standard output is closed or read-only.
- End each new entry password with LF or CRLF. Scripts that used EOF must add a newline. The file password can still end at EOF.
  `--generate` needs no entry password line.
- An unchanged edit checks again for a competing save and warns about hidden files just as a save does.
- Narrowed the merge, full disk and interruption promises. A successful merge can lose a change, history or attachment.
  [Keep and compare both copies](docs/guarantees.md#two-computers). List again after sync. A path cannot identify the bin.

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
