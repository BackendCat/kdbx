# Changelog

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
