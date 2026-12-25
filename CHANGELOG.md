# Changelog

## 0.1.0 - 2026-12-25

The first version. It reads KeePass files, KDBX 4.0 and 4.1, and never writes one.

- `open` checks, decrypts and unpacks a file within limits, with a password, a key file or both.
- `read_content` gives all that is in it, byte for byte: fields, and the pieces of the document.
- `read_vault` gives groups, entries, their earlier versions and attachments, and proves that they are those of the document.
- `kdbx_cli`: list, find and show in a terminal.
- Separate packages: `container`, `xml`, `gzip`, `encoding`, SHA-512, AES-256-CBC and ChaCha20.
