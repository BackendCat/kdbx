# What kdbx promises

The rows describe 0.2.1 with the two new proofs marked below. AnTT checks the named contracts for every input.
Most say what follows from success. For `open` and `read_content` there are also proofs that rule out errors on the bytes of a successful save.
The terminal program calls proved functions. What it does with files, screen and input rests on tests.
**Nothing** means that we have no check for that claim.
Tests are in `tests/`, named as `file: function`.

## Promises

**Look something up**

| Promise | Held by | Where |
|---|---|---|
| A file that was changed or cut anywhere is refused, and nothing of it is shown | proof (against the file's codes), tests | `open_container`; `compare.py: damaged_files` |
| `list` shows every entry of the file, also those in the recycle bin, each with its own fields, or the file is refused | proof for the library, tests for what is printed | `read_vault`; `compare.py: own_files`, `program.py: printed_paths` |
| Files by KeePassXC 2.8 with Argon2 or AES, AES-256 or ChaCha20 are read | tests; **nothing** for KeePass 2, KeePassDX and Strongbox | `compare.py: by_keepassxc`, `by_keepass_rs` |
| Every key file that KeePassXC makes is taken | tests | `compare.py: key_files`, `by_keepassxc` |
| A file of version 3 or of another one that kdbx can't read is named as that, and not as a wrong password. If the password seems wrong, the message says that a hardware key could be missing | tests | `program.py: messages`, `compare.py: wrong_files` |
| Without `--reveal`, no `Password` and no protected value is printed, also not of earlier versions, nor found by `find` | tests | `program.py: what_is_hidden`, `values` |
| No text of a file can send control characters to the terminal or stand for another entry | tests | `program.py: printed_paths`, `values` |
| A unique matching path goes before a title. If more than one entry still matches, the program lists them and refuses to choose | tests | `program.py: names`, `printed_paths` |
| `show` tells on the standard error if a value only refers to another entry (`{REF:...}`) | tests | `program.py: references` |
| If a write of the result of `generate` or a lookup returns an error, the program returns 2 | tests | `program.py: output` |
| Looking changes no file | tests | `program.py: looking` |
| A crash leaves no core file with passwords, and other programs of the user can't read the memory of this one. If the system does not allow that, the program says so | tests, by what the kernel lets others see | `program.py: no_core_file` |
| After Ctrl+C at the password, the terminal shows again what is typed. Not after Ctrl+Z | tests | `program.py: stopped_in_a_terminal` |

**Change something**

| Promise | Held by | Where |
|---|---|---|
| A change alters what was asked for, the times of the entry and its history, and no other piece of the document, known to kdbx or not | proof | `Document::set_fields`, `add_entry`, `recycle` (`HasNewFields`, `IsNewEntry`, `IsRecycled`) |
| Attachments, ciphers, packing and the cost of the key stay as they are | proof, tests | `Document::seal` (`IsSavedAs`, `IsRenewed`); `whole.py: changed` |
| Across successive edits and moves of one entry, the stored modification time rises by at least one second. A move also advances the location time. The chain follows the same document, entry and stored second between calls | proof | `set_fields`, `move_entry`, `recycle`, [edits-go-up](../specs/Lemmas/Revisions.antt) |
| The library chooses the later of the clock and one second after the previous time. Moves account for both times. The same rule applies to group renames and the setting changed when a bin is created | proof for the choice, tests for missing times and overflow | `IsNext`, `HasNewName`, `RecycledAt`, `edits.py: clocks` |
| A field change returns the exact number of versions removed. The previous entry is last in history or the returned flag says it was removed | proof for the view and return values, tests for the byte budget | `AreFieldsSet`, [the-replaced-stays-or-is-told](../specs/Lemmas/Revisions.antt), `edits.py: limits_of_keepassxc` |
| A field edit returns a changed document only for a difference in fields or protection. An absent field given an empty value stays absent | proof for the library, tests for skipping the save | `set_fields`, `Compared`, `with_value`, `revisions.py: empty` |
| `edit` prints how many versions were removed, whether the one just replaced survived, the backup path and a warning if the entry is ahead | tests | `revisions.py: growth`, `limited`, `rollback` |
| `edit` keeps the entry as it was, as its last earlier version, unless the limits of the file leave none | proof; tests for how much a limit in bytes leaves | `set_fields` (`AreFieldsSet`); `edits.py: limits_of_keepassxc` |
| `remove` moves the entry whole into the bin of the file, and deletes nothing. It creates a missing bin if enabled and refuses if disabled | proof for the move, tests for creation and refusal | `recycle`, `edits.py: every_edit`, `every_refusal`, `saving.py: commands` |
| `add`, `edit` and `remove` name the path of the entry. If a number and a title are given and don't fit, nothing is done | tests | `saving.py: commands`, `program.py: names` |
| Each save draws new random values, and never uses those of a save that failed | proof that they are used, tests that they differ | `IsRenewed`; `whole.py: is_fresh`, `after_an_error` |
| A generated password has only the 64 characters, each as likely as the others | tests | `saving.py: generating` |
| A typed entry password needs a nonempty line ending in LF or CRLF. Spaces stay. Both terminal answers must be complete and match. The file password can end at EOF. `--generate` reads no entry password | proof that a prefix returned by `before_lf` followed by LF equals its input, tests for the rest | `saving.py: password_lines`, `commands`, `program.py: new_password_in_a_terminal` |

**Keep the file**

| Promise | Held by | Where |
|---|---|---|
| Before FILE gets its new content, that was read back from the disk, opened, and found to be the document that was meant | proof for the comparison, tests for the order | `is_same_as`; `saving.py: every_call`, `another_save_at_any_moment` |
| Wherever a save is killed, the old file is there, byte for byte, as FILE or beside it | tests | `saving.py: every_call` |
| The same at a power cut | tests that the calls which wait for the disk come in the right order; no test cuts the power | `saving.py: order_for_the_disk` |
| If the new file cannot be written in full, FILE keeps its old contents. A later disk error can leave a change in place | tests | `saving.py: full_disk`, `every_call`, `lost_report` |
| No save replaces or removes a `.bak` or any other file, also with many saves in one second | tests | `saving.py: what_a_save_could_harm`, `nothing_removed_after_the_first_name` |
| Status 2 means this command did not save FILE. Status 4 means names changed and the save or its report failed, so check FILE and its copies before retrying. Neither output has to work | proof of the 2 or 4 choice in `failure_status` given whether the file changed, tests for when it is called and for other failures | `saving.py: every_call`, `report_is_true`, `lost_report`, `left_over` |
| Nobody who could not read or write FILE before can do so after a save, or at any moment of it: the new file and the `.bak` have its mode and its access list (`setfacl`), and none if FILE has none | tests | `saving.py: rights` |
| Owner and group stay, or the save is refused | tests for the group; the owner goes by the same call, and a test of it would need root | `saving.py: group` |
| A link stays a link. A second hard link or a read-only FILE is refused | tests | `saving.py: kinds_of_files`, `what_a_save_could_harm` |

**Use the library**

| Promise | Held by | Where |
|---|---|---|
| No input makes it panic or run for ever | proof, except where there is too little memory | `#![total]` in `src/lib.rt` and `container/src/lib.rt`; `compare.py: odd_contents` |
| No key is derived whose cost is above the limits | proof | `open_container` (`IsWithin`); `compare.py: wrong_files` |
| No document of more than 16,777,216 pieces is read, where an attribute counts as four. That bounds the memory: [below](#how-much-memory) | proof for the number, measured for the memory | `read_content` (`few`); `compare.py: most_pieces` |
| For the same file, secret and limits, all readings under `Holds` give the same header and uncompressed bytes | new proof | [one-reading](../container/specs/Lemmas/Reading.antt) |
| With the same secret and limits, `open` takes what `seal` writes. Then `read_content` succeeds and the content represents the same document under `IsSameAs` | new proof, tests | [opens-what-is-sealed](../specs/Lemmas/Saved.antt), [the calls](../src/round_trip.rt), `writing.py: every_kind` |
| The library opens no file and no connection, and prints nothing | proof for all but `open_container` and `seal`, which may do anything as Rattle's gzip states no effects | `specs/Allows.antt`, `container/specs/Allows.antt` |

A field length must fit in four bytes. For compressed saves the uncompressed size must also fit in four bytes.
The reader uses that size from the gzip trailer to allocate the output buffer. Even with raised limits, a compressed
save of 4 GiB or more now returns an error. The usual content limit stays at 512 MiB.

## Together

| Promise | Held by | Where |
|---|---|---|
| Two saves by kdbx at once: both changes are there, or one is refused | tests with a held lock | `saving.py: who_else` |
| FILE changed, or closed to others, while the password was typed or the new file was written: refused, the other change stays | tests | `saving.py: who_else`, `rights` |
| Whatever another program puts at FILE during a save is still in the folder afterwards | tests | `saving.py: another_save_at_any_moment`, `writers_in_progress` |
| If either known lock file of KeePassXC or KeePass is present at the check, kdbx refuses to save | tests | `saving.py: who_else` |
| KeePassXC reads a changed file as it reads the same change made by hand | tests | `edits.py: edited` |
| A file that KeePassXC wrote, with history, attachments and custom data, can be changed here, and KeePassXC gives the attachment back | tests | `whole.py: written_by_keepassxc` |
| In KeePassXC 2.8.0 a later local edit wins over its own ancestor in either merge order, including two changes within one second and a clock rollback | tests | `revisions.py: linear`, `rollback`, `whole.py: merged` |
| In one example with edits to **different entries**, KeePassXC merged the expected current passwords and paths in both directions. This says nothing about competing versions, history or attachments | tests on that example | `whole.py: merged` |
| After a successful save or an unchanged edit, the program checks for hidden files under the folder lock. It warns of matches or a failed scan and leaves the files alone | tests | `saving.py: every_call`, `left_over`, `retry` |

## Two computers

**Keep both originals, including any conflict copy, until you have checked each entry changed on either side and its history.**
Pause sync and put the originals outside sync. Save any outstanding edits separately, then close editors on both computers.
An editor left open with yesterday's file can overwrite today's changes. A local lock cannot prevent that.

Merge into a third copy.
A successful merge, even one that reports no changes, can silently omit a password, an earlier version or an attachment.
Two computers can change the same entry in the same second. Even successive edits in KeePassXC can share a second.
**Even changes to different fields at different times can lose a password.** An edit of a restored copy can pair a new user name
with an old password. The missing value may be absent from history and every `.bak`, since a backup is the file *before* a save.

For example, start with one entry with no history. On A change its password. A second or more later, on B change only its notes.
In KeePassXC 2.8.0, merging in either direction gave B's notes with the old password. We reopened the results.

| History limit in entries | Where A's new password was in this example |
|---|---|
| Unlimited (`-1`) | Gone, even from history |
| 1 | Gone, even from history |
| 2 | In history only |
| 10 | In history only |

No limit guarantees recovery. Check the actual contents of all three files.

| What to check | Why |
|---|---|
| Open each input and the result with its own password and key file | KeePassXC keeps the destination's credentials, even an old password. Changing the file password leaves older copies, backups and cloud versions under their old keys. Keep the means to open them |
| List each copy afresh. Check the entry ID when possible | A listing lasts only until the file changes. Even a number and title together can select another account after a sync, replacement or restore |
| Check which group is the configured bin | If each copy created a bin, both groups can survive the merge under the same name. Only one is the configured bin. A path cannot establish membership |
| Keep a readable copy before any save by another editor, even a file password change | A rewrite can drop pieces that editor does not know. A later save here cannot bring them back |

### Compare the copies

For example, run these on `A.kdbx`, then repeat for `B.kdbx` and the reopened `merged.kdbx`. Use a private terminal.
`--reveal` prints passwords, including old ones. Keep them out of logs and shared scrollback.

```sh
./kdbx.sh list A.kdbx
./kdbx.sh show --history --reveal A.kdbx Bank
keepassxc-cli show --show-attachments A.kdbx Bank
```

Check all changed entries, including moves and removals. Compare fields in the current **and earlier** versions.
Use each file's own path. For ambiguous names use a fresh `--number N` here. KeePassXC 2.8 shows the UUID and current
attachment names and sizes. If you cannot identify the right entry in each file, keep both.

Equal names and sizes can hide different bytes. In a private directory outside sync with just the three database copies,
export the current attachment from each under a separate name. These files are **unencrypted**. Check that every export succeeds before comparing.

```sh
keepassxc-cli attachment-export A.kdbx Bank scan A.scan
keepassxc-cli attachment-export B.kdbx Bank scan B.scan
keepassxc-cli attachment-export merged.kdbx Bank scan merged.scan
cmp A.scan merged.scan
cmp B.scan merged.scan
```

A difference needs a decision about which versions to keep. These commands cannot check historical attachment bytes or
unknown extensions. Keep the originals until you can account for everything you need from both, including those pieces.

The separate test `tests/year.py` compares the program's current and earlier fields with the contents of each copy.
It does not assume a merge kept both changes.

## If a save stops

After status 4 or a signal, keep copies of FILE, every `FILE.*.bak` and every hidden `.FILE.saving-...` before trying again.
A signal can come after the save and before the message. Check for the entry before repeating `add` or you can get two.
A hidden file may be incomplete or hold the only copy of a change. If FILE is missing between two renames, open and compare
the copies first, then restore a copy of the one you choose. Keep the others until you have checked the restored file.

## How much memory

Measured with version 0.2.1, the key apart, which takes up to 1 GiB before that:

| File | To look | To change |
|---|---|---|
| 20,000 entries with three earlier versions each, 90 MiB of XML | 1.0 GB | 2.1 GB |
| The worst document found with as many pieces as are allowed, 123 MiB of XML. Packed it is a small file | 2.6 GB | 4.7 GB |
| One text of 100 MiB in the document | 0.2 GB | 0.8 GB |
| One attachment of 100 MiB | 0.3 GB | 0.6 GB |

The last two grow with their length, up to 512 MiB for all of the content. A file can be at both limits, so add them. With less memory the program can end
by a signal without a message. Check FILE before trying again. For files by others set a limit yourself, such as `ulimit -v 2000000`.

## What we rely on

- **AnTT and Rattle's compiler.** If wrong, the proofs may be, or the program is another one.
- **The definitions in `specs`** are those of KeePass. If not, files are read wrongly; tests against KeePassXC and pykeepass look for that.
- **SHA-2, HMAC, AES, ChaCha20 and Argon2.** If broken, so is every KeePass file.
- **The system's random bytes.** If they repeat, two versions of a file give away what is in them.
- **The disk** keeps what it confirmed. If not, a power cut may cost the last save, or both.
- **The clock.** It dates `.bak` files. Editors can disagree on which copy is newer.

## What we do not promise

- **That a removed or changed password is gone.** It is in the bin, the history and each `.bak`. Change it at the service.
- **That a new password of the file protects the old copies.** Each `.bak` opens with the one it had, also in the cloud. Delete them there too.
- **That a merge keeps both changes.** Keep both files until you have checked every field, earlier version and attachment.
  With two copies changed in the same second, KeePassXC 2.8.0 can silently lose a password or the bytes of a scan.
  Even at different times, changing a password on one copy and then notes on another lost the password entirely
  with one slot or unlimited history. With two or ten slots it survived only in history.
  A restored backup can put an old password beside a new user name.
- **That another editor advances the time.** If `edit` warns that the entry is ahead, wait until the other clock
  has passed that time. KeePassXC can give your next change an earlier date. Merging with the future copy
  can then remove the new password even from history. See `revisions.py: conflicts`, `different_fields`, `restored`, `limited`.
- **That `.bak` files are cleared.** Every save adds one of full size. Delete old ones yourself, and keep a few.
- **The clock.** It dates `.bak` files. Editors can use entry times to choose between changes.

## What we do not promise

- **That a removed or changed password is gone.** Copies may remain in the bin, history or backups. Change it at the service.
- **That a merge preserves either change.** Check [both copies](#two-computers) even when the clocks are right. If an entry is dated ahead,
  wait until the clock passes that time before editing it elsewhere. An earlier timestamp can lose even the new password.
- **That `.bak` files are cleared.** Every save adds one of full size. Retire old copies yourself after checking what you can recover.
- **That two programs can write at once.** Close the others and pause what syncs the file.
- **Safety from a program with the user's rights that is meant to harm**, or from one with more rights. Nothing is wiped from memory, and it can get into the swap.
- **That a program on top of the library leaves no core file.** Only the program can switch them off: `prctl_set_dumpable(4, 0)` before it asks for a password.
- **Other attributes than the access list of Linux** after a save. Set them again.
- **That an entry in the bin or an expired one is marked.** Group names can repeat. Check bin membership and expiry in KeePassXC.
- **Reading old files.** Version 3.1 and older: save it as KDBX 4 in KeePassXC. A `.kdb` of KeePass 1 is called no KeePass file.
- **Files that need a hardware key.**
- **Any strength of key, or speed.** Over 1 GiB for Argon2 or 100 million rounds of AES is refused. AES takes about 40 times as long as in
  KeePassXC, so 40 seconds for what it calls one second, and three times that for a change. Choose Argon2 there.
  An entry with thousands of versions or fields is slow to change.
- **That your own program saves safely with the library.** It gives bytes. Write them to a new file, open that again with `is_same_as`, and only then rename.
- **That other programs use the same rules.** The proof covers readings under this library's definition of a file.
- **That the document is valid XML,** beyond what the readers in the tests take. `xml/specs/Lib.antt` says what it lets pass.
- **The same earlier versions as KeePassXC 2.7** where a file limits them by bytes: it counts custom data in another way than 2.8.
- **References, one-time codes, expiry, tags, and bringing out attachments.** Use KeePassXC.
