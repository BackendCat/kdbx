# What kdbx promises

The rows are about version 0.4.0. *Proof*: AnTT checked the contract of the function that is named, for every input. Most contracts say what holds
**if** something comes out. That `open` and `read_content` refuse no file that fits the definitions in `specs` is proved too, given enough memory. That
`Document::from_content`, `view` and `read_vault` then take it is only tested, also for what `seal` wrote. Of the terminal program two small
decisions are proved, and the rest of what it does with files, screen and input rests on tests. **Nothing**: we mean it, and no check of ours holds it.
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
| An edit takes the later of the clock and one second after the current modification time. A move also takes at least one second after the last move. History has no part in either time. So the time of its last change rises from call to call, if each takes the very document that the one before gave: the theorem covers no save and no edit of another entry between them. The time of the last access can go back. Group renames and a new bin setting each use only their own old time | proof; tests for missing times, and that a change after the last possible current time is refused | `Later`, `MoveTime`, `IsNext`, [edits-go-up](../specs/Lemmas/Revisions.antt), `HasNewName`, `RecycledAt`; `edits.py: clocks` |
| If the new time of the entry is up to two seconds ahead of the clock, `edit` and `remove` wait for it before they write the file. If it is further ahead, they save and say until when | tests | `revisions.py: ahead` |
| When a save gives no warning for the current entry, it warns on standard error about the latest readable future modification in that entry's own history before pruning. An unreadable date there does not stop a save | tests | `revisions.py: history_dates`, `future_history` |
| `edit` keeps the entry as it was, as its last earlier version, unless the limits of the file leave none. It says how many versions went, and whether the one just replaced is among them. An attachment above the limit in bytes, 6 MiB if the file says none, leaves none at any edit, so only the `.bak` has the old password | proof; tests for what is printed, and for how much a limit in bytes leaves | `set_fields` (`AreFieldsSet`), [the-replaced-stays-or-is-told](../specs/Lemmas/Revisions.antt); `revisions.py: growth`, `limited`, `edits.py: limits_of_keepassxc` |
| An edit that changes no field writes nothing, so it pushes no version out. To empty a field that isn't there is such an edit | proof for the library, tests for the program | `set_fields` (`Compared`); `revisions.py: empty`, `saving.py: commands` |
| `remove` moves the entry whole into the bin of the file, and deletes nothing. It makes a missing bin, or refuses if the file wants none | proof for the move, tests for the rest | `recycle`; `edits.py: every_edit`, `every_refusal`, `saving.py: commands` |
| `add`, `edit` and `remove` name the path of the entry. If a number and a title are given and don't fit, nothing is done | tests | `saving.py: commands`, `program.py: names` |
| Each save draws new random values, and never uses those of a save that failed | proof that they are used, tests that they differ | `IsRenewed`; `whole.py: is_fresh`, `after_an_error` |
| A generated password has only the 64 characters, each as likely as the others | tests | `saving.py: generating` |
| A new password that is empty or has no newline behind it is refused, as a program that broke off looks the same. Spaces stay. At a terminal it is typed twice, and both have to be the same | proof that only a line with a newline at its end gives one, tests for the rest | `before_lf`; `saving.py: password_lines`, `program.py: new_password_in_a_terminal` |
| Outside a terminal, `add`, `edit` and `remove` wait for EOF after the last password and refuse even one extra byte with status 2. With no password to read they leave input alone. An extra line can still take the place of a missing one | tests | `saving.py: more_input` |

**Keep the file**

| Promise | Held by | Where |
|---|---|---|
| Before FILE gets its new content, that was read back from the disk, opened, and found to be the document that was meant | proof for the comparison, tests for the order | `is_same_as`; `saving.py: every_call`, `another_save_at_any_moment` |
| Wherever a save is killed, the old file is there, byte for byte, as FILE or beside it | tests | `saving.py: every_call` |
| The same at a power cut | tests that the calls which wait for the disk come in the right order; no test cuts the power | `saving.py: order_for_the_disk` |
| If the new file cannot be written in full, FILE keeps its old contents. A later disk error can leave a change in place | tests | `saving.py: full_disk`, `every_call`, `failed_looks` |
| No save replaces or removes a `.bak` or any other file, also with many saves in one second | tests | `saving.py: what_a_save_could_harm`, `nothing_removed_after_the_first_name` |
| Status 2 means that this command did not save FILE. Status 4 means that names changed, and then the save or its report failed. That holds even if neither output works. If standard error works, it also has what the change did to the history, and whether the entry is ahead of the clock | proof for the choice between the two when a report fails, tests for the rest | `failure_status`; `saving.py: every_call`, `report_is_true`, `lost_report`, `left_over`, `what_status_4_tells` |
| Nobody who could not read or write FILE before can do so after a save, or at any moment of it: the new file and the `.bak` have its mode and its access list (`setfacl`), and none if FILE has none | tests | `saving.py: rights` |
| Owner and group stay, or the save is refused | tests for the group; the owner goes by the same call, and a test of it would need root | `saving.py: group` |
| A link stays a link. A second hard link or a read-only FILE is refused | tests | `saving.py: kinds_of_files`, `what_a_save_could_harm` |

**Use the library**

| Promise | Held by | Where |
|---|---|---|
| No input makes it panic. Termination excludes `Fresh::draw` and `new_id`, which ask the system for random bytes | proof, except where there is too little memory | `#![total]` in `src/lib.rt` and `container/src/lib.rt`; `compare.py: odd_contents` |
| An edit of an entry by the index of an earlier version is an error | proof | `set_fields` (`Compared`), `move_entry`, `recycle` (`IsAt`); `edits.py: every_refusal` |
| No key is derived whose cost is above the limits | proof that the one function which derives gets only costs within the limits that it is given; tests that these are the caller's | `transformed` (`IsWithin`); `compare.py: wrong_files` |
| No document of more than 16,777,216 pieces is read, where an attribute counts as four. That bounds the memory: [below](#how-much-memory) | proof for the number, measured for the memory | `read_content` (`few`); `compare.py: most_pieces` |
| A file has one reading: no other header or content fits the same file, secret and limits | proof | [one-reading](../container/specs/Lemmas/Reading.antt) |
| What `seal` writes, `open` and `read_content` take again with the same secret and limits, and it is the same document | proof, tests | [opens-what-is-sealed](../specs/Lemmas/Saved.antt), [the calls](../src/round_trip.rt); `writing.py: every_kind` |
| What a file can't say in its four bytes for a length is refused, also with raised limits: a field, or content that gets packed, of 4 GiB or more | proof; no test writes that much | `seal` (`IsSavedAs`) |
| The library opens no file and no connection, and prints nothing | proof for all but `open_container` and `seal`, which may do anything as Rattle's gzip states no effects | `specs/Allows.antt`, `container/specs/Allows.antt` |

## Together

| Promise | Held by | Where |
|---|---|---|
| Two saves by kdbx at once: both changes are there, or one is refused | tests with a held lock | `saving.py: who_else` |
| FILE changed, or closed to others, while the password was typed or the new file was written: refused, the other change stays | tests | `saving.py: who_else`, `rights` |
| Whatever another program puts at FILE during a save is still in the folder afterwards | tests | `saving.py: another_save_at_any_moment`, `writers_in_progress` |
| Beside a lock file of KeePassXC or KeePass, which they have while FILE is open there, no save takes place | tests | `saving.py: who_else` |
| KeePassXC reads a changed file as it reads the same change made by hand | tests | `edits.py: edited` |
| A file that KeePassXC wrote, with history, attachments and custom data, can be changed here, and KeePassXC gives the attachment back | tests | `whole.py: written_by_keepassxc` |
| After an edit here, a merge in KeePassXC 2.8.0 with the file as it was keeps the edit, in either order | tests | `revisions.py: linear`, `rollback` |
| Two copies with changes of **different** entries: KeePassXC merged both changes, in either order. For one entry changed twice see [below](#two-computers) | tests of one example | `whole.py: merged` |
| A save, and an edit that changes nothing, name each hidden file that a killed save left, or say that they can't look. They leave it there | tests | `saving.py: every_call`, `left_over`, `retry` |

## Two computers

**A merge in KeePassXC can lose a password without a word, also with right clocks and with changes in different seconds. So keep both copies until
you have compared every entry that was changed on either side.** kdbx can't repair such a merge, and a `.bak` is the
file from before a save, so it may not have what is lost.

This is what KeePassXC 2.8.0 did in our tests (`revisions.py`: `different_fields`, `conflicts`, `one_second`, `restored`, `limited`, `future_history`):

| One entry in two copies, A and B | After a merge, in either order |
|---|---|
| A new password in A. Seconds later new notes in B | The old password. The new one is only in the history if the file limits the earlier versions to 2 or more, and **nowhere** if it limits them to 0 or 1, or not at all (`-1`) |
| In the same second a new password in A, and in B another one or a new attachment | What was changed in the copy merged into. The other change is **nowhere** |
| B is an old `.bak`, and gets a new user name | The old password with the new user name. The later password is only in the history, with 10 versions kept |
| A still has the 2040 password. KeePassXC changed it in B today. With 2040 in B's history, `edit` sets a new password in B and warns | A wins. The new password from B is gone with one slot and in history with ten. Using `edit --password` here in the merged file makes it current one second after the 2040 entry |
| Both copies agree. Only history has a date in 2040. After `edit` in A, copy A to B and change the password in B with KeePassXC in a later second | B's latest password wins with one slot and with ten |

**If history is ahead**, keep both originals and merge into a third file as below. Waiting leaves the dates in both files unchanged.
If the old password won, set the desired password again on a fresh copy of the result with KeePassXC. This dates the change by the clock.
Check the result and replace all working copies with it without another merge. With one and ten slots, the next KeePassXC
password change in a later second then won in both merge orders. A copy you missed can still bring the old password back.
Using `edit --password` here also restored the password, but left the entry dated in 2040.

A date already pruned cannot give a warning. An edit in another program or a copy over the only new version can also
lose a password without warning. In 1,000 simulated histories with one edit dated 2040, a file copy and a merge,
the last password set was no longer current 255 times. In 169 of those there had been no warning by that edit.
In 96 of those 169 the password was absent even from the merged history. These counts describe the test cases only.
Keep copies outside sync before changing or copying a file. Check which password you need before replacing any copy.

A password or an attachment that is changed twice in one second, the second time by KeePassXC, can go the same way though only one copy was changed:
if the other copy was made between the two.

**To compare,** close the editors on both computers and pause the sync. Put both copies where no sync reaches them, and merge into a new third file. Stop on failure. Then
look at each of the three. This prints passwords, and the exported file is not encrypted:

```sh
cp A.kdbx merged.kdbx
keepassxc-cli merge merged.kdbx B.kdbx    # asks for both passwords
./kdbx.sh list A.kdbx
./kdbx.sh show --history --reveal A.kdbx Bank
keepassxc-cli attachment-export A.kdbx Bank scan A.scan    # then: cmp A.scan merged.scan
```

- The merged file opens with the password of the copy merged into, and each other copy with its own.
- Look at every entry that was changed, moved or removed on either side, and at its earlier versions. Its number can differ from copy to copy.
- Attachments of the same name and size can differ. These commands show none of an earlier version, and nothing that neither program knows.
- If both copies made a recycle bin, there are two groups of that name afterwards, and only one is the bin.
- Delete a copy only when all that you need from it is in the merged file.

## How much memory

Measured with version 0.3.0, the key apart, which takes up to 1 GiB before that:

| File | To look | To add or edit | To remove |
|---|---|---|---|
| 20,000 entries with three earlier versions each, 90 MiB of XML | 1.0 GB | 2.2 GB | 3.4 GB |
| The worst document found with as many pieces as are allowed, 123 MiB of XML. Packed it is a small file | 2.7 GB | 4.9 GB | 7.8 GB |
| One text of 100 MiB in the document | 0.4 GB | 0.7 GB. 1.7 GB if it is in the entry that is edited, and the version with it is kept | 1.1 GB |
| One attachment of 100 MiB | 0.4 GB | 0.6 GB | 0.6 GB |

The worst document was measured with a quarter of the pieces, and removing from the 20,000 entries with half of them. Those figures are multiplied:
memory grew evenly with the number of pieces.

The last two grow with their length, up to 512 MiB for all of the content. A file can be at both limits, so add them. With less memory the program ends
by a signal and without a message: look at FILE before you try again. For files by others set a limit yourself, such as `ulimit -v 2000000`.

## What we rely on

- **AnTT and Rattle's compiler.** If wrong, the proofs may be, or the program is another one.
- **The definitions in `specs`** are those of KeePass. If not, files are read wrongly; tests against KeePassXC and pykeepass look for that.
- **SHA-2, HMAC, AES, ChaCha20 and Argon2.** If broken, so is every KeePass file.
- **The system's random bytes.** If they repeat, two versions of a file give away what is in them.
- **The disk** keeps what it confirmed. If not, a power cut may cost the last save, or both.
- **The clock.** It dates `.bak` files and changes. What a clock that is ahead has dated wins over later changes elsewhere until that time.

## What we do not promise

- **That a removed or changed password is gone.** It is in the bin, the history and each `.bak`. Change it at the service.
- **That a new password of the file protects the old copies.** Each `.bak` opens with the one it had, also in the cloud. Delete them there too.
- **That a merge keeps a change,** nor that another program keeps on a save what it doesn't know. Keep [both copies](#two-computers).
- **That a number or path means the same entry after the file changed,** also by a sync. List again.
- **That a killed run did nothing.** Look before you repeat an `add`, or there are two entries.
- **That `.bak` files are cleared.** Every save adds one of full size. Delete old ones yourself, and keep a few.
- **That two programs can write at once.** Close the others and pause what syncs the file.
- **Safety from a program with the user's rights that is meant to harm**, or from one with more rights. Nothing is wiped from memory, and it can get into the swap.
- **That a program on top of the library leaves no core file.** Only the program can switch them off: `prctl_set_dumpable(4, 0)` before it asks for a password.
- **Other attributes than the access list of Linux** after a save. Set them again.
- **That an entry in the bin or an expired one is marked.** Another group can have the name of the bin. For both use KeePassXC.
- **Reading old files.** Version 3.1 and older: save it as KDBX 4 in KeePassXC. A `.kdb` of KeePass 1 is called no KeePass file.
- **Files that need a hardware key.**
- **Any strength of key, or speed.** Over 1 GiB for Argon2 or 100 million rounds of AES is refused. AES takes about 40 times as long as in
  KeePassXC, so 40 seconds for what it calls one second, and three times that for a change. Choose Argon2 there.
  An entry with thousands of versions or fields is slow to change.
- **That your own program saves safely with the library.** It gives bytes. Write them to a new file, open that again with `is_same_as`, and only then rename.
- **That other programs read a file by the same rules.** The proof of one reading is about the definition in `container/specs`. In the tests KeePassXC and pykeepass read it as we do.
- **That the document is valid XML,** beyond what the readers in the tests take. `xml/specs/Lib.antt` says what it lets pass.
- **That the oldest earlier version goes,** if a program lists the newest first. Over the limit the first of the list goes, as in KeePassXC. The `.bak` has them all.
- **The same earlier versions as KeePassXC 2.7** where a file limits them by bytes: it counts custom data in another way than 2.8.
- **References, one-time codes, expiry, tags, and bringing out attachments.** Use KeePassXC.
