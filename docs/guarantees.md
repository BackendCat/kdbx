# What kdbx promises

The rows are about version 0.8.2. *Proof*: AnTT checked the contract of the function that is named, for every input. Most contracts say what holds
**if** something comes out. That `open` and `read_content` refuse no file that fits the definitions in `specs` is proved too, given enough memory. That
`Document::from_content`, `view` and `read_vault` then take it is only tested, also for what `seal` wrote. Of the terminal program two small
decisions are proved, and the rest of what it does with files, screen and input rests on tests. **Nothing**: we mean it, and no check of ours holds it.
Tests are in `tests/`, named as `file: function`.

## Promises

### Look something up

| Promise | Held by | Where |
|---|---|---|
| The reader checks the header and every block through the empty block against their codes. After that block it accepts nothing or exactly 36 zero bytes. Adding or removing all 36 is undetectable | proof, tests | [Blocks](../container/specs/Lib.antt), `open_container`, `compare.py: damaged_files`, `wrong_files` |
| For ChaCha20 with gzip the reader also accepts a member padded to 16 bytes. Each padding byte gives the count, from 1 to 16. Without gzip the reader strips nothing from ChaCha20. The writer pads only AES and stops at the empty block | proof, tests | [no-whole](../container/specs/Lemmas/Payload.antt), [Writes](../container/specs/Lib.antt), `compare.py: go_files` |
| `list` numbers every current entry, including those in the recycle bin, or refuses the list | proof for the library, tests for what is printed | `read_vault`; `compare.py: own_files`, `program.py: printed_paths` |
| Files by KeePassXC 2.8 with Argon2 or AES, AES-256 or ChaCha20 are read | tests; **nothing** for KeePass 2, KeePassDX and Strongbox | `compare.py: by_keepassxc`, `by_keepass_rs` |
| Every key file that KeePassXC makes is taken | tests | `compare.py: key_files`, `by_keepassxc` |
| A file of version 3 or of another one that kdbx can't read is named as that, and not as a wrong password. If the password seems wrong, the message says that a hardware key could be missing | tests | `program.py: messages`, `compare.py: wrong_files` |
| Without `--reveal`, no `Password` and no protected value is printed, also not of earlier versions, nor found by `find` | tests | `program.py: what_is_hidden`, `values` |
| Protected group, field and attachment names stay out of search, output and diagnostics. Only `show --reveal` displays them | tests | `names.py` |
| No text of a file can send control characters to the terminal or stand for another entry | tests | `program.py: printed_paths`, `values` |
| A unique matching path goes before a title. With a protected group below the root, text containing `/` alone must match a listed path. If more than one entry still matches, the program lists them and refuses to choose | tests | `program.py: names`, `printed_paths`, `names.py` |
| `show` tells on the standard error if a value only refers to another entry (`{REF:...}`) | tests | `program.py: references` |
| If a write of the result of `generate` or a lookup returns an error, the program returns 2 | tests | `program.py: output` |
| Every current field and attachment in the supplied source inventory has a verdict by entry UUID, kind, name and bytes. A current match takes priority over history, then absence | proof | [Survival](../specs/Survival.antt), [every_entry, every_slot, partition, matching_version](../proofs/Survival.antt) |
| [`lost`](lost.md) assigns history to its enclosing entry, flags suspect changes and reports their location without printing values | tests | `survival.py` including `signs`, `autosave`, `metadata`, `random_merges` and `known_limit` |
| `lost A B MERGED` checks that each combination of fields and attachments survives under its entry UUID | tests | `earlier.py`, `histories.py`, `survival.py` |
| Looking changes no file | tests | `program.py: looking` |
| The CLI asks Linux to disable core dumps. It warns and continues if refused | test of process memory permissions and source inspection of the warning | `program.py: no_core_file` |
| With `kdbx.sh`, Ctrl+C at the password or during output restores the terminal and interrupts a calling Bash script. Ctrl+Z can leave echo off | tests | `program.py: stopped_in_a_terminal` |

### Change something

| Promise | Held by | Where |
|---|---|---|
| A change alters what was asked for, the times of the entry and its history, and keeps the bytes outside the changes, including unknown XML. Protected values are encrypted anew and keep their value | proof and tests | `Document::set_fields`, `add_entry`, `recycle` (`HasNewFields`, `IsNewEntry`, `IsRecycled`), `Tape::cut`, `steps::put`, `steps::turn`, `IsRestreamed`, `whole.py: unchanged_bytes` |
| Attachments, ciphers, packing and the cost of the key stay as they are | proof, tests | `Document::seal` (`IsSavedAs`, `IsRenewed`); `whole.py: changed` |
| An edit takes the later of the clock and one second after the current modification time. A move also takes at least one second after the last move. History has no part in either time. So the time of its last change rises from call to call, if each takes the very document that the one before gave: the theorem covers no save and no edit of another entry between them. The time of the last access can go back. Group renames and a new bin setting each use only their own old time | proof; tests for missing times, and that a change after the last possible current time is refused | `Later`, `MoveTime`, `IsNext`, [edits-go-up](../specs/Lemmas/Revisions.antt), `HasNewName`, `RecycledAt`; `edits.py: clocks` |
| If the new time of the entry is up to two seconds ahead of the clock, `edit` and `remove` wait for it before they write the file. If it is further ahead, they save and say until when | tests | `revisions.py: ahead` |
| When a save gives no warning for the current entry, it warns on standard error about the latest readable future modification in that entry's own history before pruning. An unreadable date there does not stop a save | tests | `revisions.py: history_dates`, `future_history` |
| `edit` keeps the entry as it was, as its last earlier version, unless the limits of the file leave none. It says how many versions went, and whether the one just replaced is among them. An attachment above the limit in bytes, 6 MiB if the file says none, leaves none at any edit, so only the `.bak` has the old password | proof; tests for what is printed, and for how much a limit in bytes leaves | `set_fields` (`AreFieldsSet`), [the-replaced-stays-or-is-told](../specs/Lemmas/Revisions.antt); `revisions.py: growth`, `limited`, `edits.py: limits_of_keepassxc` |
| An edit that changes no field writes nothing, so it pushes no version out. To empty a field that isn't there is such an edit | proof for the library, tests for the program | `set_fields` (`Compared`); `revisions.py: empty`, `saving.py: commands` |
| `remove` moves the entry whole into the bin of the file, and deletes nothing. It makes a missing bin, or refuses if the file wants none | proof for the move, tests for the rest | `recycle`; `edits.py: every_edit`, `every_refusal`, `saving.py: commands` |
| `add`, `edit` and `remove` name the path or give the entry number for [long paths](#long-paths). If a number and a title are given and don't fit, nothing is done | tests | `saving.py: commands`, `program.py: names` |
| Each save draws new random values, and never uses those of a save that failed | proof that they are used, tests that they differ | `IsRenewed`; `whole.py: is_fresh`, `after_an_error` |
| A generated password has only the 64 characters, each as likely as the others | tests | `saving.py: generating` |
| A new password that is empty or has no newline behind it is refused, as a program that broke off looks the same. Spaces stay. At a terminal it is typed twice, both have to be the same and the limit is 4,094 bytes. Linux can cut longer lines to 4,095 bytes and still give a newline | proof that only a line with a newline at its end gives one, tests for the rest | `before_lf`; `saving.py: password_lines`, `program.py: new_password_in_a_terminal` |
| Outside a terminal, `lost`, `add`, `edit` and `remove` wait for EOF after the last password and refuse even one extra byte with status 2. With no password to read they leave input alone. An extra line can still take the place of a missing one | tests | `saving.py: more_input`, `survival.py: examples` |

### Keep the file

| Promise | Held by | Where |
|---|---|---|
| Before FILE gets its new content, that was read back from the disk, opened, and found to be the document that was meant | proof for the comparison, tests for the order | `Document::read_back` (`IsOpenedAs`, `IsSameAs`), `saving.py: every_call`, `another_save_at_any_moment`, `new_file_after_the_exchange` |
| Wherever a save is killed, the old file is there, byte for byte, as FILE or beside it | tests | `saving.py: every_call` |
| The program syncs the new file before renaming and the folder before reporting success. Without exchange it also syncs the folder before each rename | tests of call order and errors | `saving.py: order_for_the_disk`, `without_exchange` |
| If the new file cannot be written in full, FILE keeps its old contents. A later disk error can leave a change in place | tests | `saving.py: full_disk`, `every_call`, `failed_looks` |
| No save replaces or removes a `.bak` or any other file, also with many saves in one second | tests | `saving.py: what_a_save_could_harm`, `nothing_removed_after_the_first_name` |
| Status 2 means that this command did not save FILE. Status 4 means that names changed, and then the save or its report failed. That holds even if neither output works. If standard error works, it also has what the change did to the history, and whether the entry is ahead of the clock | proof for the choice between the two when a report fails, tests for the rest | `failure_status`; `saving.py: every_call`, `report_is_true`, `lost_report`, `left_over`, `what_status_4_tells` |
| Nobody who could not read or write FILE before can do so after a save, or at any moment of it: the new file and the `.bak` have its mode and its access list (`setfacl`), and none if FILE has none | tests | `saving.py: rights` |
| Owner and group stay, or the save is refused | tests for the group; the owner goes by the same call, and a test of it would need root | `saving.py: group` |
| A link stays a link. A second hard link or a read-only FILE is refused | tests | `saving.py: kinds_of_files`, `what_a_save_could_harm` |

### If the file system cannot exchange names

The program asks for renames that refuse an occupied name. If the first rename is unsupported,
or the folder cannot be synced before it, FILE stays in place. Otherwise FILE moves to a dated
`.bak`. Until the second rename, **FILE is absent**. A sync program could pass on that deletion.
Keep sync paused. The program waits for the folder sync after the first rename before it gives
the new file its final name. A failed wait stops the save with status 4.

After an interruption, keep sync paused. If you used a symbolic link, look beside
its target. Use `readlink -f -- LINK` with the name of the link to find the target
even when FILE is missing.

- Before the first rename, FILE holds the original. A hidden `.FILE.saving-...`
  may be incomplete.
- Between renames, the dated `.bak` holds the original and the hidden file holds
  the checked change.
- After the second rename, FILE holds the change and the backup holds the original.

Copy every file you find outside sync before inspecting any of them. Use `list`
and `show` on each copy to identify the entry. **By default, `show` hides passwords.**
If only the password changed, compare it in KeePassXC or use
`./kdbx.sh show COPY --number N --reveal` in a private terminal. This prints
other hidden values too. Copy the version you want to a free name and reopen it.
Keep the others until you have checked the other device too.

These are process tests on Linux. They simulate a refused exchange and failed system calls.
They do not test a power cut, a lost reply from a server, or actual FAT or network mounts.
Recovery after a power cut depends on the file system and disk honoring renames and syncs.

### Use the library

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
| A save, and an edit that changes nothing, name each hidden file that a killed or failed save left, or say that they can't look. They leave it there. A save that fails with status 2 after it made its hidden file names it and leaves it too, since another program can have put its own file there | tests | `saving.py: every_call`, `left_over`, `retry`, `nothing_removed_after_a_failure` |

## Before the next sync
Pause sync and close the editors. Start with a known good FILE. Choose a new
folder outside sync on a disk with space. Here it is `$HOME/before-sync`.
Use a fresh folder for each original. If FILE needs a key file, put
`--key-file KEY` after `list` below. Add `--no-password` if the key file
alone opens FILE. Keep a separate safe copy of the key file too.
```sh
mkdir -m 700 "$HOME/before-sync" &&
cp FILE "$HOME/before-sync/copy.kdbx" &&
cmp FILE "$HOME/before-sync/copy.kdbx" &&
./kdbx.sh list "$HOME/before-sync/copy.kdbx"
```
Stop on any error. A full disk can leave an empty or incomplete copy.
Check the entries. If sync already restored an old file,
a late copy saves that old state. Old copies keep old passwords.
Another folder on the same full disk gives no room.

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

**If history is ahead**, keep both originals and merge into a third file as in [the recovery guide](lost.md). Waiting leaves the dates in both files unchanged.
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

### What a merge check covers

[Keep both originals and check one merge](lost.md). Give the sources in order, then MERGED.
File options apply to the next path. For example, if B needs only a key file and MERGED needs both,
run `./kdbx.sh lost --all A --no-password --key-file KEY_B B --key-file KEY_M MERGED`.
Supply one password per line for A and MERGED. A concurrent save can invalidate the check.

- Each current string counts, even empty or unprotected. Attachments use the bytes behind each file's
  own references. Protection and group paths do not affect a match. The command refuses duplicate
  current UUIDs. It assigns each earlier version to its enclosing entry. For each entry, a value found only in source history
  and missing from the result gives 1 unless a stronger warning applies.
  The first such location per value in each copy is shown. Missing earlier
  values have a separate count after the totals for current fields and attachments. This extra check is tested in
  `earlier.py` and `survival.py`. Check reference targets and clocks separately.
- Every distinct [combination](lost.md#read-the-result) from a source must occur in one version
  of the same entry in MERGED, current or historical. The comparison includes all field and attachment
  names and bytes, with duplicates, ignoring order, time, group and protection. A missing current
  combination gives 5. A missing earlier combination gives 1 unless a stronger warning applies.
  Each missing combination has one line per copy and entry, current first or the first occurrence
  in history. The individual value counts stay separate.
- A bin entry can still match. A move into the result's bin or a source bin, including subgroups,
  gives 1. Check both bins if two groups have that name. A deletion record cannot replace a value.
- For a date to appear, the named source must have the displaced value in history, dated to
  the second when its last uninterrupted run began in the other source. Dates must increase and
  shared seconds must agree for that value. The displayed UTC date starts the winning run visible
  in that source. Later changes to other fields leave it alone. Conflicting histories call for a check.
  Such a value counts as replaced: 0 if MERGED keeps it in history, 5 if it is gone. A replaced password or
  protected field is always named. If the date is later than now or than the time of the source file, by more than two
  seconds, it gives 1.
  The date gives no evidence of intent. **An earlier merge can put the losing value in the
  other file's history, just as a deliberate edit can.** The check of that earlier merge gives 1 or 5.
  Without it, a repeat can give 0 while the last change is only in history, if a clock was some minutes wrong. Then the line of the password is the only sign.
- If both copies changed a value, the dates where each change began decide: 5 if the older edit
  is current, 1 if the later one is or the dates cannot tell. Clocks can be wrong.
  The choice of status and the labels are tested in `survival.py`, including `prior_merge`.
- In FILE or MERGED, a live entry or group UUID also in DeletedObjects gives 5.
  So does an empty attachment with a nonempty match by name in the last direct history
  entry in file order, or a password or code secret there now empty or absent by name.
  This checks Password, otp, TOTP Seed, TimeOtp-Secret and HmacOtp-Secret, including
  the Hex, Base32 and Base64 suffixes on the last two. A warning alone gives 1 instead of 5 if every original
  shows the same conflict for that UUID or the same change for that entry UUID and name.
  See `check_warnings` in `survival.py`.
- Tests check signs of trouble. **No proof says what caused them.** A current value can precede a
  different one in its own history, even after an intentional restore. With one file this gives 5.
  If every original shows the same return, the return alone gives 1.
  An earlier merge can have caused it. With originals, a current or historical version in MERGED may have no match in any source.
  Version checks compare UUID, modification time, fields and attachments in any order. A missing
  Title, UserName, Password, URL or Notes counts as empty for both version and combination checks. Individual value checks still require a field. KeePassXC can
  fill these in on save.
- A source containing every result version or two sources naming the same file can mean the check
  is empty. A source naming MERGED itself stops the check. Files cannot establish which merges ran.

`lost` holds the opened files together in memory. It clears its own password, key, content and
field buffers on normal exit. Other copies can remain in memory or swap.

## Long paths

Each path repeats its group names. A 94 KB file could make `list` print 13 GB.
The program counts bytes after escaping, including a slash after each
group name, and counts each group prefix and each current entry path.
The outermost name is absent. A hidden group name or a hidden or repeated title counts as its
printed label. The 64 MiB limit applies to these paths together. It does
not limit numbers, field contents or the size of a `lost` report.

Above the limit, `list`, `find`, `add` and selection by text stop with status 2.
Run `list --numbers FILE` and then `show FILE --number N`. You can use a
number alone for `edit` and `remove` too. Check the entry first and list
again after any change. Adding a title or path to the number still asks
the program to check both. `lost` uses entry numbers even on short paths.
If paths exceed 64 MiB, check the group in KeePassXC before editing by number.

Save messages can be repeated on standard error. For a path over 32 MiB,
`edit` and `remove` report the number instead and `add` refuses such a new path.
These are program tests (`program.py`, `long_paths` and `numbered_history`).

## Time for an AES key

Choose Argon2 in KeePassXC. With AES as the key derivation, each round
encrypts two blocks again. A change derives the key three times, to open the
file, to seal the change and to check the new file before replacing the old one.

Median elapsed seconds including startup on a shared AMD EPYC 9655P
running Linux. We ran five sets of commands, reversing the order each time.
KeePassXC CLI 2.7.6 imported 25 entries from XML with `-p -t 100` and chose
6,250,000 AES rounds. Each edit renamed one entry in a fresh copy.
Both kdbx programs reopened the KeePassXC edits and KeePassXC reopened
theirs. All kept the same round count.

| Command | 0.6.0 | 0.6.1 | KeePassXC CLI 2.7.6 |
|---|---:|---:|---:|
| List | 2.49 | 0.62 | 0.14 |
| Edit | 6.96 | 1.71 | 0.22 |
| `lost FILE` | 2.17 | 0.59 | No equivalent tested |

KeePassXC is still faster with this AES setting. The difference depends
on the number of rounds, the machine and its load. In a separate test with
Argon2d (64 KiB, two passes, two lanes) and 4,000 extra fields on one entry, changing its title
took 0.08 seconds in 0.6.1 and 1.84 seconds in 0.6.0.

The proved build uses [AVX2 instructions](../sealing/aes/specs/Permute.antt)
for both blocks together. The shuffles select bytes in registers. Branches and
memory addresses in this loop depend only on public counts and buffer locations.
The [proof](../sealing/aes/proofs/Machine.antt) checks the result against
[repeated AES-256](../sealing/aes/specs/Repeated.antt). It gives no timing guarantee.
An unproved build runs the four-block reference. Rattle gives no verdict to
a program combining an `asm fn` with a signal handler. The CLI has no such handler.

To compare the proved code with FIPS 197, the AESAVS Monte Carlo procedure
and 10,000 random cases, use the packages in `tests/requirements.txt` and run

```sh
bazel build //sealing/aes/tests:pairs
python3 sealing/aes/tests/repeated.py "$PWD/bazel-bin/sealing/aes/tests/pairs"
```

## How much memory

Peak resident memory in **KiB** on Linux x86-64 with the 0.5.0 program.
Each entry has three earlier versions. Where there is a binary it is one
50 MiB attachment, either zeros or random bytes. Decrypted bytes count
the inner header, attachments and XML once. Each command starts over.
A change includes opening the saved file again and checking it before
replacing the original.

| Entries | Binary | Decrypted bytes | list | show | find | edit | add | remove |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1000 | none | 3,365,279 | 8,864 | 6,912 | 6,872 | 12,628 | 12,496 | 11,660 |
| 1000 | zeros | 55,794,293 | 60,260 | 58,368 | 58,300 | 115,016 | 114,584 | 113,444 |
| 1000 | random | 55,794,293 | 158,676 | 158,764 | 158,676 | 268,940 | 268,580 | 266,956 |
| 5000 | none | 16,849,279 | 33,172 | 33,240 | 33,172 | 50,332 | 49,236 | 54,216 |
| 5000 | zeros | 69,278,293 | 84,320 | 84,324 | 84,320 | 146,128 | 146,004 | 144,020 |
| 5000 | random | 69,278,293 | 172,700 | 172,696 | 172,700 | 298,020 | 297,892 | 295,972 |
| 20000 | none | 67,454,283 | 115,160 | 115,232 | 115,164 | 185,864 | 185,800 | 184,544 |
| 20000 | zeros | 119,883,297 | 166,312 | 166,380 | 166,312 | 249,756 | 249,224 | 247,892 |
| 20000 | random | 119,883,297 | 224,212 | 224,212 | 224,212 | 400,712 | 400,936 | 398,632 |

These are the highest measurements from successful calls, including
the limit tests. Run [tests/memory.py](../tests/memory.py) with the
absolute program path. Use `--compare OLD_PROGRAM` for three paired
trials and `--limits` separately for the address space tests.
Use `--check` to flag a peak over four times the
decrypted size. These measurements use gzip, ChaCha20 and a small
Argon2d setting of 64 KiB and two passes. **Check the cost of your key
separately.** The usual limits allow up to 1 GiB for Argon2.

Six saves went over four times the decrypted size. All six had a
50 MiB random attachment and 1,000 or 5,000 entries.
Copying a large entry into history can almost double the XML.
With one entry and a 3 MiB protected password, listing took
14,044 KiB. Editing just its title took 42,560 KiB for 4,195,061
decrypted bytes.

A virtual limit must also cover reserved space. This build reserves
256 MiB before opening a file. With `ulimit -v 266240` all 54 calls
failed. Adding four times the decrypted size to 256 MiB let 30 of
54 calls finish. Another 32 MiB let 48 finish. The six remaining
saves passed at 3,735,552 KiB. The original bytes survived every
failure in these trials. A process that runs out can die by signal
without a message. Check the file and backup before trying again.

A save keeps the original bytes in memory and writes the new file
beside the old one. Allow room on disk for the whole new file.
Each successful change leaves the previous file as a full backup.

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
- **Safety from a program with the user's rights that is meant to harm**, or from one with more rights. Even after `lost` clears its own buffers, other copies can remain in memory or swap.
- **Constant time or complete erasure.** Argon2d uses password-dependent addresses throughout. Argon2id does so from halfway through the first pass.
  In the listed `list` runs with Rattle 3237c14 on x86-64 with AVX2, the test reported no unlisted dependence before authentication.
  See `tests/secret_time.txt` for exceptions. Parsing authenticated content depends on its bytes. The two sample XML and hexadecimal key inputs
  do not cover all files. Recognition of raw 32-byte files can depend on their contents. Passwords and keys may remain in memory or swap.
  The proof of `is_same` covers the equality result. It does not count instructions or memory reads.
- **That a program on top of the library leaves no core file.** Only the program can switch them off: `prctl_set_dumpable(4, 0)` before it asks for a password.
- **Other attributes than the access list of Linux** after a save. Set them again.
- **That an entry in the bin or an expired one is marked.** Another group can have the name of the bin. For both use KeePassXC.
- **Reading old files.** Version 3.1 and older: save it as KDBX 4 in KeePassXC. A `.kdb` of KeePass 1 is called no KeePass file.
- **Files that need a hardware key.**
- **Any strength of key, or speed.** Over 1 GiB for Argon2 or 100 million rounds of AES is refused. Choose Argon2 in KeePassXC.
  [AES timings](#time-for-an-aes-key) vary with the round count and the machine.
- **Unlimited listing.** See [long paths](#long-paths) for access by number above 64 MiB.
- **A fixed time for an edit.** Many fields, tags, custom items and retained versions no longer
  require repeated searches from the start of the document. The program still reads the whole
  document. It removes adjacent old versions together, but intervening comments
  or other content can force separate passes.
  See `program.py`, `long_entries` and `version_sizes`.
- **That your own program saves safely with the library.** It gives bytes. Write them to a new file, open that again with `is_same_as`, and only then rename.
- **That other programs read a file by the same rules.** The proof of one reading is about the definition in `container/specs`. In the tests KeePassXC and pykeepass read it as we do.
- **That the document is valid XML,** beyond what the readers in the tests take. `xml/specs/Lib.antt` says what it lets pass.
- **That the oldest earlier version goes,** if a program lists the newest first. Over the limit the first of the list goes, as in KeePassXC. The `.bak` has them all.
- **The same earlier versions as KeePassXC 2.7** where a file limits them by bytes: it counts custom data in another way than 2.8.
- **References, one-time codes, expiry, tags, and bringing out attachments.** Use KeePassXC.

## Using another release

The [caller](first-use.md) pins v0.8.2. Within 0.x, public types, error cases
and proof imports may change between minor releases. Rebuild the caller
and its proofs before upgrading. Check any file compatibility promises
separately.
