# Check a merge before discarding any copy

Use `lost` for **one merge**. Give it A and B as they were just before
that merge, then the result. Pause sync, close both editors and keep
the originals outside sync. Choose a **new** path for MERGED to avoid
overwriting a file or following an existing link. Stop if either the
copy or the merge fails.

```sh
cp A MERGED &&
keepassxc-cli merge MERGED B &&
./kdbx.sh lost A B MERGED
```

**In the KeePassXC window, use Save As first.** Open A, save it as
MERGED and only then merge B into MERGED. Autosave can write the
merge back into A before you get to Save As.

**Already merged into A?** Keep that result and B. Look for a backup of A
from before the merge. Try KeePassXC's own backup or file version history. Save it under
a separate name and run `./kdbx.sh lost A-before B A`. Without that older
copy you cannot check what A lost. `lost A B A` gives 2, even through a
link. Copying A now only duplicates the result. Identical bytes in a
separate file prompt a warning even if the merge made no changes.

Saving again changes the encrypted bytes. So you also get a warning
if one source already holds every entry version in MERGED. That can
mean autosave replaced the original, or the merge added nothing new.
This check includes current entries and history. It uses the entry UUID,
modification time, all field names and values, and attachment names
and bytes. It ignores their order and protection flags. A version can
match even if one copy has it only in history. An empty result also
triggers the warning. Editing MERGED can hide the sign. Run the check
before editing it. There is no way to reconstruct a missing original
from this warning.

Supply the file passwords in order, even if all three are the same.
Copy 1 is A and copy 2 is B. MERGED normally still uses A's password.
The wrapper hides typing. Give the file passwords, never the login
passwords stored inside.

## Read the result

**Status 1 is usual after a password change.** If you changed one
password in A and another in B, the summary may start with
`2 current, 0 went back, 0 unclear, 2 probably replaced.`
Use `--all` to verify that both new passwords are current.

Now suppose A changed two passwords and B only changed notes on the
second entry. A later save of those notes can win the merge. With one
history slot the new password might be gone from MERGED altogether.

```text
Copy 1, entry 2, password at field 5: went back (this copy is probably right), missing from MERGED and its history (merged entry 2)
Keep the copies. Use list on each file. Recover into a separate copy of MERGED if needed.
2 current, 1 went back, 0 unclear, 1 probably replaced. Of those needing a check, 1 missing, 0 only in history. After a second merge, compare with the files from before the first one.
```

- **Went back** comes first. MERGED has a value from this source's
  history. Check the likely newer one in the named source, here A,
  entry 2. With more slots it may also be in MERGED history.
- **Both changed or order unknown** means check both copies. The evidence
  may conflict or be missing. If the entry is gone, check whether the
  deletion was intentional. A deletion record cannot recover its contents.
- **Probably replaced** means another original has the result now and
  remembers the old version. Use `--all` to see which copy. If you made
  that change, leave the old password alone. It counts as probably
  replaced even when MERGED pruned it.

**Keep the files from before the first merge.**
A previous merge can put a lost password in the winning copy's history.
A later comparison can then call it probably replaced. History alone
cannot tell a merge from an intentional change. Check each merge
separately with its own inputs. Also compare the last result with all
the original files.
Verify the intended values before discarding any copy.

`--all` also shows each current match. The totals for missing and
history count only values that went back or remain unclear. Numbers
count occurrences across sources. `(empty)` marks an empty source value.
`list A` and `list MERGED` show the entry numbers for those snapshots.
All numbers start at 1. Fields count all String elements in document
order. Attachments count Binary elements separately. Numbers can change
on every save. `lost` prints no paths, titles, names or contents. `list`
can show titles and paths.

| Status | Meaning |
| --- | --- |
| 0 | All checked values are current and no bin move, repeated source or possible overwrite was flagged. An empty check says so. |
| 1 | A value was probably replaced, an unresolved value is only in history, an entry moved into a bin, two source paths name the same file, or one source holds every version in MERGED. |
| 5 | An unresolved value is missing from MERGED and its history. This takes priority over 1. |
| 2 | Same file as MERGED, bad arguments, unreadable data, ambiguous identity or an input or output failure. Discard partial output. |
| 3 | A file did not open with the supplied credentials. |

Check the exit status even if some output appeared. Treat interruptions
or unexpected statuses as incomplete. A large check can take minutes.

## Recover a password

Keep the originals and MERGED intact. Copy MERGED to a new file named
WORK. If the winning entry is dated in the future, use
[KeePassXC on WORK](guarantees.md#two-computers) to reset its clock.
Otherwise check the number with `./kdbx.sh list WORK`. For the example
above, if entry 2 needs A's password, use

```sh
./kdbx.sh edit --password WORK --number 2
./kdbx.sh lost --all A B WORK
```

At a private terminal enter WORK's file password, then type the desired
entry password twice. Read it from the source or history in a trusted
editor. An existing secure input stream can also supply exactly two lines,
the file password and the desired password ending in LF. Do not create a
plaintext file or pipe formatted display output into the editor. Empty or
multiline passwords need another editor.

Reopen WORK. Check that the desired value is current and that the other
changes you need survived. Compare WORK with the same two originals.
The old password may now count as probably replaced. That still gives 1.
If the histories are inconclusive, you may see 1 for the displaced password in history, or 5 if it was pruned. You are
done when every remaining line is accounted for and you have verified
the values you want. Do not put the old password back to clear a warning.
For a missing entry, changed UUID, custom field or attachment, use a
KeePass editor on WORK and verify the result there.

## What counts

- Each current Password field, each other protected string and every
  attachment in each source counts, including entries on just one device.
  Earlier versions provide evidence. Their survival is outside the check.
- A match needs the same entry UUID, kind, exact name and bytes after
  opening. A history version belongs to its enclosing entry even if its
  UUID differs. A change of title, location or protection need not break
  a match. A current match wins over history. A renamed field, an
  unattached binary or a duplicate entry with a new UUID cannot substitute
  for the original. Binary references use each file's own pool.
- For a probable replacement, follow the unchanged value back through consecutive
  source versions, past edits such as a notes change. The oldest version
  in this run must match a version in the winning source's history by
  value and modification second. The result must be absent from the
  first source's history. If both histories point to a change in opposite
  directions, check both. Missing evidence, unreadable dates, dates out
  of order or different values in the same second can rule out a
  replacement. Independently saving the same bytes in the same second
  can still look like a shared version.
- A move into any source's recycle bin, MERGED's bin or their subgroups
  gets a warning. A value there can still be current. `--all` also shows
  entries already in the bin. Check before emptying any bin.
- The report counts skipped unprotected custom fields if present.
  Ordinary unprotected fields other than Password are outside the check.
  The command does not follow references such as `{REF:...}`, verify
  clocks or test which password works. Even accurate clocks can lose
  data in a [merge](guarantees.md#two-computers). A concurrent save can
  invalidate the comparison.

## More files and scripts

You can give more sources before MERGED. Each file option applies to the
next file. Here B uses only a key file and MERGED needs both credentials.

```sh
./kdbx.sh lost --all A --no-password --key-file KEY_B B --key-file KEY_M MERGED
```

Feed one password line per prompt in argument order on standard input.
Use LF or CRLF. The last password may end at EOF. After the last password
the program waits for EOF and refuses even one extra byte with status 2.
With only key files it leaves input alone. A stray line can still replace
a missing one. Keep secrets out of arguments and logs. Prefix paths
starting with a dash with `./`. A double dash ends option processing.

## Scope of the checks

The [specification](../specs/Survival.antt) and [proof](../proofs/Survival.antt)
cover current, history and missing matches and coverage of the supplied
inventories. The CLI checks current UUIDs and assigns parent UUIDs before
comparison. [Tests](../tests/survival.py) exercise these steps, the
interpretation of changes, credentials, metadata, output and real merges.
The command writes no files. It holds the opened copies in memory together
and clears owned password, key, content and field buffers on normal drop.
The library and input routines can leave other copies in memory. See the
[limits of the guarantees](guarantees.md).
