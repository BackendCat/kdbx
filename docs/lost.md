# Did a merge lose a password?

## Before merging

Pause sync and close the editors. **[Copy both files outside sync](guarantees.md#before-the-next-sync).**
Keep those copies as A and B. Use a new, unused name for MERGED.
In KeePassXC open A and **Save As MERGED before merging B**.
Autosave can otherwise overwrite A. On the command line, make a new folder
outside sync for the result. Here MERGED means `result/MERGED`.
Type these commands in a terminal. In a script, give each command its own
input. KeePassXC can read the passwords meant for `lost` from a shared pipe.

```sh
mkdir -m 700 result &&
cp A result/MERGED &&
cmp A result/MERGED &&
keepassxc-cli merge result/MERGED B &&
./kdbx.sh lost A B result/MERGED
```

If `result` exists, choose a fresh folder name throughout. Stop if any step
before `lost` fails. Check before editing MERGED.
Give each file's password in order, even if they are the same.
Copy 1 is A, copy 2 is B. MERGED usually has A's password.
For more copies, put all the originals before MERGED.
See `./kdbx.sh lost --help` for key files.

## Read the result

**5 - Check now. Keep every copy.** Entry numbers can differ between files.
For entry 2 in copy 1, run `./kdbx.sh show A --number 2`. Use the number
reported for each unchanged file. Inspect the entries and their histories
in a trusted editor.

- **Went back** means MERGED uses a value the named copy remembers
  as old. Check which value you still need.
- **Check both** means the order is unclear or a value is missing.
  A date in UTC points to the first version in the named copy's
  history or current entry from which the MERGED value stayed the same.
  A previous merge can leave the same history as a deliberate change.
  Even an expected change gives 5. Check deletions and
  the recycle bin before emptying it.
- An old value may have returned after a different one. Check whether
  you restored it on purpose. A version no source has can mean you
  edited MERGED or supplied the wrong originals.
- If every copy already showed that return, this merge did not cause it.
  That gives 1. After a repair on all devices it stays until the
  history is cut. **If you never checked it, check it now**: an
  earlier merge can have lost the newer value.

**1 - Check the originals and any return already in every copy.**
can be the only copy of a password. Keep the original. For example, to
find earlier version 1 of entry 2 in copy 1, run
`./kdbx.sh show --history A --number 2`. Use a trusted editor to
recover it. A history limit can account for a missing version.

If the check may be empty, verify the originals. Two paths may lead
to the same file, or one copy may already contain the whole result.

**0 - No warning found.** With the originals, all checked current
fields and attachments are still current. This includes notes, user
names, addresses, titles and custom fields. Use `--all` to see matches.
Each field and attachment from source history also occurs somewhere
in the result, current or earlier. This checks values, not complete
versions or the number of copies. The check does not follow references
or test whether a login works.

**This covers one merge only.** An earlier merge, even by autosave,
may already have lost a password. With zero or one history slot all
copies can agree on the old password and leave no trace of the new one.
This happened when only one device got the first merge and when
three devices merged in stages. Check each merge with its own originals.

**2, 3 or interrupted** - The check failed. Ignore partial output.
Check file choices and passwords. Status 3 means a file did not unlock.

## Already merged?

Keep the result and find a backup from just before the merge.
If autosave wrote into A, try `./kdbx.sh lost A-before B A`.
With only one file, run `./kdbx.sh lost FILE`. This checks only for
a return to an older value (5 if seen, 0 otherwise). Short or pruned
history can hide it.

## Recover into a separate copy

Copy MERGED to a fresh file named WORK. Use KeePassXC on WORK to
restore the needed values from the originals or history. Preserve
other changes too. If the entry is dated in the future, see
[clock recovery](guarantees.md#two-computers).

For a single password, check the entry on WORK before editing it.
For entry 2, run `./kdbx.sh show WORK --number 2`. If the path is
omitted and you cannot tell entries apart, use KeePassXC on WORK.
To change entry 2, run `./kdbx.sh edit --password WORK --number 2` at a
private terminal. Give WORK's file password, then the desired password
twice. Use another editor for an empty or multiline password.

Reopen WORK and verify each change. A comparison with the originals
can now give 5 because your repair made a new version. Later checks
still name a deliberate return to an old value, with 1 once every
device has it. Do not undo a verified repair just to clear a warning.

**Put the verified WORK on every device before anybody edits.**
Replace the working copies without merging again. Otherwise another
edit on a stale device can bring the old password back.
Keep the originals outside sync until you have verified every device.
