# Did a merge lose a password?

## Before merging

- Keep dated copies outside sync and try opening one with the password and any key file you would need on a replacement device.
- After changing a password or adding a code, reopen the saved file and check that entry on the other device before editing there.
- If anything is missing, pause sync, preserve every copy including conflicts and older versions, and recover into a new file.

Pause sync and close the editors on every device. Leave both files in place.
If you already merged, [look for the originals](#already-merged).

For two password-only files, start in the extracted program folder **outside
sync**. Check that there is space for several copies. You also need
`keepassxc-cli`. In this example both files are in the Sync folder under
your home folder. Edit the first two paths to match yours. Keep the quotes.
These examples assume names without single quotes. Use different files.
The second is the conflict copy. Type the block in a
private terminal. Give the passwords at the prompts, even if they are equal.
First give the normal file's password and the conflict copy's. Then give
those two again and the password of the result (usually the first).

<!-- conflict -->
```sh
(
a="$HOME"/'Sync/My Vault.kdbx'
b="$HOME"/'Sync/My Vault.sync-conflict-20261226-150000-PHONE.kdbx'
mkdir -m 700 result &&
test ! "$a" -ef "$b" &&
cp "$a" result/A && cmp "$a" result/A &&
cp "$b" result/B && cmp "$b" result/B &&
cp result/A result/MERGED && cmp result/A result/MERGED &&
keepassxc-cli merge result/MERGED result/B &&
{
  status=0
  ./kdbx.sh lost result/A result/B result/MERGED || status=$?
  printf 'lost status %s\n' "$status"
  exit "$status"
}
)
```

Stop if there is no `lost status` line. Check the two paths and any
errors. If `result` exists, keep it and use a fresh folder name throughout.
A successful merge message alone tells you nothing about lost values.
Check before editing. Below, A means `result/A` (copy 1), B means `result/B`
(copy 2) and MERGED means `result/MERGED`. Keep all three outside sync.
In a script give each command its own input. KeePassXC can read the
passwords meant for `lost` from a shared pipe.

With key files, [copy both originals and keep the keys](guarantees.md#before-the-next-sync).
See `./kdbx.sh lost --help` for file options. If using KeePassXC, open the
copy A and **Save As MERGED before merging B**. Use a fresh name.
Autosave can otherwise overwrite A. Check with
`./kdbx.sh lost result/A result/B result/MERGED` using the right file
options before each path. If merging in stages, check each stage with
its own inputs before continuing. For one merge with several originals,
put all the originals before MERGED.

## Read the result

**5 - Check now. Keep every copy.** Entry numbers can differ between files.
For entry 2 in copy 1, run `./kdbx.sh show result/A --number 2`. Use the number
reported for each unchanged file. Inspect the entries and their histories
in a trusted editor.

- **Current combination missing** means no single version in MERGED has
  all the fields and attachments of the original entry together. A
  password may survive in one version and its recovery code in another.
  Take both from the same original version if you need that pair.
- **Missing** means MERGED has the value neither in the entry nor in its
  history. Only your copies still have it.
- If an **entry or group also has a deletion record**, keep a separate
  copy before syncing again. Check which copy should keep it. The record
  alone cannot tell whether another program will delete it.
- If an **attachment is empty**, check all attachments with that name
  in the indicated earlier version. If one was already empty, the name
  alone cannot tell you whether anything changed.
- If a **password or one-time code secret is now empty or absent**,
  check the earlier version before clearing history. You may have cleared
  it on purpose or moved the secret to a different field.

Each of the last three warnings gives 1 if every original already shows
the same deletion conflict or the same warning for that entry and name, and 5 otherwise.
Group numbers count from 1 in file order, including the root.

- **Went back** means MERGED uses a value the named copy remembers
  as old. The newer one is out of use.
- **An older edit won** means both copies changed the value, and by the
  dates in the files the later change is the one that lost.
- An old value may have returned after a different one. Check whether
  you restored it on purpose. A version no source has can mean you
  edited MERGED or supplied the wrong originals.
- If every copy already showed that return, this merge did not cause it.
  That gives 1. After a repair on all devices it stays until the
  history is cut. **If you never checked it, check it now**: an
  earlier merge can have lost the newer value.

**1 - Look when you have a minute. Keep the copies until then.**
Every current combination in your copies is still in MERGED or its history.

- **The later edit won** or **the files cannot tell which edit is newer**:
  two devices may have changed the same value. One is current, the other
  is in history. Dates come from the clocks of the devices. Check that the
  current one is right.
- A date that **cannot be right** is later than now, or than the time
  the file was saved. A clock was wrong, so the older edit may have won.
- An entry **moved to the recycle bin**: look there before emptying it.
- A value or combination from an **earlier version** is missing.
  The original may hold the only copy of a password and the code that went with it.

To find earlier version 1 of entry 2 in copy 1, run
`./kdbx.sh show --history result/A --number 2`. Use a trusted editor to
recover it. A history limit can account for a missing version.

If the check may be empty, verify the originals. Two paths may lead
to the same file, or one copy may already contain the whole result.

**0 - Read the passwords it names, if any.**
All checked current fields and attachments are current in MERGED or
still in its history, and the dates suggest a later edit where one was
replaced. Each replaced password has a line. **If a password named here
is the one you use now, take it back from history**: an earlier merge,
or a clock that is some minutes wrong, can look like a later edit.
`./kdbx.sh show --history result/MERGED --number 1` shows the versions
of merged entry 1. Other protected fields are named too. The rest is
counted, and `--all` shows each with the date in UTC.
This includes notes, user names, addresses, titles and custom fields.
Every combination in the originals, including history, survives.

**What counts as one combination?** Take all the fields and attachments
of one entry at one time. Match each name with its value or file bytes.
The same entry UUID in MERGED must have exactly those pairs together,
either now or in one earlier version. Repeated pairs count. Order, group,
modification time and protection can differ. A missing Title, UserName,
Password, URL or Notes counts as an empty field because KeePassXC can
add it on save. A missing custom field differs from an empty one.
The separate check for individual values still requires each field,
even a standard field with an empty value.

For each copy and entry, `lost` reports a missing combination once,
preferring the current version, then the first occurrence in file order.
The totals count individual values. A separate check for versions in
MERGED that no original has also compares modification times.

The check does not follow references
or test whether a login works. It does not compare Auto-Type settings
or CustomData. Check those separately if you rely on them.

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
With only one file, run `./kdbx.sh lost FILE`. It returns 5 for a return
to an older value or any of the three warnings above, otherwise 0.
Only the last saved history entry is compared for newly empty values.
Short or pruned history can hide a loss.

## Recover into a separate copy

Make a fresh working copy. In the example, WORK means `repair/WORK`.
If the warning names merged entry 1, check it as follows. Use the
**merged** entry number for your case. Check the title and user name.

<!-- work -->
```sh
mkdir -m 700 repair &&
cp result/MERGED repair/WORK && cmp result/MERGED repair/WORK &&
./kdbx.sh show repair/WORK --number 1
```

Stop on any error. Use KeePassXC on WORK to restore the needed values
from the originals or history. Preserve other changes too. If the
entry is dated in the future, see [clock recovery](guarantees.md#two-computers).

If paths exceed 64 MiB, check the group in KeePassXC before editing by number.
For just a password, once you know entry 1 on WORK is the right one,
run `./kdbx.sh edit --password repair/WORK --number 1` at a private
terminal. Give WORK's file password, then the desired password twice.
Use another editor for an empty or multiline password, a missing entry
or entries you cannot tell apart.

Reopen WORK and verify each change. A comparison with the originals
can now give 5 because your repair made a new version. Later checks
still name a deliberate return to an old value, with 1 once every
device has it. Do not undo a verified repair just to clear a warning.

**Put the verified WORK on every device before anybody edits.**
Replace the working copies without merging again. Otherwise another
edit on a stale device can bring the old password back.
Keep the originals outside sync until you have verified every device.
