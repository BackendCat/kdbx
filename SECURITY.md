# Security

## What counts

kdbx reads and writes password files, which may be damaged or made by others. A report is wanted for:

- a file that is shown wrong: a value in another field or entry, an entry left out, a changed file that is opened;
- a save that loses or changes something that was not touched, or that leaves neither the old file nor the new one;
- a random value that is used twice, or a new file whose key costs less than the old one's;
- a file that makes the library panic, or take more than the limits that the README gives;
- a text from a file that changes what the terminal shows of the rest;
- a definition in a `specs/` folder that is not what its standard or KeePass's description of the format says;
- a theorem that is stated so that it is empty, or proved from an axiom, or a build rule that turns proofs off without saying so.

Not a vulnerability, since the README says it: memory that is not wiped, places in memory that depend on the password in Argon2, times
that depend on a file, and a program that runs out of memory. A problem in Rattle's compiler or in AnTT belongs to
[Rattle](https://github.com/anthropics/rattle).

## How to report

Use "Report a vulnerability" on the Security tab of the repository, which is private. Please do not open a public issue before there is a
fix. Say the version, what you called, and what you saw. Never send a real password file, password or key file: make a new file that
shows the fault.

Only the latest version is maintained.
