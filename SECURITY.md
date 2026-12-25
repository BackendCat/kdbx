# Security

## What counts

kdbx reads and writes password files, which may be damaged or made by others. A report is wanted for:

- a file that is shown wrong: a value in another field or entry, an entry left out, a changed file that is opened;
- a save that loses or changes something that was not touched, or that leaves neither the old file nor the new one;
- a save that lets somebody read or write the new file, its hidden copy or the `.bak` who could not do so with the old file;
- a random value that is used twice, or a new file whose key costs less than the old one's;
- a file that makes the library panic, or that is taken though it is above a limit that the README gives;
- a file within the limits that takes clearly more memory than [the worst that we measured](docs/guarantees.md#how-much-memory);
- a text from a file that changes what the terminal shows of the rest;
- a definition in a `specs/` folder that is not what its standard or KeePass's description of the format says;
- a theorem that is stated so that it is empty, or proved from an axiom, or a build rule that turns proofs off without saying so.

Not a vulnerability, since [the list of promises](docs/guarantees.md#what-we-do-not-promise) says it: memory that is not wiped, places in memory that depend on the password in Argon2, times
that depend on a file, and a program that runs out of memory: a file by others can take some GB, so set a limit with `ulimit -v`. A problem in Rattle's compiler or in AnTT belongs to
[Rattle](https://github.com/anthropics/rattle).

## How to report

Use "Report a vulnerability" on the Security tab of the repository, which is private. Please do not open a public issue before there is a
fix. Say the version, what you called, and what you saw. Never send a real password file, password or key file: make a new file that
shows the fault.

Only the latest version is maintained.
