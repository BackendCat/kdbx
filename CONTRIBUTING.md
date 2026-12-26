# Contributing

## Before a change

- Open an issue first for a change of a promise: a clause in a `src/` folder, or a definition in a `specs/` folder. A weaker clause, or a
  precondition, breaks callers' proofs. A stronger clause breaks none.
- What real KeePass programs write is read right. Anything else is refused by a name, never shown wrong and never silently empty.
- The README's list of what is proved is the list. Do not add a sentence that no clause or test backs.
- A new feature gets rows in [docs/guarantees.md](docs/guarantees.md), and is held against each row that is there. A row gets weaker only with a line in the
  changelog.

## Setting up

You need x86-64 Linux with AVX2, [Bazelisk](https://bazel.build/install/bazelisk) as `bazel`, a C compiler, and Python 3.14. Rattle has to be
in `.cache/upstream`, at commit `3237c1496bb7566637d2bacf51c67d8c984d4e56` and with its compiler in `rattle/build/rattle`.
[rattle-prebuilt](https://github.com/BackendCat/rattle-prebuilt#on-your-computer) says how to unpack one that is already built.

## Checks

```sh
bazel build //...                 # with all proofs. The first time: minutes, up to 14 GiB of memory
tests/refused/code.sh             # plants bugs, which the proved build has to refuse
python3 tests/readme.py           # the README shows its example as the file has it
```

`tests/secret_time.txt` lists where the machine code may depend on a secret, and why. A script of [passhash](https://github.com/BackendCat/passhash) checks it, with
`valgrind`, `gdb` and `objdump`: `python3 PASSHASH/tests/secret_time.py tests/secret_time.txt bazel-bin/programs/kdbx_cli/kdbx_cli`.

The tests run a build without proofs. They need Rattle's library, compiled once, and the sources of passhash:

```sh
(cd .cache/upstream/rattle && bazel build --output_groups=code //library/{core,os,access,heap,global,alloc,std})
git clone --branch v1.0.0 https://github.com/BackendCat/passhash.git .cache/passhash
python3 -m venv .scratch/python
. .scratch/python/bin/activate
python3 -m pip install --require-hashes -r tests/requirements.txt
tests/run.sh
```

- `tests/expected.py` has small documents and the records that have to be read from them, written by hand.
- `tests/program.py` runs the terminal program: outputs, statuses, and what the system knows of it.
- `tests/writing.py` saves files of every kind, and `tests/edits.py` edits them. Both compare whole trees: with the old one, and with the
  same edit made on the old one by hand.
- `tests/saving.py` is about a save of the program: killed before each system call, each call failing, a full disk, others at the file,
  and who may read the files. It traces the program, so `kernel.yama.ptrace_scope` has to be 0 or 1.
- `tests/whole.py` compares whole files after the program changed them: tree, header, attachments, and what has to be random. With
  `keepassxc-cli` it also changes files that KeePassXC wrote, and lets it merge copies.
- `tests/revisions.py` merges copies with `keepassxc-cli` and looks at what is left, and checks how the program waits for a time just ahead.
- Run `python3 tests/survival.py "$PWD/bazel-bin/programs/kdbx_cli/kdbx_cli" --rounds 25` separately with KeePassXC 2.8.0.
  It checks `lost` against the originals and the result of each merge.
- Run `python3 tests/histories.py "$PWD/bazel-bin/programs/kdbx_cli/kdbx_cli" "$(command -v keepassxc-cli)"`
  to check 20 histories against a direct search. Add `--rounds 20000 --jobs 4` for a longer run.
  Replay a reported seed with `--start N --rounds 1`.
- `tests/year.py` replays a year of changes and conflict copies. `tests/run.sh` leaves it out, as it takes some minutes.
- `tests/compare.py` compares with pykeepass, and with files that KeePassXC saves if `keepassxc-cli` is there. `tests/run.sh FOLDER` adds
  the test files of the [keepass](https://github.com/sseemayer/keepass-rs) crate, `tests/resources` in its repository.

Each says how many checks it ran, and names what it skipped. Never put a real password file into a test or an issue.

## A release

Set the version in `MODULE.bazel` and the constant `VERSION` in `programs/kdbx_cli/src/main.rs`.
A tag `vVERSION` starts [release.yml](.github/workflows/release.yml). It proves, builds and tests as
for each push, packs the program with `tools/release.sh`, signs where the archive comes from and leaves a draft. A person publishes that.
Started by hand on a branch, it signs nothing.

## Rules

- A new function gets its `requires` and `ensures`. Everything that makes no system call is `#[total]`: no `partial`, no `unproved`.
- A proof has no hole (`?`) and no `axiom`.
- A new planted bug is a patch in `tests/refused/code/PACKAGE/`, with a text that the refusal has to say.
- A definition follows its standard, and names the section. Code that is ported names its source, which has to be under MIT or Apache-2.0.
- Comments say why, not what. Text in code and documents is plain ASCII, except for AnTT's own symbols and real output.
- One change in one commit, with a one-line message that says what it does.
