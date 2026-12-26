# Inventory a vault without printing secrets

This caller uses the public kdbx tag `v0.6.0`. The password is bytes in Some. None means there is no key file. Pass the opened content through read_content before building the document. History is excluded, but entries in the recycle bin can count. Treat errors as an unknown inventory. The example opens the public demo, then refuses a cut file.

Start in an empty directory on x86-64 Linux with AVX2. Use Bash, Git, GCC, Python 3, curl,
GNU tar, zstd, sha256sum and Bazelisk installed as `bazel`. The compiler
archive is the unofficial Rattle build used in CI. The root module supplies
all overrides, including those needed by dependencies.

```bash
set -euo pipefail
mkdir -p .cache/upstream src proofs
curl -fsSL https://github.com/BackendCat/rattle-prebuilt/releases/download/rattle-3237c1496/rattle-3237c1496-linux-x86_64.tar.zst -o .cache/compiler.tar.zst
echo 'b731d6d0c3fdf9127c165cf757b36b632e22212b0be28afb4628922cb0bb698f  .cache/compiler.tar.zst' | sha256sum -c -
tar --zstd -xf .cache/compiler.tar.zst -C .cache/upstream
echo .cache > .bazelignore
cat > .bazelversion <<'END'
9.3.1
END
cat > .bazelrc <<'END'
build --incompatible_strict_action_env
build --sandbox_default_allow_network=false
build --keep_going
# This takes your options for Rattle's folder.
try-import %workspace%/.cache/upstream/rattle/user.bazelrc
END
cat > MODULE.bazel <<'END'
module(name = "usekdbx")
bazel_dep(name = "kdbx")
git_override(
    module_name = "kdbx",
    remote = "https://github.com/BackendCat/kdbx.git",
    tag = "v0.6.0",
)

bazel_dep(name = "passhash")
git_override(
    module_name = "passhash",
    remote = "https://github.com/BackendCat/passhash.git",
    tag = "v0.1.0",
)

bazel_dep(name = "rattle")
local_path_override(
    module_name = "rattle",
    path = ".cache/upstream/rattle",
)
END
cat > BUILD.bazel <<'END'
load("@rattle//bazel:rules.bzl", "rattle_binary")

rattle_binary(
    name = "check",
    deps = ["@kdbx//:kdbx", "@rattle//library/std"],
)
END
cat > src/main.rt <<'END'
#![targets("x86_64-linux")]

use kdbx::{open, Secret, Limits, Document, read_content, Error};

fn has_current(file: &[u8], password: &[u8]) -> Result<bool, Error> {
    let secret = Secret { password: Some(password), key_file: None };
    let opened = open(file, &secret, &Limits::USUAL)?;
    let content = read_content(&opened.content)?;
    let document = Document::from_content(&content)?;
    Ok(document.view()?.entries.iter().any(|e| e.version_of.is_none()))
}

#[unconfined]
fn main() -> u8 {
    let Ok(data) = std::fs::read("example.kdbx") else { return 2; };
    if !matches!(has_current(&data, b"demo-only"), Ok(true)) { return 3; }
    if has_current(b"cut", b"demo").is_ok() { return 1; }
    println!("cannot inventory this file");
    0
}
END
cat > proofs/Lib.antt <<'END'
from RattleGenerated.Prelude use ThisTarget
mod proofs ⦃this_target : ThisTarget⦄ where
pub from Rattle.core.specs.Lemmas.Auto use auto as default_tactic
END
curl -fsSL https://raw.githubusercontent.com/BackendCat/kdbx/v0.6.0/examples/example.kdbx -o example.kdbx
bazel build //:check
"$PWD/bazel-bin/check"
```

Expect `cannot inventory this file` and exit status 0. A nonzero exit means a check or
setup step failed.
