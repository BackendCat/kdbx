#!/bin/bash
# Compiles a program and the packages that it uses without proofs, optimized, into `.scratch/unproved/`.
# That is for tests only: in a build without proofs, even safe code can corrupt memory. Nobody's files should meet it.
# Usage: tools/unproved.sh FOLDER
# The compiler's checkout is `.cache/upstream`, where `bazel build --output_groups=code` has built the library.
set -euo pipefail

cd "$(dirname "$0")/.."
upstream=.cache/upstream/rattle
zlib=$upstream/examples/zlib
hashing=.cache/passhash/hashing
library=(core os access heap global alloc std)
# In the order in which they use each other.
crates=(
  $zlib/format $zlib/lemmas $zlib/bytes $zlib/common $zlib/inflate
  $hashing/sha256 $hashing/kdf $hashing/blake2b $hashing/argon2
  sealing/third_party/rattle-tls hashing/sha512 sealing/aes sealing/chacha20 encoding gzip xml container .
)
out=.scratch/unproved
mkdir -p $out

interfaces=()
for crate in "${library[@]}"; do
  interfaces+=("$crate=$upstream/bazel-bin/library/$crate/$crate.rti")
done

folder=$1
program=$(basename "$folder")
source=$(ls "$folder"/src/main.r[st])
below=core,std
roots=()
for crate in "${crates[@]}"; do
  case $crate in
    .) name=kdbx ;;
    */rattle-tls) name=fips197 ;;
    *) name=$(basename "$crate") ;;
  esac
  roots+=("$name=$(ls "$crate"/src/lib.r[st]),$below")
  below+=,$name
done

"${RATTLE_COMPILER:-$upstream/build/rattle}" build --unproved -O3 --whole-program --crate-name "$program" \
  --output "$out/$program" --library-crates "$(IFS=,; echo "${library[*]}")" "${interfaces[@]}" \
  "${roots[@]}" "$program=$source,$below"
