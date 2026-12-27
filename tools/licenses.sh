#!/bin/bash
# Prints the licences of all code by others that the built program contains.
# Usage: tools/licenses.sh PASSHASH, where PASSHASH is the folder of that library.
# Rattle's library is linked into each program. Not every part of it is in this one, but all its licences are given, since
# that is simpler to keep true than a choice.
set -euo pipefail
unset CDPATH

cd "$(dirname "$0")/.."
passhash=$1
upstream=.cache/upstream

echo "The program is under the MIT license, in the file LICENSE beside this one."
echo "It contains code by others, under the licenses below."

# The same text often lies in several folders.
declare -A printed
print() {
  hash=$(sha256sum < "$2")
  printf '\n%s\n%s\n\n' "$(printf '=%.0s' {1..80})" "$1"
  if [[ -n ${printed[$hash]:-} ]]; then
    echo "The same text as for ${printed[$hash]}."
    return
  fi
  printed[$hash]=$1
  cat "$2"
}
print "keepass, https://github.com/sseemayer/keepass-rs, for the order of the work" container/licenses/keepass-MIT
print "RustCrypto, from which the cryptography was ported: sha2" hashing/licenses/sha2-MIT
for crate in aes bearssl cbc chacha20 ctr; do print "$crate" "sealing/licenses/$crate-MIT"; done
print "rattle-tls: the definition of AES" sealing/third_party/rattle-tls/LICENSE
print "rattle-tls: NOTICE" sealing/third_party/rattle-tls/NOTICE
print "passhash" "$passhash/LICENSE"
for crate in argon2 blake2 hmac pbkdf2 salsa20 scrypt sha2; do print "RustCrypto, in passhash: $crate" "$passhash/hashing/licenses/$crate-MIT"; done
print "Rattle, https://github.com/anthropics/rattle" $upstream/LICENSE
print "Rattle: NOTICE" $upstream/NOTICE
print "Rattle: rattle/NOTICE" $upstream/rattle/NOTICE

# Rattle's notice names these projects for files of its library and its zlib too. Their licences lie apart from both.
others=(bumpalo crossbeam fdlibm flume rustix fdeflate image-webp libdeflate miniz_oxide zlib zlib-ng zlib-rs zstd)
folders=("$upstream/rattle/library" "$upstream/rattle/examples/zlib/blocks" "${others[@]/#/$upstream/rattle/third_party/}")
files=$(find "${folders[@]}" -type f -path '*/third_party/*' ! -name '*.rt' \
  \( -iname '*license' -o -iname 'license*' -o -iname 'copying*' -o -iname 'copyright*' -o -iname 'notice*' -o -iname 'unlicense' -o -iname 'authors' \) | LC_ALL=C sort)
while IFS= read -r file; do
  print "Rattle: ${file#"$upstream/"}" "$file"
done <<< "$files"
