#!/bin/bash
# Prints the licences of all code by others that the built program contains.
# Usage: tools/licenses.sh PASSHASH, where PASSHASH is the folder of that library.
# Rattle's library is linked into each program. Not every part of it is in this one, but all its licences are given, since
# that is simpler to keep true than a choice.
set -euo pipefail
shopt -s nullglob

cd "$(dirname "$0")/.."
passhash=$1
upstream=.cache/upstream

echo "The program is under the MIT license, in the file LICENSE beside this one."
echo "It contains code by others, under the licenses below."

print() {
  printf '\n%s\n%s\n\n' "$(printf '=%.0s' {1..80})" "$1"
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

# The same text often lies in several folders.
declare -A printed
while IFS= read -r -d '' file; do
  hash=$(sha256sum < "$file")
  [[ -z ${printed[$hash]:-} ]] || continue
  printed[$hash]=1
  print "Rattle: ${file#"$upstream/"}" "$file"
done < <(find $upstream/rattle/library $upstream/rattle/examples/zlib -type f \( -path '*/third_party/*' -o -path '*/zlib/*' \) ! -name '*.rt' \
  \( -iname '*license' -o -iname 'license*' -o -iname 'copying*' -o -iname 'copyright*' -o -iname 'notice*' \) -print0 | LC_ALL=C sort -z)
