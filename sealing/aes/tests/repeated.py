"""Run with the path of the proved //sealing/aes/tests:pairs and the packages of tests/requirements.txt."""

import random
import subprocess
import sys
import tempfile
from pathlib import Path

from Cryptodome.Cipher import AES


def main(program):
    with tempfile.TemporaryDirectory() as folder:
        source = Path(folder) / "pairs"
        output = Path(folder) / "answers"
        expected = []
        with source.open("wb") as stream:
            for key, blocks, count, answer in cases():
                stream.write(key + blocks + count.to_bytes(8, "little"))
                expected.append(answer)

        subprocess.run([program, source, output], check=True, timeout=120)
        actual = output.read_bytes()
        if len(actual) != 32 * len(expected):
            raise ValueError(f"expected {32 * len(expected)} bytes, got {len(actual)}")
        for index, answer in enumerate(expected):
            pair = actual[32 * index:32 * (index + 1)]
            if pair != answer:
                raise ValueError(f"pair {index}: expected {answer.hex()}, got {pair.hex()}")
        print(f"{len(expected)} pairs matched")


def cases():
    # FIPS 197 (2001), appendix C.3. Put the known block on each side.
    key = bytes(range(32))
    block = bytes.fromhex("00112233445566778899aabbccddeeff")
    cipher = bytes.fromhex("8ea2b7ca516745bfeafc49904b496089")
    other = AES.new(key, AES.MODE_ECB).encrypt(bytes(16))
    yield key, block + bytes(16), 1, cipher + other
    yield key, bytes(16) + block, 1, other + cipher

    # AESAVS 6.4.1. Starting one lane a step ahead gives both final blocks for the next key.
    for _ in range(100):
        encrypt = AES.new(key, AES.MODE_ECB).encrypt
        pair = block + encrypt(block)
        answer = pair
        for _ in range(999):
            answer = encrypt(answer)
        yield key, pair, 999, answer
        key = bytes(a ^ b for a, b in zip(key, answer, strict=True))
        block = answer[16:]

    random_source = random.Random(197)
    for index in range(10_000):
        key = random_source.randbytes(32)
        pair = random_source.randbytes(32)
        count = index if index < 2 else random_source.randrange(256)
        encrypt = AES.new(key, AES.MODE_ECB).encrypt
        answer = pair
        for _ in range(count):
            answer = encrypt(answer)
        yield key, pair, count, answer


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve())
