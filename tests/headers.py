"""The header of a file: what stays when it is written again, and what is drawn anew."""

import struct

SEED, IV, DERIVATION = 4, 7, 11


def header_fields(file):
    """The fields of the header in their order, and what is behind them."""
    fields, place = [], 12
    while True:
        number, size = struct.unpack_from("<BI", file, place)
        fields.append((number, file[place + 5:place + 5 + size]))
        place += 5 + size
        if number == 0:
            return fields


def without_salt(derivation):
    start = derivation.index(b"\1\0\0\0S") + 5
    (size,) = struct.unpack_from("<I", derivation, start)
    return derivation[:start + 4] + derivation[start + 4 + size:], derivation[start + 4:start + 4 + size]


def random_parts(file):
    """The seed, the initialization vector and the salt."""
    fields = dict(header_fields(file))
    return fields[SEED], fields[IV], without_salt(fields[DERIVATION])[1]


def kept_parts(file):
    """The start of the file and all fields of the header, with only the lengths of what is drawn at random."""
    kept = [file[:12]]
    for number, value in header_fields(file):
        if number in (SEED, IV):
            value = len(value)
        if number == DERIVATION:
            value = without_salt(value)[0]
        kept.append((number, value))
    return kept
