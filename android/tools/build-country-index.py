#!/usr/bin/env python3
"""Pack a DB-IP country CSV (plain or gzip) into Radon's offline lookup table."""
import argparse
import csv
import gzip
import ipaddress
from pathlib import Path
import struct


def country_code(value):
    if len(value) != 2 or any(letter < "A" or letter > "Z" for letter in value) or value == "ZZ":
        return 0
    return 1 + (ord(value[0]) - 65) * 26 + ord(value[1]) - 65


def pack(rows):
    grouped = {4: [], 6: []}
    for start, end, country in rows:
        first, last = ipaddress.ip_address(start), ipaddress.ip_address(end)
        if first.version != last.version or int(first) > int(last):
            raise ValueError("Invalid DB-IP range")
        grouped[first.version].append((int(first), int(last), country_code(country)))
    blocks = []
    counts = []
    for family, width in ((4, 4), (6, 16)):
        block = bytearray()
        previous_end, current_code = -1, 0
        for start, end, code in sorted(grouped[family]):
            if start <= previous_end:
                raise ValueError("Overlapping DB-IP ranges")
            if start > previous_end + 1 and current_code:
                block.extend((previous_end + 1).to_bytes(width, "big") + b"\0\0")
                current_code = 0
            if code != current_code:
                block.extend(start.to_bytes(width, "big") + struct.pack(">H", code))
                current_code = code
            previous_end = end
        if current_code and previous_end < (1 << (width * 8)) - 1:
            block.extend((previous_end + 1).to_bytes(width, "big") + b"\0\0")
        blocks.append(block)
        counts.append(len(block) // (width + 2))
    return struct.pack(">II", *counts) + b"".join(blocks)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    opener = gzip.open if args.source.suffix == ".gz" else open
    with opener(args.source, "rt", encoding="utf-8", newline="") as source:
        args.output.write_bytes(pack(csv.reader(source)))
