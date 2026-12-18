#!/usr/bin/env python3
"""Decrypt the managed string literals (ldstr operands) of the matched Genshin build.

A method that loads a string literal names it in its metadata usages as a
kind-5 item. The usage initializer at RVA 0x46CBA0 resolves it inline: its
case at 0x46CD04..0x46CDC9 reads the literal's start from a table of u32
offsets, and its helper at 0x46CF70 decrypts the bytes 8 at a time with a key
stream seeded from the literal index. Literal i runs from start(i) to
start(i + 1), and the table ends exactly at the end of global-metadata.dat.

The output is a JSON list of {"index": n, "value": "..."} in index order, the
format of the third-party gi-stringliteral tool, which cannot read this build.
"""

import argparse
import json
import struct
from pathlib import Path

from decode_genshin_strings import BODY_FILE_OFFSET, EXE_SHA256, HEADER_FILE_OFFSET, METADATA_SHA256, sha256


M32 = 0xFFFFFFFF
M64 = (1 << 64) - 1
TABLE_HEADER_OFFSET = 0x6C
TABLE_XOR = 0x262D2C75
DATA_HEADER_OFFSET = 0x1A8
DATA_BIAS = 0xA4FA46AA
KEY_STEP = 0x05AB17106E95EB61
# The string slot array that the initializer fills has one slot per literal.
LITERAL_COUNT = 89_095
ANCHORS = {
    0: "Value",
    1358: "mscorlib",
    2175: "Value cannot be null.",
    89_094: "Incorrect field name [{0}]. Field name must be unique",
}


def s32(value: int) -> int:
    value &= M32
    return value - (1 << 32) if value & 0x80000000 else value


class StringLiterals:
    def __init__(self, header: bytes, metadata: bytes):
        self.metadata = metadata
        self.table = BODY_FILE_OFFSET + (struct.unpack_from("<i", header, TABLE_HEADER_OFFSET)[0] ^ TABLE_XOR)
        self.data = BODY_FILE_OFFSET + s32(struct.unpack_from("<I", header, DATA_HEADER_OFFSET)[0] + DATA_BIAS)
        if not 0 < self.data < self.table or (len(metadata) - self.table) % 4:
            raise ValueError(f"literal table at 0x{self.table:x} and data at 0x{self.data:x} do not fit the metadata")
        self.count = (len(metadata) - self.table) // 4 - 1

    def start(self, index: int) -> int:
        key = (((index * 0xCC5C) & M32) ^ 0x652567AD) * 0x6EFE583B + 0xD8D14A36 & M32
        key = ((key ^ 0x3B89B010) + 0x50B0F8B3) & M32
        return s32(((struct.unpack_from("<I", self.metadata, self.table + 4 * index)[0] + 0xF901383C) & M32) ^ key)

    def decrypt(self, index: int) -> bytes:
        start = self.start(index)
        length = self.start(index + 1) - start
        if start < 0 or length < 0 or self.data + start + length > self.table:
            raise ValueError(f"literal {index} at {start} with {length} bytes is outside the literal data")
        key = (index * 0x4B415C9674C2996A + 0x49DB2A7D3644948E) & M64
        key = ((key ^ 0x7E044FCE1116E027) * 0x1720D202358DECEF) & M64
        key = ((key ^ 0x42EE351C2FDF262E) * 0x5DC7F3AB5E73591E) & M64
        encoded = self.metadata[self.data + start : self.data + start + length]
        decoded = bytearray()
        for offset in range(0, length, 8):
            block = int.from_bytes(encoded[offset : offset + 8].ljust(8, b"\0"), "little")
            decoded += (block ^ key).to_bytes(8, "little")
            key = (key + KEY_STEP) & M64
        return bytes(decoded[:length])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("exe", type=Path)
    parser.add_argument("metadata", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    if sha256(args.exe) != EXE_SHA256 or sha256(args.metadata) != METADATA_SHA256:
        parser.error("inputs do not match the inspected EXE and metadata build")

    with args.exe.open("rb") as exe:
        exe.seek(HEADER_FILE_OFFSET)
        header = exe.read(0x210)
    if len(header) != 0x210 or header[:4] != b"MHY\0":
        raise ValueError("embedded metadata header is missing")
    literals = StringLiterals(header, args.metadata.read_bytes())
    if literals.count != LITERAL_COUNT or literals.start(0) != 0:
        raise ValueError(f"literal table holds {literals.count} literals starting at {literals.start(0)}")
    # A few literals hold bytes that are not UTF-8; they decode with U+FFFD, as gi-stringliteral does.
    values = [literals.decrypt(index).decode("utf-8", "replace") for index in range(literals.count)]
    for index, expected in ANCHORS.items():
        if values[index] != expected:
            raise ValueError(f"literal {index} decoded as {values[index]!r}")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("w", encoding="utf-8") as stream:
        json.dump([{"index": index, "value": value} for index, value in enumerate(values)], stream,
                  ensure_ascii=False, indent=2)
    invalid = sum("\ufffd" in value for value in values)
    print(f"Decoded {literals.count} string literals, {invalid} with invalid UTF-8; verified {len(ANCHORS)} anchors")


if __name__ == "__main__":
    main()
