#!/usr/bin/env python3
"""Decode metadata strings for the inspected Genshin 7.3 build."""

import argparse
import hashlib
import struct
from pathlib import Path


EXE_SHA256 = "c4710d789c15879e99c9239d96ed2b8f78fe4d500bfac5e626e50dc63de8b7dc"
METADATA_SHA256 = "f1f5748ad1b7b79a921d19cf221f1bdf662ba37a1288fb177c66abe74f523e8e"
HEADER_FILE_OFFSET = 0x2709A88
BODY_FILE_OFFSET = 0x210
MASK64 = (1 << 64) - 1
ANCHORS = {
    0x08000000: "mscorlib",
    0x0C000008: "mscorlib.dll",
    0x1603D069: "UnityEngine.CoreModule",
    0x1A03D07F: "UnityEngine.CoreModule.dll",
    0x1D133663: "Assembly-CSharp-firstpass.dll",
    0x0F19034F: "Assembly-CSharp",
    0x1319035E: "Assembly-CSharp.dll",
}


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def string_section(header: bytes) -> int:
    return (struct.unpack_from("<i", header, 0x14)[0] ^ 0x3D98DCBC) & 0xFFFFFFFF


def decode_string(stream, string_section: int, index: int) -> str:
    if index == 0xFFFFFFFF:
        return ""
    offset = index & 0xFFFFFF
    length = index >> 24
    key = (0x4E2AE0B73F86C7BC * offset & MASK64 ^ 0x6DAFE02166932E9F) * 0x5B06A4AB5D72488B
    key = (key + 0x6C04A54A6108E696) & MASK64 ^ 0x19D8B2B748FAFF52
    stream.seek(BODY_FILE_OFFSET + string_section + offset)
    encoded = stream.read((length + 7) // 8 * 8)
    if len(encoded) != (length + 7) // 8 * 8:
        raise ValueError(f"string index 0x{index:08x} extends past the metadata file")
    decoded = bytearray()
    for pos in range(0, len(encoded), 8):
        block = struct.unpack_from("<Q", encoded, pos)[0]
        decoded.extend((block ^ key).to_bytes(8, "little"))
        key = (key + 0x2C3B457716DCEAF0) & MASK64
    return decoded[:length].split(b"\0", 1)[0].decode("utf-8")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("metadata", type=Path)
    parser.add_argument("indices", nargs="*", type=lambda value: int(value, 0))
    args = parser.parse_args()
    if sha256(args.exe) != EXE_SHA256 or sha256(args.metadata) != METADATA_SHA256:
        parser.error("inputs do not match the inspected EXE and metadata build")

    with args.exe.open("rb") as exe:
        exe.seek(HEADER_FILE_OFFSET)
        header = exe.read(0x210)
    if len(header) != 0x210 or header[:4] != b"MHY\0":
        raise ValueError("embedded metadata header is missing")
    section = string_section(header)
    print(f"String section offset from metadata body: 0x{section:x}")

    with args.metadata.open("rb") as metadata:
        for index in args.indices or ANCHORS:
            value = decode_string(metadata, section, index)
            if not args.indices and value != ANCHORS[index]:
                raise ValueError(f"anchor 0x{index:08x} decoded as {value!r}")
            print(f"0x{index:08x} {value}")


if __name__ == "__main__":
    main()
