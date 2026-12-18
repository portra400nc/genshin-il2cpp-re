#!/usr/bin/env python3
"""Decode image and assembly membership for the matched Genshin build."""

import argparse
import struct
from pathlib import Path
from typing import NamedTuple

from decode_genshin_strings import (
    EXE_SHA256,
    HEADER_FILE_OFFSET,
    METADATA_SHA256,
    decode_string,
    sha256,
    string_section,
)


STARTUP_SHA256 = "6bc5524fab289afcfbe1b50a99057e5da819d0f6b015bd25a92ae8f8fe4ae9e9"
TYPE_COUNT = 91_336
IMAGE_COUNT = 77
EXPORTED_TYPE_COUNT = 1359
MASK32 = 0xFFFFFFFF
MASK64 = (1 << 64) - 1


def u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def s32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<i", data, offset)[0]


def sx32(value: int) -> int:
    value &= MASK32
    return value - (1 << 32) if value & 0x80000000 else value


def image_table(header: bytes) -> int:
    return sx32(u32(header, 0xA4) + 0x81167DA2)


def assembly_table(header: bytes) -> int:
    return sx32(u32(header, 0x150) + 0xAA4384BA)


def link_table(header: bytes) -> int:
    return sx32(u32(header, 0x1C) + 0xCBE0C01C)


def image_key(index: int) -> int:
    value = ((index * 0xA878) & MASK32) ^ 0x78A7DAD6
    return ((((value * 0x3BF2C32B) & MASK32) ^ 0x1BAF3DBE) + 0x2041FA0E) & MASK32


def assembly_key(index: int) -> int:
    value = ((((index * 0x4179) & MASK32) ^ 0x7D20F788) * 0x73F0F202 + 0x2030AB90) & MASK32
    return ((value ^ 0x7261D040) + 0x356772AC) & MASK32


def link_key(index: int) -> int:
    value = ((((index * 0x11CA) ^ 0x6B61CC17) * 0x56590314 + 0x1E5D1D455CC963BC) & MASK64) >> 14
    value = ((value * 0x4DA91DB0) & MASK64) >> 20
    return (value * 0x7DDD2D0B) & MASK32


# Field name: (record offset, added constant, xor constant). value = ((u32 + add) ^ key ^ xor).
# Some image xors fold two constants: the initializer's own and the one the runtime image applies.
IMAGE_FIELDS = {
    "name_index": (0x24, 0xE1B18862, 0x38A93725),
    "assembly_index": (0x04, 0xD220A585, 0x38A93725),
    "type_start": (0x20, 0, 0x792026A2 ^ 0x123F8821),
    "type_count": (0x14, 0, 0x220058E8 ^ 0x0F27D5F5),
    "exported_type_start": (0x0C, 0, 0x29F5B691 ^ 0x4DD0E44C),
    "exported_type_count": (0x1C, 0, 0x42F0E78F),
    "custom_attribute_start": (0x10, 0xBBC8FDC5, 0x38A93725),
    "custom_attribute_count": (0x08, 0xD0323056, 0x38A93725),
    "entry_point_index": (0x18, 0x9079D277, 0x06737158 ^ 0x3EDA467D),
    "token": (0x00, 0xD68640B4, 0x51B40D84 ^ 0x691D3AA1),
}
ASSEMBLY_FIELDS = {
    "name_index": (0x04, 0xA0811B56, 0),
    "culture_index": (0x10, 0x8A7E5DE9, 0),
    "hash_alg": (0x00, 0, 0x18E7CAD1),
}
LINK_FIELDS = {
    "referenced_assembly_count": (0x00, 0x9BC120B7, 0),
    "image_index": (0x04, 0xA486484E, 0),
    "token": (0x08, 0x8F32008E, 0),
    "referenced_assembly_start": (0x0C, 0xF16F9DB1, 0),
}


class Image(NamedTuple):
    name_index: int
    assembly_index: int
    type_start: int
    type_count: int
    exported_type_start: int
    exported_type_count: int
    custom_attribute_start: int
    custom_attribute_count: int
    entry_point_index: int
    token: int


class AssemblyName(NamedTuple):
    name_index: int
    culture_index: int
    hash_alg: int


class AssemblyLink(NamedTuple):
    referenced_assembly_count: int
    image_index: int
    token: int
    referenced_assembly_start: int


def decode_fields(record: bytes, key: int, layout: dict) -> list[int]:
    return [((u32(record, offset) + add) & MASK32) ^ key ^ xor for offset, add, xor in layout.values()]


def decode_image(image: bytes, index: int) -> Image:
    return Image(*decode_fields(image, image_key(index), IMAGE_FIELDS))


def image_fields(image: bytes, index: int) -> tuple[int, int, int]:
    """Return the name string index, first type index and type count of a 40-byte image record."""
    record = decode_image(image, index)
    return record.name_index, record.type_start, record.type_count


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("metadata", type=Path)
    parser.add_argument("startup_metadata", type=Path)
    parser.add_argument("image_indices", nargs="*", type=lambda value: int(value, 0))
    parser.add_argument("--verify-all", action="store_true")
    args = parser.parse_args()
    if sha256(args.exe) != EXE_SHA256 or sha256(args.metadata) != METADATA_SHA256:
        parser.error("EXE and global metadata do not match the inspected build")
    if sha256(args.startup_metadata) != STARTUP_SHA256:
        parser.error("startup metadata does not match the inspected build")
    if any(index < 0 or index >= IMAGE_COUNT for index in args.image_indices):
        parser.error(f"image indices must be from 0 to {IMAGE_COUNT - 1}")

    with args.exe.open("rb") as exe:
        exe.seek(HEADER_FILE_OFFSET)
        header = exe.read(0x210)
    if len(header) != 0x210 or header[:4] != b"MHY\0":
        raise ValueError("embedded metadata header is missing")
    # The game floors the image-table size to whole 40-byte records; this build's size is 3085.
    image_bytes = s32(header, 0xFC) ^ 0x2D4F7EE8
    assembly_count = (s32(header, 0x124) >> 4) ^ 0x0199AE51
    type_bytes = s32(header, 0x48) ^ 0x103199C4
    if image_bytes // 40 != IMAGE_COUNT or assembly_count != IMAGE_COUNT:
        raise ValueError("image and assembly table counts do not match")
    if type_bytes != TYPE_COUNT * 70:
        raise ValueError("type-definition count does not match")
    image_base = image_table(header)
    assembly_base = assembly_table(header)
    assembly_link_base = link_table(header)
    section = string_section(header)
    startup = args.startup_metadata.read_bytes()
    for base, stride in ((image_base, 40), (assembly_base, 44), (assembly_link_base, 16)):
        if base < 0 or base + IMAGE_COUNT * stride > len(startup):
            raise ValueError(f"startup table at 0x{base:x} extends past the file")

    end = 0
    exported_end = 0
    names = []
    with args.metadata.open("rb") as metadata:
        for index in range(IMAGE_COUNT):
            image = decode_image(startup[image_base + 40 * index : image_base + 40 * (index + 1)], index)
            assembly = AssemblyName(*decode_fields(
                startup[assembly_base + 44 * index : assembly_base + 44 * (index + 1)], assembly_key(index), ASSEMBLY_FIELDS))
            link = AssemblyLink(*decode_fields(
                startup[assembly_link_base + 16 * index : assembly_link_base + 16 * (index + 1)], link_key(index), LINK_FIELDS))
            image_name = decode_string(metadata, section, image.name_index)
            assembly_name = decode_string(metadata, section, assembly.name_index)
            if image_name.removesuffix(".dll") != assembly_name:
                raise ValueError(f"image {index} and assembly names disagree: {image_name}, {assembly_name}")
            if image.assembly_index != index or link.image_index != index:
                raise ValueError(f"image {index} names assembly {image.assembly_index}; its link names image {link.image_index}")
            if image.type_start != end or image.type_start + image.type_count > TYPE_COUNT:
                raise ValueError(f"image {index} type range {image.type_start}+{image.type_count} does not follow {end}")
            end += image.type_count
            if image.exported_type_count:
                if image.exported_type_start != exported_end:
                    raise ValueError(f"image {index} exported-type range does not follow {exported_end}")
                exported_end += image.exported_type_count
            elif image.exported_type_start != MASK32:
                raise ValueError(f"image {index} has no exported types but a non-sentinel start")
            names.append(image_name)
            if (not args.verify_all and not args.image_indices) or index in args.image_indices:
                print(f"{index}: {image_name} (types {image.type_start}..{end - 1}, count {image.type_count}; "
                      f"exported types {image.exported_type_count})")
    if args.verify_all:
        if (end != TYPE_COUNT - 2 or exported_end != EXPORTED_TYPE_COUNT or names[0] != "mscorlib.dll"
                or names[-1] != "Assembly-CSharp.dll"):
            raise ValueError("image ranges or endpoint names do not match the expected anchors")
        print(f"Verified {IMAGE_COUNT} matching image/assembly names and links; "
              f"contiguous type coverage: 0..{end - 1}; exported types: {exported_end}; "
              "two trailing unassigned type records")


if __name__ == "__main__":
    main()
