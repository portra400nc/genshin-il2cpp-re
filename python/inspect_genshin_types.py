#!/usr/bin/env python3
"""Inspect type definitions in the matched Genshin 7.3 files."""

import argparse
import math
import struct
from pathlib import Path

from decode_genshin_strings import (
    BODY_FILE_OFFSET,
    EXE_SHA256,
    HEADER_FILE_OFFSET,
    METADATA_SHA256,
    decode_string,
    sha256,
    string_section,
)


TYPE_ARRAY_FILE_OFFSET = 0x2D84090
TYPE_ARRAY_VA = 0x142D85290
CODE_REGISTRATION_FILE_OFFSET = 0x21DDC60
CODE_REGISTRATION_METHOD_POINTERS = 0x98
METHOD_POINTER_ARRAY_RVA = 0x27AD3D0
METHOD_POINTER_ARRAY_FILE_OFFSET = METHOD_POINTER_ARRAY_RVA - 0x1200
IL2CPP_CODE_RVA_START = 0x6B9D000
IL2CPP_CODE_RVA_END = 0x15245E35
IL2CPP_CODE_FILE_BIAS = IL2CPP_CODE_RVA_START - 0x632F400
MAX_STATIC_TYPE_INDEX = 704_861
TYPE_STRIDE = 0x46
EXPECTED_TYPE_COUNT = 91_336
EXPECTED_METHOD_COUNT = 754_750
EXPECTED_FIELD_COUNT = 454_101
METHOD_STRIDE = 26
FIELD_STRIDE = 8
PARAMETER_STRIDE = 8
FIELD_DEFAULT_STRIDE = 12
FIELD_DEFAULT_RECORD_COUNT = 77_663
FIELD_ATTRIBUTE_LITERAL = 0x40
FIELD_ATTRIBUTE_HAS_FIELD_RVA = 0x100
M32 = 0xFFFFFFFF
M64 = (1 << 64) - 1
LITERAL_KINDS = {
    0x02: ("bool", "<?"),
    0x03: ("char", "<H"),
    0x04: ("sbyte", "<b"),
    0x05: ("byte", "<B"),
    0x06: ("int16", "<h"),
    0x07: ("uint16", "<H"),
    0x08: ("int32", "<i"),
    0x09: ("uint32", "<I"),
    0x0A: ("int64", "<q"),
    0x0B: ("uint64", "<Q"),
    0x0C: ("single", "<f"),
    0x0D: ("double", "<d"),
    0x0E: ("string", None),
}
ANCHORS = {
    28: ("Mono.Globalization.Unicode", "CodePointIndexer"),
    42: ("", "ExtenderType"),
    205: ("System", "Enum"),
    315: ("System", "Type"),
    372: ("System", "Object"),
    406: ("System", "ValueType"),
    546: ("System.Reflection", "FieldInfo"),
}


def u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def s32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<i", data, offset)[0]


def type_section(header: bytes) -> tuple[int, int]:
    """Return the type-definition table's body offset and byte length."""
    return (u32(header, 0x160) + 0xB1ACD22F) & M32, (s32(header, 0x48) ^ 0x103199C4) & M32


def method_section(header: bytes) -> int:
    return (u32(header, 0xB4) + 0xDC55C9DE) & M32


def field_section(header: bytes) -> int:
    return (s32(header, 0x78) ^ 0x0DB4C859) & M32


def parameter_section(header: bytes) -> int:
    return (s32(header, 0x118) + 0xD694D52C) & M32


def type_names(record: bytes) -> tuple[int, int]:
    """Return the namespace and name string indices of a type-definition record."""
    return u32(record, 0x00) ^ 0x61E109D4, u32(record, 0x28) ^ 0x6194E1F0


def type_parent(record: bytes) -> int:
    return (u32(record, 0x08) + 0x8241E91E) & M32


def type_flags(record: bytes) -> int:
    return (u32(record, 0x04) + 0xAE97AE33) & M32


def member_ranges(record: bytes) -> tuple[tuple[int, int], tuple[int, int]]:
    method_start = u32(record, 0x24) ^ 0x14F50468
    method_count = (struct.unpack_from("<H", record, 0x34)[0] + 0x8C53) & 0xFFFF
    field_start = (u32(record, 0x0C) + 0xBC23D955) & M32
    field_count = (struct.unpack_from("<H", record, 0x3C)[0] + 0xA9B2) & 0xFFFF
    return (method_start, method_count), (field_start, field_count)


def method_key(method_index: int) -> int:
    value = ((method_index * 0xEFC8 + 0x4C513A74) & M64) ^ 0x2E78C80F
    value = ((value * 0x1C12A447 & M64) ^ 0x76D6B506) * 0x4D05B334 & M64
    return value >> 19 & M32


def method_details(metadata, strings: int, section: int, method_index: int) -> tuple[str, int, int, int, int]:
    metadata.seek(BODY_FILE_OFFSET + section + METHOD_STRIDE * method_index)
    record = metadata.read(METHOD_STRIDE)
    if len(record) != METHOD_STRIDE:
        raise ValueError(f"method {method_index} extends past the metadata file")
    key = method_key(method_index)
    name_index = u32(record, 4) ^ key ^ 0x4ADBA307
    name = "<unnamed>" if name_index == M32 else decode_string(metadata, strings, name_index)
    parameter_count = record[0x18] ^ key & 0xFF ^ 0xC6
    return_type_index = ((u32(record, 8) + 0x9ABF0C76) & M32) ^ key
    parameter_start = u32(record, 0) ^ key ^ 0x0F5BE4A9
    flags = ((struct.unpack_from("<H", record, 0x0E)[0] + 0x88A9) & 0xFFFF) ^ key & 0xFFFF
    return name, parameter_count, return_type_index, parameter_start, flags


def parameter_key(parameter_index: int) -> int:
    scaled = ((parameter_index * 0x804F) ^ 0x79FEA8FC) * 0x7A1CD0AE & M64
    return ((scaled >> 11) * 0x25EBC0C0 ^ 0x6A3EBAC0) & M32


def parameter_details(metadata, strings: int, section: int, parameter_index: int) -> tuple[str, int]:
    metadata.seek(BODY_FILE_OFFSET + section + PARAMETER_STRIDE * parameter_index)
    record = metadata.read(PARAMETER_STRIDE)
    if len(record) != PARAMETER_STRIDE:
        raise ValueError(f"parameter {parameter_index} extends past the metadata file")
    key = parameter_key(parameter_index)
    name_index = u32(record, 0) ^ key ^ 0x6ACBA787
    type_index = u32(record, 4) ^ key ^ 0x612483D3
    name = "<unnamed>" if name_index == M32 else decode_string(metadata, strings, name_index)
    return name, type_index


def field_key(field_index: int) -> int:
    scaled = ((field_index * 0xD6CD) ^ 0x7FC5240D) * 0x5E51D3A1 & M32
    return (scaled ^ 0x756487AE) * 0x57EC2DB7 & M32


def field_type_index(record: bytes, field_index: int) -> int:
    return u32(record, 0) ^ field_key(field_index) ^ 0x26D071AD


def field_details(metadata, strings: int, section: int, field_index: int) -> tuple[str, int]:
    metadata.seek(BODY_FILE_OFFSET + section + FIELD_STRIDE * field_index)
    record = metadata.read(FIELD_STRIDE)
    if len(record) != FIELD_STRIDE:
        raise ValueError(f"field {field_index} extends past the metadata file")
    name_index = ((u32(record, 4) + 0x96B881FC) & M32) ^ field_key(field_index)
    name = "<unnamed>" if name_index == M32 else decode_string(metadata, strings, name_index)
    return name, field_type_index(record, field_index)


def field_default_values(metadata, header: bytes, type_array: bytes) -> dict[int, tuple[str, object]]:
    """Map each literal field index to its (type name, value) from the field default-value table."""
    table = (s32(header, 0x148) + 0xB3C32136) & M32
    table_bytes = (s32(header, 0x1C8) ^ 0x421F49F4) & M32
    data = (s32(header, 0x168) ^ 0x4B63A254) & M32
    if table_bytes != FIELD_DEFAULT_STRIDE * FIELD_DEFAULT_RECORD_COUNT:
        raise ValueError(f"field default-value table holds {table_bytes} bytes")
    metadata.seek(BODY_FILE_OFFSET + field_section(header))
    field_records = metadata.read(FIELD_STRIDE * EXPECTED_FIELD_COUNT)
    metadata.seek(BODY_FILE_OFFSET + table)
    records = metadata.read(table_bytes)
    if len(field_records) != FIELD_STRIDE * EXPECTED_FIELD_COUNT or len(records) != table_bytes:
        raise ValueError("field-definition or default-value table extends past the metadata file")
    values = {}
    previous = -1
    for offset in range(0, table_bytes, FIELD_DEFAULT_STRIDE):
        field_index, type_index, data_index = struct.unpack_from("<iii", records, offset)
        if not previous < field_index < EXPECTED_FIELD_COUNT:
            raise ValueError(f"default-value record {offset // FIELD_DEFAULT_STRIDE} breaks the ascending field order")
        previous = field_index
        field_type = field_type_index(field_records[FIELD_STRIDE * field_index:FIELD_STRIDE * (field_index + 1)], field_index)
        field_flags = struct.unpack_from("<H", type_array, 16 * field_type + 8)[0]
        if not field_flags & FIELD_ATTRIBUTE_LITERAL:
            if not field_flags & FIELD_ATTRIBUTE_HAS_FIELD_RVA:
                raise ValueError(f"field {field_index} has a default-value record but is neither literal nor RVA data")
            continue
        kind = type_array[16 * type_index + 0xA]
        if kind not in LITERAL_KINDS:
            raise ValueError(f"literal field {field_index} has unsupported default-value kind {kind}")
        type_name, layout = LITERAL_KINDS[kind]
        metadata.seek(BODY_FILE_OFFSET + data + data_index)
        if layout is not None:
            size = struct.calcsize(layout)
            values[field_index] = (type_name, struct.unpack(layout, metadata.read(size))[0])
            continue
        length = struct.unpack("<i", metadata.read(4))[0]
        if length < 0:
            raise ValueError(f"literal field {field_index} has string length {length}")
        # The length counts UTF-16 code units (C# string.Length), not the UTF-8 bytes that follow.
        encoded = metadata.read(3 * length)
        text = []
        units = 0
        for character in encoded.decode("utf-8", errors="replace"):
            if units == length:
                break
            text.append(character)
            units += 1 + (ord(character) > 0xFFFF)
        value = "".join(text)
        if units != length or not encoded.startswith(value.encode("utf-8")):
            raise ValueError(f"literal field {field_index} string is not {length} UTF-16 units of UTF-8")
        values[field_index] = (type_name, value)
    return values


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    parser.add_argument("metadata", type=Path)
    parser.add_argument("type_indices", nargs="*", type=lambda value: int(value, 0))
    parser.add_argument("--verify-all", action="store_true", help="decode and check every type record")
    parser.add_argument("--methods", action="store_true", help="show methods for the selected type indices")
    parser.add_argument("--parameters", action="store_true", help="show parameters with selected methods")
    parser.add_argument("--fields", action="store_true", help="show fields for the selected type indices")
    parser.add_argument("--parents", action="store_true", help="show parent type indices for selected types")
    args = parser.parse_args()
    if sha256(args.exe) != EXE_SHA256 or sha256(args.metadata) != METADATA_SHA256:
        parser.error("inputs do not match the inspected EXE and metadata build")
    if any(index < 0 for index in args.type_indices):
        parser.error("type indices must be nonnegative")
    if (args.methods or args.fields or args.parents) and not args.type_indices:
        parser.error("--methods, --fields, and --parents require at least one type index")
    if args.parameters and not args.methods:
        parser.error("--parameters requires --methods")

    with args.exe.open("rb") as exe:
        exe.seek(HEADER_FILE_OFFSET)
        header = exe.read(0x210)
        exe.seek(TYPE_ARRAY_FILE_OFFSET)
        type_array = exe.read(16 * 256)
        parent_type_array = b""
        if args.parents or args.verify_all:
            exe.seek(TYPE_ARRAY_FILE_OFFSET)
            parent_type_array = exe.read(16 * (MAX_STATIC_TYPE_INDEX + 1))
            if len(parent_type_array) != 16 * (MAX_STATIC_TYPE_INDEX + 1):
                raise ValueError("static Il2CppType array is truncated")
        exe.seek(CODE_REGISTRATION_FILE_OFFSET + CODE_REGISTRATION_METHOD_POINTERS)
        method_pointer_array_va = struct.unpack("<Q", exe.read(8))[0]
        if method_pointer_array_va != 0x140000000 + METHOD_POINTER_ARRAY_RVA:
            raise ValueError("code registration does not point to the expected method-pointer array")
        exe.seek(0x14B2F8F0 - IL2CPP_CODE_FILE_BIAS)
        if exe.read(7) != bytes.fromhex("48 39 d1 0f 94 c0 c3"):
            raise ValueError("System.Object.Equals(object) code does not compare two object pointers")
    if header[:4] != b"MHY\0" or len(type_array) != 16 * 256:
        raise ValueError("embedded metadata header or type array is missing")
    valid_kinds = sum(1 <= type_array[16 * i + 0xA] <= 0x1F for i in range(256))
    if valid_kinds < 240 or type_array[0x1A] != 0x1C or struct.unpack_from("<I", type_array, 16)[0] != 372:
        raise ValueError("static Il2CppType array did not pass its anchor checks")
    strings = string_section(header)
    types, type_size = type_section(header)
    if type_size % TYPE_STRIDE:
        raise ValueError("decoded type-definition size is not a multiple of the record stride")
    type_count = type_size // TYPE_STRIDE
    if type_count != EXPECTED_TYPE_COUNT:
        raise ValueError(f"unexpected type-definition count: {type_count}")
    print(f"Il2CppType kinds valid in first 256 entries: {valid_kinds}")
    print(f"Type-definition offset from metadata body: 0x{types:x}")
    print(f"Type-definition count from metadata header: {type_count}")
    methods = method_section(header)
    fields = field_section(header)
    parameters = parameter_section(header)
    method_pointers = b""
    if args.methods or args.verify_all:
        with args.exe.open("rb") as exe:
            exe.seek(METHOD_POINTER_ARRAY_FILE_OFFSET)
            method_pointers = exe.read(8 * EXPECTED_METHOD_COUNT)
        if len(method_pointers) != 8 * EXPECTED_METHOD_COUNT:
            raise ValueError("method-pointer array extends past the EXE")

    with args.metadata.open("rb") as metadata:
        metadata.seek(BODY_FILE_OFFSET + types)
        records = metadata.read(type_size)
        if len(records) != type_size:
            raise ValueError("type-definition table extends past the metadata file")
        for type_index in args.type_indices or ANCHORS:
            if type_index >= type_count:
                raise ValueError(f"type index {type_index} extends past the type-definition table")
            record = records[TYPE_STRIDE * type_index : TYPE_STRIDE * (type_index + 1)]
            namespace_index, name_index = type_names(record)
            namespace = decode_string(metadata, strings, namespace_index)
            name = decode_string(metadata, strings, name_index)
            if not args.type_indices and (namespace, name) != ANCHORS[type_index]:
                raise ValueError(f"type index {type_index} decoded as {(namespace, name)!r}")
            print(f"{type_index}: {namespace + '.' if namespace else ''}{name}")
            if args.parents:
                parent_type_index = type_parent(record)
                if parent_type_index == 0xFFFFFFFF:
                    print("  parent: none")
                else:
                    kind = parent_type_array[16 * parent_type_index + 0xA]
                    parent_definition = (struct.unpack_from("<I", parent_type_array, 16 * parent_type_index)[0]
                                         if kind in (0x12, 0x1C) else None)
                    print(f"  parent type index: {parent_type_index} (kind {kind}, "
                          f"type definition {parent_definition if parent_definition is not None else 'generic'})")
            (method_start, method_count), (field_start, field_count) = member_ranges(record)
            if args.methods:
                for method_index in range(method_start, method_start + method_count):
                    name, parameter_count, return_type_index, parameter_start, flags = method_details(
                        metadata, strings, methods, method_index)
                    pointer = struct.unpack_from("<Q", method_pointers, 8 * method_index)[0]
                    method_rva = pointer - 0x140000000 if pointer else 0
                    print(f"  {method_index}: {name} ({parameter_count} params, return type {return_type_index}, "
                          f"flags 0x{flags:04x}, "
                          f"code RVA 0x{method_rva:x})")
                    if args.parameters:
                        for parameter_index in range(parameter_start, parameter_start + parameter_count):
                            parameter_name, parameter_type = parameter_details(
                                metadata, strings, parameters, parameter_index)
                            print(f"    {parameter_index}: {parameter_name} (type {parameter_type})")
            if args.fields:
                for field_index in range(field_start, field_start + field_count):
                    print(f"  {field_index}: {field_details(metadata, strings, fields, field_index)[0]}")

        if args.verify_all:
            ends = {"methods": 0, "fields": 0}
            empty_names = 0
            parent_kinds = {0x12: 0, 0x15: 0, 0x1C: 0}
            parentless = 0
            type_flags_seen = set()
            for type_index in range(type_count):
                record = records[TYPE_STRIDE * type_index : TYPE_STRIDE * (type_index + 1)]
                flags = type_flags(record)
                if flags & ~0x1FFFFF:
                    raise ValueError(f"type {type_index} has implausible attributes 0x{flags:x}")
                type_flags_seen.add(flags)
                name_index = type_names(record)[1]
                if not decode_string(metadata, strings, name_index):
                    empty_names += 1
                parent_type_index = type_parent(record)
                if parent_type_index == 0xFFFFFFFF:
                    parentless += 1
                else:
                    if parent_type_index > MAX_STATIC_TYPE_INDEX:
                        raise ValueError(f"type {type_index} has out-of-range parent type index {parent_type_index}")
                    kind = parent_type_array[16 * parent_type_index + 0xA]
                    if kind not in parent_kinds:
                        raise ValueError(f"type {type_index} has unexpected parent type kind {kind}")
                    parent_kinds[kind] += 1
                    if kind in (0x12, 0x1C):
                        parent_definition = struct.unpack_from("<I", parent_type_array, 16 * parent_type_index)[0]
                        if parent_definition >= type_count:
                            raise ValueError(f"type {type_index} has out-of-range parent definition {parent_definition}")
                ranges = zip(("methods", "fields"), member_ranges(record))
                for kind, (start, count) in ranges:
                    if start == 0xFFFFFFFF:
                        if count:
                            raise ValueError(f"type {type_index} has {count} {kind} but no start")
                    elif start != ends[kind]:
                        raise ValueError(f"type {type_index} {kind} start {start} does not follow {ends[kind]}")
                    else:
                        ends[kind] += count
            print(f"Verified all {type_count} names and contiguous member ranges; "
                  f"empty names: {empty_names}; methods: {ends['methods']}; fields: {ends['fields']}")
            expected_type_flags = {
                372: 0x102001, 406: 0x102081, 205: 0x102081, 252: 0x102109,
                2225: 0x100101, 2295: 0x100101, 2393: 0x100009,
                2402: 0x100001, 2279: 0x100001,
            }
            for index, expected in expected_type_flags.items():
                record = records[TYPE_STRIDE * index : TYPE_STRIDE * (index + 1)]
                actual = type_flags(record)
                if actual != expected:
                    raise ValueError(f"type {index} attributes 0x{actual:x} did not match 0x{expected:x}")
            print(f"Verified {len(expected_type_flags)} type-attribute anchors and "
                  f"{len(type_flags_seen)} distinct attribute values")
            def parent_definition(index: int) -> int | None:
                record = records[TYPE_STRIDE * index : TYPE_STRIDE * (index + 1)]
                parent_type_index = type_parent(record)
                if parent_type_index == 0xFFFFFFFF:
                    return None
                return struct.unpack_from("<I", parent_type_array, 16 * parent_type_index)[0]
            if [parent_definition(index) for index in (372, 406, 205, 252, 294, 212, 117)] != [
                None, 372, 406, 406, 372, 372, 372,
            ]:
                raise ValueError("System.Object, ValueType, Enum, and derived-type parent anchors disagree")
            print(f"Verified seven parent-type anchors and all parent references; "
                  f"no parent: {parentless}; class: {parent_kinds[0x1C]}; "
                  f"value type: {parent_kinds[0x12]}; generic instance: {parent_kinds[0x15]}")
            if ends["methods"] != EXPECTED_METHOD_COUNT:
                raise ValueError(f"method count {ends['methods']} does not match the pointer array")
            object_methods = [method_details(metadata, strings, methods, index)
                              for index in range(3875, 3882)]
            if [(name, count) for name, count, _, _, _ in object_methods] != [
                (".ctor", 0), ("Equals", 1), ("Equals", 2), ("Finalize", 0),
                ("GetHashCode", 0), ("GetType", 0), ("MemberwiseClone", 0),
            ]:
                raise ValueError(f"System.Object method names or parameter counts did not match: {object_methods!r}")
            with args.exe.open("rb") as exe:
                object_return_kinds = []
                for _, _, type_index, _, _ in object_methods:
                    exe.seek(TYPE_ARRAY_FILE_OFFSET + 16 * type_index + 0xA)
                    object_return_kinds.append(exe.read(1)[0])
            if object_return_kinds != [1, 2, 2, 1, 8, 0x12, 0x1C]:
                raise ValueError(f"System.Object return-type kinds did not match: {object_return_kinds!r}")
            print("Verified seven System.Object method-name, parameter-count, and return-type anchors")
            if [flags for _, _, _, _, flags in object_methods] != [
                0x1886, 0x01C6, 0x0096, 0x01C4, 0x01C6, 0x0086, 0x0084,
            ]:
                raise ValueError("System.Object method flags did not match expected static/virtual anchors")
            print("Verified seven System.Object method-flag anchors")
            object_method_rvas = [struct.unpack_from("<Q", method_pointers, 8 * index)[0] - 0x140000000
                                  for index in range(3875, 3882)]
            if object_method_rvas != [
                0x14B0E330, 0x14B2F8F0, 0x14B2F900, 0x14B2F940,
                0x14B2F950, 0x14B26D00, 0x14B27210,
            ]:
                raise ValueError(f"System.Object method pointer anchors did not match: {object_method_rvas!r}")
            print("Verified seven System.Object method-pointer anchors")
            equals_parameters = [parameter_details(metadata, strings, parameters, index)
                                 for index in (5763, 5764, 5765)]
            if equals_parameters != [("obj", 1), ("objA", 1), ("objB", 1)]:
                raise ValueError(f"System.Object.Equals parameters did not match: {equals_parameters!r}")
            print("Verified three System.Object.Equals parameter-name and type anchors")
            unicode_fields = [field_details(metadata, strings, fields, index)[0]
                              for index in range(75, 79)]
            if unicode_fields != ["ranges", "defaultCP", "defaultIndex", "TotalCount"]:
                raise ValueError(f"CodePointIndexer field names did not match: {unicode_fields!r}")
            print("Verified four CodePointIndexer field-name anchors")
            unnamed_methods = 0
            total_parameters = 0
            max_parameters = 0
            return_types = []
            next_parameter = 0
            for index in range(ends["methods"]):
                name, parameter_count, return_type_index, parameter_start, _ = method_details(
                    metadata, strings, methods, index)
                if not name:
                    raise ValueError(f"method {index} has an empty decoded name")
                unnamed_methods += name == "<unnamed>"
                total_parameters += parameter_count
                max_parameters = max(max_parameters, parameter_count)
                return_types.append(return_type_index)
                if parameter_count:
                    if parameter_start != next_parameter:
                        raise ValueError(f"method {index} parameter start {parameter_start} does not follow {next_parameter}")
                    next_parameter += parameter_count
                elif parameter_start != 0xFFFFFFFF:
                    raise ValueError(f"method {index} has zero parameters but start {parameter_start}")
            if max_parameters > 64:
                raise ValueError(f"implausible maximum parameter count: {max_parameters}")
            if next_parameter != total_parameters:
                raise ValueError("method parameter ranges do not match their total count")
            null_method_pointers = 0
            for index in range(ends["methods"]):
                pointer = struct.unpack_from("<Q", method_pointers, 8 * index)[0]
                if pointer == 0:
                    null_method_pointers += 1
                elif not 0x140000000 + IL2CPP_CODE_RVA_START <= pointer < 0x140000000 + IL2CPP_CODE_RVA_END:
                    raise ValueError(f"method {index} points outside the IL2CPP code section: 0x{pointer:x}")
            parameter_types = []
            empty_parameter_names = 0
            for index in range(next_parameter):
                name, type_index = parameter_details(metadata, strings, parameters, index)
                empty_parameter_names += not name
                if name == "<unnamed>":
                    raise ValueError(f"parameter {index} has a sentinel name index")
                parameter_types.append(type_index)
            unnamed_fields = 0
            field_types = []
            for index in range(ends["fields"]):
                name, type_index = field_details(metadata, strings, fields, index)
                if not name:
                    raise ValueError(f"field {index} has an empty decoded name")
                unnamed_fields += name == "<unnamed>"
                field_types.append(type_index)
            with args.exe.open("rb") as exe:
                exe.seek(TYPE_ARRAY_FILE_OFFSET)
                type_array = exe.read(16 * (max(max(field_types), max(return_types), max(parameter_types)) + 1))
            if len(type_array) != 16 * (max(max(field_types), max(return_types), max(parameter_types)) + 1):
                raise ValueError("member type index extends past the static type array")
            for field_index, type_index in enumerate(field_types):
                kind = type_array[16 * type_index + 0xA]
                if not 1 <= kind <= 0x1F:
                    raise ValueError(f"field {field_index} has invalid type kind {kind}")
            for method_index, type_index in enumerate(return_types):
                kind = type_array[16 * type_index + 0xA]
                if not 1 <= kind <= 0x1F:
                    raise ValueError(f"method {method_index} has invalid return type kind {kind}")
            for parameter_index, type_index in enumerate(parameter_types):
                kind = type_array[16 * type_index + 0xA]
                if not 1 <= kind <= 0x1F:
                    raise ValueError(f"parameter {parameter_index} has invalid type kind {kind}")
            print(f"Verified all member names and field type kinds; unnamed methods: {unnamed_methods}; "
                  f"unnamed fields: {unnamed_fields}; highest field type index: {max(field_types)}; "
                  f"highest method return type index: {max(return_types)}; "
                  f"parameters: {total_parameters}; empty parameter names: {empty_parameter_names}; "
                  f"highest parameter type index: {max(parameter_types)}; "
                  f"max parameters per method: {max_parameters}; null method pointers: {null_method_pointers}")
            if ends["fields"] != EXPECTED_FIELD_COUNT:
                raise ValueError(f"field count {ends['fields']} does not match {EXPECTED_FIELD_COUNT}")
            defaults = field_default_values(metadata, header, parent_type_array)
            field_flags = [struct.unpack_from("<H", parent_type_array, 16 * type_index + 8)[0]
                           for type_index in field_types]
            literals = {index for index, flags in enumerate(field_flags) if flags & FIELD_ATTRIBUTE_LITERAL}
            if set(defaults) != literals:
                raise ValueError(f"{len(literals - set(defaults))} literal fields have no default value")
            rva_fields = sum(bool(flags & FIELD_ATTRIBUTE_HAS_FIELD_RVA) for flags in field_flags)
            if rva_fields != FIELD_DEFAULT_RECORD_COUNT - len(defaults):
                raise ValueError(f"{rva_fields} RVA-data fields do not match the non-literal default-value records")
            string_constants = sum(type_name == "string" for type_name, _ in defaults.values())
            if string_constants != 2136:
                raise ValueError(f"expected 2136 string constants, found {string_constants}")
            default_anchors = {
                555: ("TrueLiteral", ("string", "True")),
                556: ("FalseLiteral", ("string", "False")),
                3370: ("rfc1123Pattern", ("string", "ddd, dd MMM yyyy HH':'mm':'ss 'GMT'")),
                3382: ("CJKYearSuff", ("string", "年")),
                3383: ("CJKMonthSuff", ("string", "月")),
                3384: ("CJKDaySuff", ("string", "日")),
                1121: ("MaxValue", ("int32", 2147483647)),
                12103: ("AfterEverything", ("int32", 22)),
            }
            for index, (name, value) in default_anchors.items():
                actual = (field_details(metadata, strings, fields, index)[0], defaults[index])
                if actual != (name, value):
                    raise ValueError(f"field {index} default value {actual!r} did not match {(name, value)!r}")
            single_nan = defaults[1203]
            if single_nan[0] != "single" or not math.isnan(single_nan[1]):
                raise ValueError(f"Single.NaN decoded as {single_nan!r}")
            print(f"Verified {FIELD_DEFAULT_RECORD_COUNT} field default-value records: "
                  f"{len(defaults)} literal fields all covered, {string_constants} strings, "
                  f"{rva_fields} RVA-data records excluded, {len(default_anchors) + 1} value anchors")


if __name__ == "__main__":
    main()
