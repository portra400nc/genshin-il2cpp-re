#!/usr/bin/env python3
"""Match v12 method records and vtable slots to the decoded Genshin metadata."""

import argparse
import json
import re
import struct
from pathlib import Path

from decode_genshin_strings import BODY_FILE_OFFSET, EXE_SHA256, HEADER_FILE_OFFSET, METADATA_SHA256, sha256
from inspect_genshin_api import (
    CLASS_DEFINITION,
    CLASS_DEPTH,
    CLASS_VTABLE_COUNT,
    METHOD_CLASS,
    METHOD_FLAGS,
    METHOD_INDEX,
    METHOD_PARAMETER_COUNT,
    METHOD_SIZE,
    METHOD_SLOT,
)
from inspect_genshin_types import TYPE_STRIDE, type_section


HEADER = re.compile(
    r"Genshin (?:class|injector) layout probe: "
    r"(System\.Object|System\.Collections\.IEnumerator|UnityEngine\.MonoBehaviour) "
    r"class 0x([0-9A-F]+) header ([0-9A-F]+) vtable\[(\d+)\] ([0-9A-F]*)"
)
METHOD = re.compile(
    r"Genshin injector layout probe: "
    r"(System\.Object|System\.Collections\.IEnumerator|UnityEngine\.MonoBehaviour) "
    r"method\[(\d+)\] 0x([0-9A-F]+) ([0-9A-F]+)"
)
DETAILS = re.compile(
    r"Genshin injector details probe: "
    r"(System\.Object|System\.Collections\.IEnumerator|UnityEngine\.MonoBehaviour) "
    r"hierarchy\[(\d+)\] ([0-9A-F]+) metadata 0x([0-9A-F]+) ([0-9A-F]+)"
)
IMAGE = {
    "System.Object": "mscorlib.dll",
    "System.Collections.IEnumerator": "mscorlib.dll",
    "UnityEngine.MonoBehaviour": "UnityEngine.CoreModule.dll",
}


def u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("api", type=Path)
    parser.add_argument("--exe", type=Path)
    parser.add_argument("--metadata", type=Path)
    args = parser.parse_args()
    log = args.log.read_text(errors="replace")
    api = json.loads(args.api.read_text())

    headers = {}
    for match in HEADER.finditer(log):
        name, address, raw, count, slots = match.groups()
        if name in headers:
            raise ValueError(f"duplicate {name} header")
        address, raw, count, slots = int(address, 16), bytes.fromhex(raw), int(count), bytes.fromhex(slots)
        if len(raw) != 0xD0 or len(slots) != count * 8 or count != min(u16(raw, CLASS_VTABLE_COUNT), 8):
            raise ValueError(f"invalid {name} header")
        headers[name] = (address, raw, slots)
    if set(headers) != set(IMAGE):
        raise ValueError("Object, IEnumerator, and MonoBehaviour headers are required")

    definitions = {}
    code_index = {}
    definitions_by_index = {}
    for image in api["images"]:
        for klass in image["types"]:
            definitions_by_index[klass["index"]] = klass
            full_name = ".".join(filter(None, (klass["namespace"], klass["name"])))
            if IMAGE.get(full_name) == image["name"]:
                definitions[full_name] = klass
            for method in klass["methods"]:
                if method["code_rva"] is not None:
                    code_index.setdefault(method["code_rva"], []).append(
                        f"{full_name}.{method['name']}#{method['index']}")
    if set(definitions) != set(IMAGE):
        raise ValueError("decoded API lacks a sampled class")

    def inheritance_depth(klass: dict) -> int:
        parent = klass["parent"]
        if parent is None:
            return 1
        return 1 + inheritance_depth(definitions_by_index[parent["definition"]])

    for name, (_, header, _) in headers.items():
        depth = inheritance_depth(definitions[name])
        if header[CLASS_DEPTH] != depth:
            raise ValueError(f"{name} class hierarchy depth differs")
        print(f"{name}: class+{CLASS_DEPTH:#x} hierarchy depth {depth} matches decoded parent chain")

    records = {name: [] for name in IMAGE}
    for match in METHOD.finditer(log):
        name, position, address, raw = match.groups()
        position, address, raw = int(position), int(address, 16), bytes.fromhex(raw)
        if len(raw) != METHOD_SIZE or position != len(records[name]):
            raise ValueError(f"invalid {name} method record order or size")
        records[name].append((address, raw))

    module_base = None
    for name, (class_address, _, _) in headers.items():
        expected = min(len(definitions[name]["methods"]), 16)
        if len(records[name]) != expected:
            raise ValueError(f"incomplete {name} method records")
        for position, (address, record) in enumerate(records[name]):
            method = definitions[name]["methods"][position]
            if position and address - records[name][position - 1][0] != METHOD_SIZE:
                raise ValueError(f"{name} method record stride differs")
            if u64(record, METHOD_CLASS) != class_address or u32(record, METHOD_INDEX) != method["index"]:
                raise ValueError(f"{name} method owner or metadata index differs")
            if u16(record, METHOD_FLAGS) != method["flags"] \
                    or record[METHOD_PARAMETER_COUNT] != len(method["parameters"]):
                raise ValueError(f"{name} method flags or parameter count differs")
            code = u64(record, 0)
            if method["code_rva"] is None:
                if code != 0:
                    raise ValueError(f"abstract {name} method has a code pointer")
            else:
                candidate_base = code - method["code_rva"]
                if module_base is None:
                    module_base = candidate_base
                if candidate_base != module_base:
                    raise ValueError(f"{name} method code pointer differs from metadata")
        print(f"{name}: {len(records[name])} contiguous {METHOD_SIZE:#x}-byte MethodInfo records match "
              "owner, index, flags, parameters, and code RVA")

    if module_base is None:
        raise ValueError("no native code pointer established the module base")
    print(f"Game module base from method records: {module_base:#x}")
    object_by_code = {u64(record, 0): record for _, record in records["System.Object"]}
    for name in ("System.Object", "UnityEngine.MonoBehaviour"):
        slots = headers[name][2]
        for index in range(len(slots) // 8):
            pointer = u64(slots, index * 8)
            matches = code_index.get(pointer - module_base, [])
            print(f"{name} vtable[{index}] {pointer:#x}: {', '.join(matches) or '(no metadata match)'}")
            if not matches:
                raise ValueError(f"{name} vtable slot {index} has no decoded method")
            if name == "System.Object" and (
                pointer not in object_by_code or u16(object_by_code[pointer], METHOD_SLOT) != index
            ):
                raise ValueError(f"Object vtable slot {index} differs from MethodInfo+{METHOD_SLOT:#x}")
    print(f"Object vtable slots also match their MethodInfo slot numbers at +{METHOD_SLOT:#x}.")

    if "Genshin injector details probe armed" in log:
        details = list(DETAILS.finditer(log))
        if len(details) != 3 or {match.group(1) for match in details} != set(IMAGE):
            raise ValueError("incomplete injector class details")
        metadata_bytes = None
        types = None
        if args.exe or args.metadata:
            if not args.exe or not args.metadata:
                raise ValueError("both --exe and --metadata are needed to check raw class records")
            if sha256(args.exe) != EXE_SHA256 or sha256(args.metadata) != METADATA_SHA256:
                raise ValueError("EXE or metadata differs from the inspected build")
            exe_bytes = args.exe.read_bytes()
            metadata_bytes = args.metadata.read_bytes()
            types = type_section(exe_bytes[HEADER_FILE_OFFSET:HEADER_FILE_OFFSET + 0x210])[0]
        for match in details:
            name, sampled, raw, metadata_address, definition = match.groups()
            class_address, header, _ = headers[name]
            hierarchy = bytes.fromhex(raw)
            definition = bytes.fromhex(definition)
            sampled = int(sampled)
            if sampled != header[CLASS_DEPTH] or len(hierarchy) != sampled * 8 \
                    or int(metadata_address, 16) != u64(header, CLASS_DEFINITION) \
                    or len(definition) != TYPE_STRIDE:
                raise ValueError(f"{name} class detail differs from its header")
            if metadata_bytes is not None:
                offset = BODY_FILE_OFFSET + types + definitions[name]["index"] * TYPE_STRIDE
                if definition != metadata_bytes[offset:offset + TYPE_STRIDE]:
                    raise ValueError(f"{name} native metadata record differs from the copied file")

            # is_subclass_of (0x4998b3) finds an ancestor at hierarchy[depth - 1],
            # so the array runs from the root class down to the class itself.
            chain = struct.unpack(f"<{sampled}Q", hierarchy)
            root = class_address if definitions[name]["parent"] is None else headers["System.Object"][0]
            if chain[-1] != class_address or chain[0] != root:
                raise ValueError(f"{name} type hierarchy does not run from its root to itself")
            print(f"{name}: type hierarchy of {sampled} classes runs from {chain[0]:#x} to itself")
        if metadata_bytes is not None:
            print("All three native class metadata records match the copied metadata file.")


if __name__ == "__main__":
    main()
