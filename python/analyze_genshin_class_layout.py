#!/usr/bin/env python3
"""Compare the three class headers captured by the Genshin v11 probe."""

import argparse
import re
import struct
from pathlib import Path

from inspect_genshin_api import (
    CLASS_CAST_CLASS,
    CLASS_DEFINITION,
    CLASS_ELEMENT_CLASS,
    CLASS_METHOD_COUNT,
    CLASS_METHODS,
    CLASS_PARENT,
    CLASS_VTABLE_COUNT,
)


CAPTURE = re.compile(
    r"Genshin class layout probe: (System\.Object|System\.String|System\.Collections\.IEnumerator) "
    r"class 0x([0-9A-F]+) header ([0-9A-F]+) vtable\[(\d+)\] ([0-9A-F]*)"
)


def u16(data: bytes, offset: int) -> int:
    return struct.unpack_from("<H", data, offset)[0]


def u32(data: bytes, offset: int) -> int:
    return struct.unpack_from("<I", data, offset)[0]


def u64(data: bytes, offset: int) -> int:
    return struct.unpack_from("<Q", data, offset)[0]


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    args = parser.parse_args()

    captures = {}
    for match in CAPTURE.finditer(args.log.read_text(errors="replace")):
        name, address, header, slots, vtable = match.groups()
        if name in captures:
            raise ValueError(f"duplicate {name} capture")
        address = int(address, 16)
        header = bytes.fromhex(header)
        slots = int(slots)
        vtable = bytes.fromhex(vtable)
        if len(header) != 0xD0 or slots != min(u16(header, CLASS_VTABLE_COUNT), 8) or len(vtable) != slots * 8:
            raise ValueError(f"invalid {name} capture")
        captures[name] = (address, header, vtable)

    if set(captures) != {"System.Object", "System.String", "System.Collections.IEnumerator"}:
        raise ValueError("the three v11 class captures are required")

    # Class pointers in the header are 32-bit offsets from one runtime base.
    # String's parent is Object, which fixes the base.
    object_address = captures["System.Object"][0]
    class_base = object_address - u32(captures["System.String"][1], CLASS_PARENT)

    def resolved(header: bytes, offset: int) -> str:
        relative = u32(header, offset)
        return f"{class_base + relative:#x}" if relative else "null"

    print("name                         class          image          methods        definition     "
          "+A0        +AC        +B0        vt methods")
    for name, (address, header, vtable) in captures.items():
        print(f"{name:28} {address:013X} {u64(header, 0):013X} {u64(header, CLASS_METHODS):013X} "
              f"{u64(header, CLASS_DEFINITION):013X} {u32(header, CLASS_CAST_CLASS):08X} "
              f"{u32(header, CLASS_ELEMENT_CLASS):08X} {u32(header, CLASS_PARENT):08X} "
              f"{u16(header, CLASS_VTABLE_COUNT):3} {u16(header, CLASS_METHOD_COUNT):7}")
        print("  vtable sample:", " ".join(f"{value:016X}" for value in struct.unpack(
            f"<{len(vtable) // 8}Q", vtable)) if vtable else "(none)")

    print(f"class base {class_base:#x}")
    for name, (address, header, _) in captures.items():
        print(f"{name}: +A0 -> {resolved(header, CLASS_CAST_CLASS)}; "
              f"+AC -> {resolved(header, CLASS_ELEMENT_CLASS)}; "
              f"+B0 -> {resolved(header, CLASS_PARENT)}")
        if class_base + u32(header, CLASS_CAST_CLASS) != address \
                or class_base + u32(header, CLASS_ELEMENT_CLASS) != address:
            raise ValueError(f"{name} element and cast class do not resolve to itself")
    for name in ("System.Object", "System.Collections.IEnumerator"):
        if u32(captures[name][1], CLASS_PARENT) != 0:
            raise ValueError(f"{name} has a parent")
    print("Observed: +A0 and +AC resolve to self for all three; String +B0 resolves to Object, "
          "and Object and IEnumerator have no parent.")


if __name__ == "__main__":
    main()
