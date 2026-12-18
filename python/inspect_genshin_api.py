#!/usr/bin/env python3
"""Check IL2CPP runtime entry-point leads in the matched Genshin EXE."""

import argparse
import struct
from pathlib import Path

from decode_genshin_strings import EXE_SHA256, sha256
from inspect_genshin_types import METHOD_POINTER_ARRAY_RVA


IMAGE_BASE = 0x140000000
EXECUTE_TASKS_METHOD_INDEX = 20322

# Il2CppClass and MethodInfo offsets. main() proves each one in code, and the
# probe-log and memory-dump readers import them.
CLASS_INTERFACES = 0x18
CLASS_HIERARCHY = 0x60
CLASS_DEFINITION = 0x68
CLASS_METHODS = 0x90
CLASS_CAST_CLASS = 0xA0
CLASS_ELEMENT_CLASS = 0xAC
CLASS_PARENT = 0xB0
CLASS_VTABLE_COUNT = 0xBE
CLASS_METHOD_COUNT = 0xC0
CLASS_DEPTH = 0xC4
CLASS_VTABLE = 0xD0
METHOD_CLASS = 0x08
METHOD_INDEX = 0x20
METHOD_FLAGS = 0x2A
METHOD_SLOT = 0x2C
METHOD_PARAMETER_COUNT = 0x2E
METHOD_SIZE = 0x38


def file_offset(exe: bytes, rva: int) -> int:
    pe = struct.unpack_from("<I", exe, 0x3C)[0]
    count = struct.unpack_from("<H", exe, pe + 6)[0]
    table = pe + 24 + struct.unpack_from("<H", exe, pe + 20)[0]
    for index in range(count):
        virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from("<IIII", exe, table + 40 * index + 8)
        if virtual_address <= rva < virtual_address + min(virtual_size, raw_size):
            return rva - virtual_address + raw_offset
    raise ValueError(f"RVA 0x{rva:x} is not backed by the file")


def read_rva(exe: bytes, rva: int, size: int) -> bytes:
    offset = file_offset(exe, rva)
    return exe[offset:offset + size]


def check_bytes(exe: bytes, rva: int, expected: bytes) -> None:
    actual = read_rva(exe, rva, len(expected))
    if actual != expected:
        raise ValueError(f"RVA 0x{rva:x}: expected {expected.hex()}, got {actual.hex()}")


def check_branch(exe: bytes, source: int, target: int) -> None:
    """Check a rel32 call, jmp or jcc at source lands on target."""
    instruction = read_rva(exe, source, 6)
    if instruction[0] in (0xE8, 0xE9):
        size = 5
    elif instruction[0] == 0x0F and 0x80 <= instruction[1] <= 0x8F:
        size = 6
    else:
        raise ValueError(f"RVA 0x{source:x} is not a relative branch")
    actual_target = source + size + struct.unpack_from("<i", instruction, size - 4)[0]
    if actual_target != target:
        raise ValueError(f"RVA 0x{source:x} targets 0x{actual_target:x}, expected 0x{target:x}")


def check_rip(exe: bytes, rva: int, size: int, target: int) -> None:
    """Check the RIP-relative operand ending a size-byte instruction points at target."""
    actual_target = rva + size + struct.unpack_from("<i", read_rva(exe, rva + size - 4, 4))[0]
    if actual_target != target:
        raise ValueError(f"RVA 0x{rva:x} refers to 0x{actual_target:x}, expected 0x{target:x}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("exe", type=Path)
    args = parser.parse_args()
    if sha256(args.exe) != EXE_SHA256:
        parser.error("EXE does not match the inspected build")
    exe = args.exe.read_bytes()

    check_bytes(exe, 0x1D0B0C0, bytes.fromhex("56 48 83 ec 20 48 89 ce 48 8d 15 ae ff d2 01 31"))
    check_branch(exe, 0x1D0B0D9, 0x1D0B0F0)
    check_bytes(exe, 0x1D0B207, bytes.fromhex("48 8d 0d 49 e1 cf 01"))
    check_rip(exe, 0x1D0B207, 7, 0x3A09357)
    if read_rva(exe, 0x3A09357, 13) != b"mscorlib.dll\0":
        raise ValueError("Runtime init does not load mscorlib.dll")
    check_branch(exe, 0x1D0B20E, 0x28D70)
    check_bytes(exe, 0x1D0B213, bytes.fromhex(
        "48 bf aa be 66 6a 7c 2f 4b 31 48 8b 40 48 48 31 f8 48 89 05"))
    check_rip(exe, 0x1D0B224, 7, 0x5A57A28)
    check_bytes(exe, 0x4B81C0, bytes.fromhex("48 8b 05 61 f8 59 05 c3"))
    check_rip(exe, 0x4B81C0, 7, 0x5A57A28)
    check_bytes(exe, 0x52EE0, bytes.fromhex("48 b8 aa be 66 6a 7c 2f 4b 31 48 33 41 48 c3"))

    check_bytes(exe, 0x49290, bytes.fromhex(
        "48 8b 51 30 48 85 d2 0f 84 a3 92 fc ff 48 b8 fe 3a ee 8c 0d 40 c9 ad 48 03 02 0f 84 90 92 fc ff c3"))
    check_branch(exe, 0x49297, 0x12540)
    check_branch(exe, 0x492AA, 0x12540)
    check_bytes(exe, 0x4AD980, bytes.fromhex(
        "48 8b 41 30 48 85 c0 0f 84 43 4b b7 ff 48 8b 40 10 48 ba 12 6e 75 47 57 c2 b6 7e "
        "48 39 d0 0f 84 2c 4b b7 ff 48 31 d0 c3"))
    check_branch(exe, 0x4AD987, 0x224D0)
    check_branch(exe, 0x4AD99E, 0x224D0)
    # The name fallback allocates the 0x18-byte method extension and seeds
    # every slot with the encoding of null before it decodes the name.
    check_bytes(exe, 0x224F9, bytes.fromhex("48 bb 12 6e 75 47 57 c2 b6 7e"))
    check_bytes(exe, 0x2251F, bytes.fromhex(
        "48 b9 02 c5 11 73 f2 bf 36 52 48 89 08 48 b9 df b4 28 7d c4 a2 b2 68 48 89 48 08 48 89 58 10"))
    check_bytes(exe, 0x492C0, bytes.fromhex(
        "56 48 83 ec 20 0f b6 41 2e 39 d0 76 30 89 d6 48 8b 51 30 48 85 d2 74 10 "
        "48 b8 21 4b d7 82 3b 5d 4d 97 48 03 42 08"))
    check_branch(exe, 0x492E8, 0x129E0)
    check_bytes(exe, 0x492EF, bytes.fromhex("48 8d 0c 49 48 8b 04 c8"))
    check_bytes(exe, 0x2063CE0, bytes.fromhex(
        "56 48 83 ec 20 0f b6 41 2e 39 d0 76 26 4c 8b 41 30 4d 85 c0 74 25 "
        "48 b8 21 4b d7 82 3b 5d 4d 97 49 03 40 08"))
    check_bytes(exe, 0x2063D0C, bytes.fromhex("48 8b 44 c8 08"))
    check_bytes(exe, 0x4B82F0, bytes.fromhex("0f b6 41 2f 24 08 c0 e8 03 c3"))
    check_bytes(exe, 0x4B8310, bytes.fromhex(f"0f b6 41 {METHOD_PARAMETER_COUNT:02x} c3"))

    check_branch(exe, 0x20501C0, 0x5E140)
    check_bytes(exe, 0x4AD3F0, bytes.fromhex("55 41 57 41 56 41 54 56 57 53"))
    check_bytes(exe, 0x4AD40E, bytes.fromhex("41 be 03 00 00 00"))
    check_bytes(exe, 0x2F3A0, bytes.fromhex("48 89 c8 0f b6 ca 48 89 c2"))
    check_branch(exe, 0x2F3A9, 0x4A1270)
    check_bytes(exe, 0x4B8410, bytes.fromhex("89 c8 c1 e8 0a 89 c2 81 e2 00 00 3f 00"))
    check_bytes(exe, 0x4AD570, bytes.fromhex("55 56 48 83 ec 28 48 8d 6c 24 20"))
    check_bytes(exe, 0x2050280, bytes.fromhex("48 8d 41 10 c3"))
    check_branch(exe, 0x2050290, 0x471870)
    check_bytes(exe, 0x4B8330, bytes.fromhex("48 8d 41 14 c3"))

    check_bytes(exe, 0x4AD9B0, bytes.fromhex("55 56 57 53 48 83 ec 48 48 8d"))
    check_bytes(exe, 0x4AD9CE, bytes.fromhex("48 8b 41 08 0f b6 80 c8 00 00 00"))
    check_branch(exe, 0x4ADA0F, 0x485520)
    check_bytes(exe, 0x4ADA2E, bytes.fromhex("80 b9 c7 00 00 00 00"))
    check_branch(exe, 0x4ADA37, 0x468E20)
    check_bytes(exe, 0x48553D, bytes.fromhex("4c 8b 71 18"))
    check_bytes(exe, 0x4855D9, bytes.fromhex("41 ff d6"))

    check_bytes(exe, 0x4B6A80, bytes.fromhex(
        "55 56 57 48 83 ec 30 48 8d 6c 24 30 48 c7 45 f8 fe ff ff ff 48 89 ce 85 d2 0f 84 d5 00 00 00"))
    check_bytes(exe, 0x4B6B52, bytes.fromhex("89 78 10 01 ff"))
    check_bytes(exe, 0x4B6B5A, bytes.fromhex("48 8d 48 14 48 89 f2"))
    check_branch(exe, 0x4B6B64, 0x1D04370)

    # UnitySynchronizationContext.ExecuteTasks is an optional frame-callback probe.
    check_bytes(exe, 0x150DD410, bytes.fromhex(
        "55 41 57 41 56 41 55 41 54 56 57 53 48 81 ec 88 00 00 00 48 8d ac 24 80 00 00 00 "
        "48 c7 45 f8 fe ff ff ff"))
    pointer = struct.unpack("<Q", read_rva(exe, METHOD_POINTER_ARRAY_RVA + 8 * EXECUTE_TASKS_METHOD_INDEX, 8))[0]
    if pointer != IMAGE_BASE + 0x150DD410:
        raise ValueError("ExecuteTasks method pointer differs")

    check_bytes(exe, 0x468E20, bytes.fromhex(
        "55 41 57 41 56 41 55 41 54 56 57 53 48 81 ec 88 00 00 00 48 8d ac 24 80 00 00 00 48"))
    check_bytes(exe, 0x468E43, bytes.fromhex("80 b9 c7 00 00 00 00"))
    check_bytes(exe, 0x469134, bytes.fromhex("48 8d 15 5c a0 5c 03"))
    check_rip(exe, 0x469134, 7, 0x3A33197)
    if read_rva(exe, 0x3A33197, 50) != b"The type initializer for '%s' threw an exception.\0":
        raise ValueError("Class-init error text differs")
    check_bytes(exe, 0x468FC9, bytes.fromhex("45 31 c0"))
    check_branch(exe, 0x468FCC, 0x485520)

    check_bytes(exe, 0x18F0, bytes.fromhex("55 41 57 41 56 41 55 41 54 56 57 53"))
    check_bytes(exe, 0x1913, bytes.fromhex("8a 81 c9 00 00 00 a8 01"))
    check_bytes(exe, 0x19A4, bytes.fromhex(f"8b 86 {CLASS_PARENT:02x} 00 00 00"))
    check_branch(exe, 0x19C9, 0x18F0)
    check_branch(exe, 0x199F, 0x28A10)
    check_branch(exe, 0x19D4, 0x498530)
    check_bytes(exe, 0x4985E3, bytes.fromhex(f"4d 6b f4 {METHOD_SIZE:02x}"))
    check_bytes(exe, 0x4986E2, bytes.fromhex(f"48 89 73 {METHOD_CLASS:02x} 44 89 43 {METHOD_INDEX:02x}"))
    check_bytes(exe, 0x1C05, bytes.fromhex(f"48 89 84 ce {CLASS_VTABLE:02x} 00 00 00"))
    check_branch(exe, 0x2295, 0x4826C0)
    check_bytes(exe, 0x3177, bytes.fromhex("80 e2 fa fe c2 88 96 c9 00 00 00"))
    # The interface helper stores an array of class pointers, one per
    # interface counted by the raw byte at definition+0x44.
    check_bytes(exe, 0x28B2C, bytes.fromhex(f"48 8b 46 {CLASS_DEFINITION:02x} 0f b6 78 44"))
    check_bytes(exe, 0x28B51, bytes.fromhex("44 8d 04 fd 00 00 00 00"))
    check_bytes(exe, 0x28BC5, bytes.fromhex(f"48 87 5e {CLASS_INTERFACES:02x}"))
    # Object allocation takes the metadata lock, passes the address of a
    # local pointer to its global slot, then releases the lock through it.
    check_bytes(exe, 0x49347B, bytes.fromhex(
        "48 8d 05 26 44 5c 05 48 89 45 d8 48 8b 0d 1b 44 5c 05 ff 15 8d 18 68 03 "
        "48 8d 55 d8 48 89 f1"))
    check_rip(exe, 0x49347B, 7, 0x5A578A8)
    check_branch(exe, 0x49349A, 0x18F0)
    check_bytes(exe, 0x49349F, bytes.fromhex("48 8b 45 d8 48 8b 08 ff 15 7c 1c 68 03"))
    # Class setup uses the same global slot when it calls 0x47f6a0 under the lock.
    check_bytes(exe, 0x3530, bytes.fromhex(
        "48 8d 05 71 43 a5 05 48 8d 7d c8 48 89 07 48 8b 0d 63 43 a5 05 ff 15 d5 17 b1 03 "
        "48 89 f1 48 89 fa"))
    check_rip(exe, 0x3530, 7, 0x5A578A8)
    check_branch(exe, 0x3551, 0x47F6A0)
    check_bytes(exe, 0x3556, bytes.fromhex("48 8b 45 c8 48 8b 08 ff 15 c5 1b b1 03"))
    # Interface-table construction copies one 8-byte vtable entry per slot.
    # The stock Il2CppInterop VirtualInvokeData is two pointers (16 bytes).
    check_bytes(exe, 0x48278A, bytes.fromhex(
        f"48 8d 88 {CLASS_VTABLE:02x} 00 00 00 48 8d 96 {CLASS_VTABLE:02x} 00 00 00 "
        f"44 0f b7 86 {CLASS_VTABLE_COUNT:02x} 00 00 00 41 c1 e0 03"))
    check_branch(exe, 0x4827A4, 0x1D04370)
    # Class creation stores 32-bit offsets from the class base: its own at the
    # element and cast class, and its parent's.
    check_bytes(exe, 0x4AE518, bytes.fromhex(
        f"48 8b 0d 11 89 5a 05 8b 01 44 89 f1 29 c1 41 89 8e {CLASS_ELEMENT_CLASS:02x} 00 00 00 "
        f"41 89 8e {CLASS_CAST_CLASS:02x} 00 00 00"))
    check_rip(exe, 0x4AE518, 7, 0x5A56E30)
    check_bytes(exe, 0x4AE5C8, bytes.fromhex(f"48 8b 0d 61 88 5a 05 2b 01 41 89 86 {CLASS_PARENT:02x} 00 00 00"))
    check_rip(exe, 0x4AE5C8, 7, 0x5A56E30)
    # is_subclass_of compares the parent with hierarchy[parent depth - 1].
    check_bytes(exe, 0x4998B3, bytes.fromhex(
        f"44 0f b6 82 {CLASS_DEPTH:02x} 00 00 00 44 38 81 {CLASS_DEPTH:02x} 00 00 00 72 0d "
        f"48 8b 49 {CLASS_HIERARCHY:02x} b0 01 4a 39 54 c1 f8"))
    # Virtual dispatch tests the flags for virtual and indexes the vtable by the slot.
    check_bytes(exe, 0x481B9A, bytes.fromhex(f"0f b7 52 {METHOD_FLAGS:02x} 83 e2 60 66 83 fa 40"))
    check_bytes(exe, 0x481BC7, bytes.fromhex(f"44 0f b7 48 {METHOD_SLOT:02x}"))

    check_bytes(exe, 0x4B8260, bytes.fromhex("48 8b 01 c3"))
    check_branch(exe, 0x49270, 0x490840)
    check_bytes(exe, 0x490840, bytes.fromhex(
        "55 41 57 41 56 41 55 41 54 56 57 53 48 81 ec a8 00 00 00 48 8d ac 24 80 00 00 00 "
        "48 c7 45 20 fe ff ff ff f6 81 c8 00 00 00 0e"))
    check_branch(exe, 0x26EA0, 0x496CB0)
    check_bytes(exe, 0x496CB0, bytes.fromhex("55 41 57 41 56 41 55 41 54 56 57 53"))
    check_bytes(exe, 0x4AD2B0, bytes.fromhex(
        "55 41 56 56 57 53 48 83 ec 30 48 8d 6c 24 30 48 c7 45 f8 fe ff ff ff 48 8b 02 48 85"))
    check_bytes(exe, 0x4AD300, bytes.fromhex(f"0f b7 81 {CLASS_METHOD_COUNT:02x} 00 00 00"))
    check_bytes(exe, 0x4AD30C, bytes.fromhex(f"48 83 b9 {CLASS_METHODS:02x} 00 00 00 00"))
    check_branch(exe, 0x36B80, 0x36B90)
    check_bytes(exe, 0x36B90, bytes.fromhex("55 41 56 56 57 53 48 83 ec 30 48 8d"))
    check_bytes(exe, 0x36C09, bytes.fromhex(f"8b bf {CLASS_PARENT:02x} 00 00 00 48 85 ff 74 0c 48 8b 05"))
    check_rip(exe, 0x36C14, 7, 0x5A56E30)
    check_bytes(exe, 0x36C1B, bytes.fromhex("48 03 38"))

    check_bytes(exe, 0x4A5090, bytes.fromhex("89 15"))
    check_rip(exe, 0x4A5090, 6, 0x5A57290)
    check_bytes(exe, 0x4A50A7, bytes.fromhex("41 b8 48 00 00 00"))
    check_bytes(exe, 0x4A5135, bytes.fromhex("48 83 c1 48"))
    check_bytes(exe, 0x4A513E, bytes.fromhex("48 89 05"))
    check_rip(exe, 0x4A513E, 7, 0x5A57298)
    check_bytes(exe, 0x4A5711, bytes.fromhex(
        "48 b8 c4 a6 d3 7c 31 38 17 5b 48 01 f8 49 89 44 f6 18"))
    check_bytes(exe, 0x4A515C, bytes.fromhex("89 05"))
    check_rip(exe, 0x4A515C, 6, 0x5A572A0)
    check_bytes(exe, 0x4A516C, bytes.fromhex("41 b8 50 00 00 00"))
    check_bytes(exe, 0x4A520B, bytes.fromhex("48 89 05"))
    check_rip(exe, 0x4A520B, 7, 0x5A572A8)
    check_bytes(exe, 0x4A5AFF, bytes.fromhex("49 b8 aa be 66 6a 7c 2f 4b 31 4c 31 c2"))
    check_bytes(exe, 0x4A5B80, bytes.fromhex(
        "48 b9 cb 9e 07 5a 06 43 68 72 48 01 c8 49 89 44 34 28"))

    print("0x1d0b0c0: init wrapper calls runtime initialization at 0x1d0b0f0")
    print("0x1d0b207: runtime initialization loads mscorlib.dll and stores its image, "
          "decoded with key 0x314b2f7c6a66beaa, at RVA 0x5a57a28")
    print("0x4b81c0: returns the global at RVA 0x5a57a28; corlib-image getter")
    print("0x52ee0: xors assembly+0x48 with the image-pointer key 0x314b2f7c6a66beaa; assembly-to-image getter")
    print("0x49290: return type is method extension+0x00 plus 0xadc9400d8cee3afe, "
          "falling back to the metadata decoder at 0x12540")
    print("0x4ad980: name is method extension+0x10 xor 0x7eb6c25747756e12, "
          "falling back to the metadata decoder at 0x224d0")
    print("0x224d0: the name fallback seeds a new 0x18-byte extension with the encoded nulls "
          "0x5236bff27311c502, 0x68b2a2c47d28b4df and 0x7eb6c25747756e12")
    print("0x492c0: parameter array is method extension+0x08 plus 0x974d5d3b82d74b21, "
          "falling back to 0x129e0; the parameter type is +0x00 of a 24-byte record")
    print("0x2063ce0: the parameter name is +0x08 of the same 24-byte record")
    print("0x4b82f0/0x4b8310: is-generic is bit 0x08 of MethodInfo+0x2f; parameter count is the byte at +0x2e")
    print("0x20501c0: static field value getter jumps to 0x5e140")
    print("0x4ad3f0/0x2f3a0/0x4b8410/0x4ad570: GC handle new, new-weak (jumps to 0x4a1270), get-target and free")
    print("0x2050280/0x2050290/0x4b8330: unbox returns object+0x10, value box jumps to 0x471870, "
          "string chars returns string+0x14")
    print("0x4ad9b0: runtime invoke reads the value-type bit at class+0xc8, runs the class constructor "
          "through 0x468e20, and calls 0x485520")
    print("0x485520: invoke worker loads the invoker at MethodInfo+0x18 and calls it")
    print("0x4b6a80: string_new_utf16 stores the length at string+0x10 and copies the characters "
          "to string+0x14 with memcpy 0x1d04370")
    print("0x150dd410: UnitySynchronizationContext.ExecuteTasks prologue; "
          f"method pointer {EXECUTE_TASKS_METHOD_INDEX} points at it")
    print("0x468e20: runtime static-constructor initializer checks class+0xc7, invokes the cctor "
          "through 0x485520, and references the type-initializer error")
    print("0x18f0: class setup tests the initialized bit 0x01 at class+0xc9, recurses on the parent "
          "at class+0xb0, sets up interfaces (0x28a10), methods (0x498530) and the vtable (0x4826c0), "
          "writes vtable entries at class+0xd0, and sets the initialized bit")
    print("0x498530: method setup allocates 0x38-byte MethodInfo records and stores the class at +0x08 "
          "and the metadata index at +0x20")
    print("0x28a10: interface setup allocates definition+0x44 8-byte entries and stores them at class+0x18")
    print("0x49347b: object allocation passes the class and the address of a local metadata-lock slot "
          "to 0x18f0 under a critical section")
    print("0x3530: class setup uses the same lock-slot pattern around 0x47f6a0")
    print("0x48278a: vtable builder copies the parent vtable from class+0xd0 in 8-byte slots, "
          "counted by the u16 at class+0xbe")
    print("0x4ae518/0x4ae5c8: class creation stores the class's own 32-bit offset at +0xac (element class) "
          "and +0xa0 (cast class), and its parent's at +0xb0")
    print("0x4998b3: is_subclass_of reads the depth byte at class+0xc4 and the hierarchy array at class+0x60")
    print("0x481b9a: virtual dispatch reads MethodInfo flags at +0x2a and the vtable slot at +0x2c")
    print("0x4b8260: returns the first pointer from its argument; class-to-image getter")
    print("0x49270: jumps to 0x490840, which tests class+0xc8 and decodes the namespace; class namespace getter")
    print("0x26ea0: jumps to the image, namespace and class-name lookup at 0x496cb0")
    print("0x4ad2b0: class method enumeration reads the count at class+0xc0 and the array at class+0x90")
    print("0x36b80: field-name lookup jumps to 0x36b90, which follows the 32-bit relative parent link "
          "at class+0xb0 from the class base at RVA 0x5a56e30")
    print("0x4a5090/0x4a513e: store the image count and image-array pointer at RVAs 0x5a57290/0x5a57298")
    print("0x4a50a7: allocates 0x48-byte image records")
    print("0x4a5711: stores the image name pointer plus 0x5b1738317cd3a6c4 at image+0x18")
    print("0x4a515c/0x4a520b: store the assembly count and array pointer at RVAs 0x5a572a0/0x5a572a8")
    print("0x4a516c: allocates 0x50-byte assembly records")
    print("0x4a5aff: stores the assembly image pointer xor 0x314b2f7c6a66beaa at assembly+0x48")
    print("0x4a5b80: stores the assembly name pointer plus 0x726843065a079ecb at assembly+0x28")
    print("Static checks passed.")


if __name__ == "__main__":
    main()
