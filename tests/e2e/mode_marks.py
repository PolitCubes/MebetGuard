#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 PolitCubes
"""Mode marks: the files the e2e tests of the guard's modes load (harness.py, mode_*_file_in_*).

Which files a guard lets into its process depends on the mode it was started in (config/README.md): the
common list and the list of that mode. The tests prove it on a running guard, so they need a file that
stands in one list only. The real ones (the launcher's Java, the client's natives) are not there on a
test machine; a mark stands in for them. It is a library with no code at all — the headers and one
read-only section holding a line of text — written here byte by byte, so its SHA-256 is known before
any build and the lists of the test build carry it:

    config/common/allow/hashes/mode-mark.test.txt      loads in every mode
    config/game/allow/hashes/mode-mark.test.txt        loads in the game's mode only
    config/launcher/allow/hashes/mode-mark.test.txt    loads in the launcher's mode only

A *.test.txt list is read for the test builds alone (tools/gen_config.py): the shipped guard knows none
of these files.

    python3 tests/e2e/mode_marks.py            the three lists as they must stand in config/
    python3 tests/e2e/mode_marks.py --check    exit code 1 when config/ says anything else
    python3 tests/e2e/mode_marks.py --write    put them there (after a change to this file)
"""
import hashlib
import pathlib
import struct
import sys

REPO = pathlib.Path(__file__).resolve().parents[2]

OWNERS = ("common", "game", "launcher")  # the list a mark stands in: config/<owner>/allow/hashes/
LIST_NAME = "mode-mark.test.txt"

# arch of the guard -> (PE machine type, 64-bit headers, the arch as the hash lists name it)
ARCHES = {
    "x64": (0x8664, True, "x86-64"),
    "x86": (0x014C, False, "x86"),
    "arm64": (0xAA64, True, "arm64"),
}

FILE_ALIGN = 0x200
SECTION_ALIGN = 0x1000


def file_name(owner):
    return "mebet-mode-mark-%s.dll" % owner


def build(owner, arch):
    """The bytes of the mark of `owner`'s list for a guard of `arch`: a DLL the Windows loader maps and
    that has nothing to run — no entry point, no imports, no executable section. The header fields are
    the ones the MSVC linker writes for such a library (link /DLL /NOENTRY over an object with data only)."""
    machine, wide, _ = ARCHES[arch]
    text = ("MebetGuard e2e mode mark: %s\n"
            "A test file. A library with no code; only the test build of the guard lists it.\n" % owner).encode("ascii")
    assert owner in OWNERS and len(text) <= FILE_ALIGN

    dos = b"MZ" + bytes(58) + struct.pack("<I", 0x40)  # e_lfanew: the PE header follows at once
    opt_size = 0xF0 if wide else 0xE0
    coff = struct.pack(
        "<HHIIIHH", machine, 1, 0, 0, 0, opt_size,
        0x0002 | 0x2000 | (0x0020 if wide else 0x0100))  # an image, a DLL; large addresses / 32-bit machine
    opt = struct.pack("<HBBIII", 0x20B if wide else 0x10B, 14, 0, 0, FILE_ALIGN, 0)  # no code, one block of data
    opt += struct.pack("<II", 0, SECTION_ALIGN)  # no entry point; BaseOfCode
    opt += struct.pack("<Q", 0x180000000) if wide else struct.pack("<II", SECTION_ALIGN, 0x10000000)  # ImageBase
    opt += struct.pack("<II", SECTION_ALIGN, FILE_ALIGN)
    minor = 2 if arch == "arm64" else 0  # 6.2 for arm64, 6.0 elsewhere — as the linker has it
    opt += struct.pack("<HHHHHHI", 6, minor, 0, 0, 6, minor, 0)  # OS version, image version, subsystem version
    opt += struct.pack("<IIIHH", 2 * SECTION_ALIGN, FILE_ALIGN, 0, 2,  # SizeOfImage, SizeOfHeaders, no checksum, GUI
                       # NX, any base (there is nothing to relocate); 64-bit: high addresses, x86: no SEH handlers
                       0x0100 | 0x0040 | (0x0020 if wide else 0x0400))
    opt += struct.pack("<QQQQ" if wide else "<IIII", 0x100000, 0x1000, 0x100000, 0x1000)  # stack, heap
    opt += struct.pack("<II", 0, 16) + bytes(16 * 8)  # sixteen data directories, all empty
    assert len(opt) == opt_size
    section = struct.pack("<8sIIIIIIHHI", b".rdata", len(text), SECTION_ALIGN, FILE_ALIGN, FILE_ALIGN,
                          0, 0, 0, 0, 0x40000040)  # initialized data, read-only
    headers = dos + b"PE\0\0" + coff + opt + section
    assert len(headers) <= FILE_ALIGN
    return headers.ljust(FILE_ALIGN, b"\0") + text.ljust(FILE_ALIGN, b"\0")


def list_text(owner):
    """config/<owner>/allow/hashes/mode-mark.test.txt, whole."""
    where = {"common": "every mode", "game": "the game's mode only", "launcher": "the launcher's mode only"}[owner]
    lines = [
        "# profile: e2e mode mark — a file of the tests, not of the game or the launcher",
        "# Read for the test builds only (the name ends in .test.txt): the shipped guard does not know it.",
        "# The library has no code; tests/e2e/mode_marks.py writes it and these rows (--write).",
        "# It loads in %s: tests/e2e/harness.py, the scenarios mode_*_file_in_*." % where,
        "# columns: sha256  size  os/arch  path",
    ]
    for arch in ("arm64", "x86-64", "x86"):
        key = next(a for a, v in ARCHES.items() if v[2] == arch)
        data = build(owner, key)
        lines.append("%s  %d  mustdie/%s  e2e/%s" % (hashlib.sha256(data).hexdigest(), len(data), arch, file_name(owner)))
    return "\n".join(lines) + "\n"


def list_path(owner):
    return REPO / "config" / owner / "allow" / "hashes" / LIST_NAME


def stale():
    """The lists of config/ that do not say what this file makes."""
    out = []
    for owner in OWNERS:
        p = list_path(owner)
        if not p.is_file() or p.read_text(encoding="utf-8") != list_text(owner):
            out.append(p)
    return out


def main(argv):
    if argv == ["--write"]:
        for owner in OWNERS:
            list_path(owner).write_text(list_text(owner), encoding="utf-8", newline="\n")
        return 0
    if argv == ["--check"]:
        bad = stale()
        for p in bad:
            print("%s: not what tests/e2e/mode_marks.py makes — run it with --write" % p.relative_to(REPO).as_posix())
        return 1 if bad else 0
    if argv:
        print(__doc__)
        return 2
    for owner in OWNERS:
        print("config/%s/allow/hashes/%s" % (owner, LIST_NAME))
        print(list_text(owner))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
