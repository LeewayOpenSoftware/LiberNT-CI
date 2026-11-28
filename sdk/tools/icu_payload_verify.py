#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Verify a LiberNT ICU payload's PE architecture, size and public exports."""

import argparse
import json
import struct
import sys
from pathlib import Path


MACHINES = {"i386": 0x014C, "amd64": 0x8664, "arm64": 0xAA64}


class PayloadError(ValueError):
    pass


def read_at(data, offset, size, description):
    if offset < 0 or offset + size > len(data):
        raise PayloadError(f"truncated {description}")
    return data[offset:offset + size]


def read_c_string(data, offset):
    if offset < 0 or offset >= len(data):
        raise PayloadError("export name points outside the image")
    end = data.find(b"\0", offset)
    if end < 0:
        raise PayloadError("unterminated export name")
    try:
        return data[offset:end].decode("ascii")
    except UnicodeDecodeError as error:
        raise PayloadError("non-ASCII export name") from error


def inspect_pe(path):
    data = path.read_bytes()
    if read_at(data, 0, 2, "DOS header") != b"MZ":
        raise PayloadError("missing MZ header")
    pe_offset = struct.unpack_from("<I", read_at(data, 0x3C, 4, "DOS header"))[0]
    if read_at(data, pe_offset, 4, "PE signature") != b"PE\0\0":
        raise PayloadError("missing PE signature")

    coff = read_at(data, pe_offset + 4, 20, "COFF header")
    machine, section_count, _, _, _, optional_size, _ = struct.unpack("<HHIIIHH", coff)
    optional_offset = pe_offset + 24
    optional = read_at(data, optional_offset, optional_size, "optional header")
    magic = struct.unpack_from("<H", optional)[0]
    directory_offset = 96 if magic == 0x10B else 112 if magic == 0x20B else None
    if directory_offset is None or directory_offset + 8 > len(optional):
        raise PayloadError(f"unsupported optional-header magic 0x{magic:04x}")
    export_rva, export_size = struct.unpack_from("<II", optional, directory_offset)
    if not export_rva or not export_size:
        raise PayloadError("image has no export directory")

    sections = []
    section_offset = optional_offset + optional_size
    for index in range(section_count):
        section = read_at(data, section_offset + index * 40, 40, "section table")
        _, virtual_size, virtual_address, raw_size, raw_offset = struct.unpack_from("<8sIIII", section)
        sections.append((virtual_address, max(virtual_size, raw_size), raw_offset, raw_size))

    def rva_to_offset(rva, size=1):
        for virtual_address, virtual_span, raw_offset, raw_size in sections:
            delta = rva - virtual_address
            if 0 <= delta and delta + size <= raw_size and delta + size <= virtual_span:
                return raw_offset + delta
        raise PayloadError(f"RVA 0x{rva:x} is not backed by section data")

    export_offset = rva_to_offset(export_rva, 40)
    export = read_at(data, export_offset, 40, "export directory")
    (_, _, _, _, _, _, _, name_count, _, names_rva, _) = struct.unpack("<IIHHIIIIIII", export)
    names_offset = rva_to_offset(names_rva, name_count * 4)
    names = set()
    for index in range(name_count):
        name_rva = struct.unpack_from("<I", data, names_offset + index * 4)[0]
        name = read_c_string(data, rva_to_offset(name_rva))
        if name in names:
            raise PayloadError(f"duplicate named export {name}")
        names.add(name)
    return machine, names, len(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dll", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--arch", choices=sorted(MACHINES), required=True)
    parser.add_argument("--release", required=True)
    parser.add_argument("--icu-version", required=True)
    parser.add_argument("--min-size", type=int, required=True)
    parser.add_argument("--export-count", type=int, required=True)
    parser.add_argument("--require-export", action="append", default=[])
    args = parser.parse_args()

    try:
        manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
        expected_manifest = {
            "name": "libernt-icu",
            "release": args.release,
            "arch": args.arch,
            "icu": args.icu_version,
        }
        for key, expected in expected_manifest.items():
            if manifest.get(key) != expected:
                raise PayloadError(f"manifest {key} is {manifest.get(key)!r}, expected {expected!r}")

        machine, exports, size = inspect_pe(args.dll)
        if machine != MACHINES[args.arch]:
            raise PayloadError(
                f"PE machine 0x{machine:04x}, expected 0x{MACHINES[args.arch]:04x} for {args.arch}")
        if size <= args.min_size:
            raise PayloadError(f"DLL is {size} bytes; expected more than {args.min_size}")
        if len(exports) != args.export_count:
            raise PayloadError(f"DLL has {len(exports)} named exports; expected {args.export_count}")
        missing = sorted(set(args.require_export) - exports)
        if missing:
            raise PayloadError("DLL lacks required exports: " + ", ".join(missing))
    except (OSError, json.JSONDecodeError, PayloadError, struct.error) as error:
        sys.exit(f"ICU payload verification failed: {error}")

    print(f"verified {args.arch} ICU payload: {size} bytes, {len(exports)} named exports")


if __name__ == "__main__":
    main()
