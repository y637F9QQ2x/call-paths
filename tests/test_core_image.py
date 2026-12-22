"""Telling executables from libraries by their file header (ELF, PE, Mach-O, universal binaries)."""

from __future__ import annotations

import os
import random
import struct
import time

import pytest

from call_paths.core.errors import ParseError
from call_paths.core.image import (
    FORMAT_ELF,
    FORMAT_MACHO,
    FORMAT_PE,
    IMAGE_EXECUTABLE,
    IMAGE_LIBRARY,
    IMAGE_OBJECT,
    MAX_FAT_SLICES,
    MAX_HEADER_OFFSET,
    MAX_PROGRAM_HEADERS,
    UNKNOWN_IMAGE,
    ImageInfo,
    classify_image,
    global_symbols_are_exports,
)

PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
DT_NEEDED, DT_SONAME, DT_FLAGS_1 = 1, 14, 0x6FFFFFFB
DF_1_NOW, DF_1_PIE = 0x1, 0x08000000


def reader(data: bytes):
    """A ``read(offset, length)`` over ``data`` that, like a view, returns less at the end of the file."""
    return lambda offset, length: data[offset : offset + length]


def classify(data: bytes) -> ImageInfo:
    return classify_image(reader(data))


def elf(e_type: int, *, wide: bool = True, big: bool = False, interp: bool = False,
        dynamic: list[tuple[int, int]] | None = None, phentsize: int | None = None, phnum: int | None = None,
        terminated: bool = True) -> bytes:
    """An ELF file with the given program headers (PT_LOAD, optional PT_INTERP and PT_DYNAMIC)."""
    order = ">" if big else "<"
    header_size, entry_size = (64, 56) if wide else (52, 32)
    headers = [(PT_LOAD, 0, 0)]
    if interp:
        headers.append((PT_INTERP, 0, 0))
    dynamic_offset = header_size + entry_size * (len(headers) + (1 if dynamic is not None else 0))
    dynamic_data = b""
    if dynamic is not None:
        layout = order + ("qQ" if wide else "iI")
        dynamic_data = b"".join(struct.pack(layout, tag, value) for tag, value in dynamic + ([(0, 0)] if terminated else []))
        headers.append((PT_DYNAMIC, dynamic_offset, len(dynamic_data)))
    table = b""
    for p_type, p_offset, p_filesz in headers:
        if wide:
            table += struct.pack(order + "IIQQQQQQ", p_type, 6, p_offset, 0, 0, p_filesz, p_filesz, 8)
        else:
            table += struct.pack(order + "IIIIIIII", p_type, p_offset, 0, 0, p_filesz, p_filesz, 6, 4)
    ident = b"\x7fELF" + bytes([2 if wide else 1, 2 if big else 1, 1]) + bytes(9)
    count = len(headers) if phnum is None else phnum
    size = entry_size if phentsize is None else phentsize
    if wide:
        rest = struct.pack(order + "HHIQQQIHHHHHH", e_type, 62, 1, 0, header_size, 0, 0, header_size, size, count,
                           64, 0, 0)
    else:
        rest = struct.pack(order + "HHIIIIIHHHHHH", e_type, 3, 1, 0, header_size, 0, 0, header_size, size, count,
                           40, 0, 0)
    head = ident + rest
    assert len(head) == header_size
    return head + table + dynamic_data


def pe(characteristics: int, *, e_lfanew: int = 0x80, signature: bytes = b"PE\x00\x00") -> bytes:
    data = bytearray(e_lfanew + 24)
    data[:2] = b"MZ"
    data[0x3C:0x40] = struct.pack("<I", e_lfanew)
    data[e_lfanew : e_lfanew + 4] = signature
    data[e_lfanew + 22 : e_lfanew + 24] = struct.pack("<H", characteristics)
    return bytes(data)


def macho(filetype: int, *, wide: bool = True, big: bool = False) -> bytes:
    magic = 0xFEEDFACF if wide else 0xFEEDFACE
    order = ">" if big else "<"
    return struct.pack(order + "IiiIIII", magic, 7, 3, filetype, 0, 0, 0) + (b"\x00" * 4 if wide else b"")


def fat(slices: list[bytes], *, wide: bool = False, count: int | None = None) -> bytes:
    entry = 32 if wide else 20
    offset = 4096
    table = b""
    body = b""
    for item in slices:
        if wide:
            table += struct.pack(">iiQQII", 7, 3, offset + len(body), len(item), 12, 0)
        else:
            table += struct.pack(">iiIII", 7, 3, offset + len(body), len(item), 12)
        body += item
    head = (b"\xca\xfe\xba\xbf" if wide else b"\xca\xfe\xba\xbe") + struct.pack(
        ">I", len(slices) if count is None else count
    )
    head += table
    assert len(head) == 8 + entry * len(slices)
    return head + b"\x00" * (offset - len(head)) + body


# ---------------------------------------------------------------------- ELF


@pytest.mark.parametrize("wide", [True, False])
@pytest.mark.parametrize("big", [False, True])
def test_elf_types(wide, big):
    assert classify(elf(2, wide=wide, big=big)) == ImageInfo(FORMAT_ELF, IMAGE_EXECUTABLE, "ET_EXEC")
    assert classify(elf(1, wide=wide, big=big)).kind == IMAGE_OBJECT
    assert classify(elf(4, wide=wide, big=big)) == ImageInfo(FORMAT_ELF, "", "ELF type 4")  # a core dump
    library = classify(elf(3, wide=wide, big=big, dynamic=[(DT_NEEDED, 1), (DT_SONAME, 5)]))
    assert library == ImageInfo(FORMAT_ELF, IMAGE_LIBRARY, "shared object (ET_DYN)")
    pie = classify(elf(3, wide=wide, big=big, interp=True, dynamic=[(DT_FLAGS_1, DF_1_PIE | DF_1_NOW)]))
    assert pie.kind == IMAGE_EXECUTABLE and "DF_1_PIE" in pie.reason


def test_elf_position_independent_executables_without_the_pie_flag():
    old_pie = classify(elf(3, interp=True, dynamic=[(DT_NEEDED, 1), (DT_FLAGS_1, DF_1_NOW)]))
    assert old_pie.kind == IMAGE_EXECUTABLE and "no soname" in old_pie.reason
    assert classify(elf(3, interp=True)).kind == IMAGE_EXECUTABLE  # static PIE-like: interpreter, no dynamic
    # libc.so.6 has an interpreter too (it can be run), but it has a soname: a library.
    assert classify(elf(3, interp=True, dynamic=[(DT_SONAME, 1)])).kind == IMAGE_LIBRARY
    assert classify(elf(3, dynamic=[])).kind == IMAGE_LIBRARY
    assert classify(elf(3, phnum=0)) == ImageInfo(FORMAT_ELF, IMAGE_LIBRARY, "ET_DYN without program headers")


def test_elf_dynamic_section_without_terminator():
    assert classify(elf(3, interp=True, dynamic=[(DT_SONAME, 1)], terminated=False)).kind == IMAGE_LIBRARY
    assert classify(elf(3, interp=True, dynamic=[(DT_NEEDED, 1)], terminated=False)).kind == IMAGE_EXECUTABLE


def test_elf_dynamic_scan_stops_at_dt_null():
    data = bytearray(elf(3, interp=True, dynamic=[(DT_NEEDED, 1)]))
    # A DT_SONAME after the DT_NULL terminator is not part of the section.
    data += struct.pack("<qQ", DT_SONAME, 1)
    assert classify(bytes(data)).kind == IMAGE_EXECUTABLE


@pytest.mark.parametrize(
    "data, message",
    [
        (b"\x7fELF\x03\x01" + bytes(58), "unsupported class 3"),
        (b"\x7fELF\x02\x03" + bytes(58), "data encoding 3"),
        (b"\x7fELF\x02\x01" + bytes(8), "ELF header: the file ends"),
        (elf(3, phentsize=8), "program header entries of 8 bytes"),
        (elf(3, phentsize=4096), "program header entries of 4096 bytes"),
        (elf(3, phnum=MAX_PROGRAM_HEADERS + 1), f"more than {MAX_PROGRAM_HEADERS} program headers"),
        (elf(3, phnum=40), "ELF program headers: the file ends"),
        (elf(3, dynamic=[(DT_SONAME, 1)])[:-8], "ELF dynamic section: the file ends"),
    ],
)
def test_malformed_elf_headers_raise_parse_errors(data, message):
    with pytest.raises(ParseError, match=message):
        classify(data)


# ----------------------------------------------------------------------- PE


def test_pe_executables_and_dlls():
    assert classify(pe(0x0102)) == ImageInfo(FORMAT_PE, IMAGE_EXECUTABLE, "no IMAGE_FILE_DLL flag")
    assert classify(pe(0x2102)) == ImageInfo(FORMAT_PE, IMAGE_LIBRARY, "IMAGE_FILE_DLL")
    assert classify(pe(0x0102, signature=b"NE\x00\x00")) == UNKNOWN_IMAGE  # a 16-bit program
    with pytest.raises(ParseError, match="COFF header: the file ends"):
        classify(pe(0x2102)[:-2])
    with pytest.raises(ParseError, match="PE header: the file ends"):
        classify(pe(0, e_lfanew=0x40)[:0x3C] + struct.pack("<I", 0xFFFFFFF0))
    with pytest.raises(ParseError, match="DOS header"):
        classify(b"MZ" + bytes(10))


# ------------------------------------------------------------------- Mach-O


@pytest.mark.parametrize("wide", [True, False])
@pytest.mark.parametrize("big", [False, True])
def test_macho_file_types(wide, big):
    assert classify(macho(0x2, wide=wide, big=big)) == ImageInfo(FORMAT_MACHO, IMAGE_EXECUTABLE, "MH_EXECUTE")
    assert classify(macho(0x7, wide=wide, big=big)).reason == "MH_DYLINKER"
    assert classify(macho(0x1, wide=wide, big=big)).kind == IMAGE_OBJECT
    for library in (0x6, 0x8, 0x9, 0xB):
        assert classify(macho(library, wide=wide, big=big)).kind == IMAGE_LIBRARY
    assert classify(macho(0xA, wide=wide, big=big)) == ImageInfo(FORMAT_MACHO, "", "file type 0xa")  # dSYM
    with pytest.raises(ParseError, match="Mach-O header"):
        classify(macho(0x2, wide=wide, big=big)[:12])


def test_universal_binaries():
    both = fat([macho(0x2), macho(0x2, wide=False)])
    assert classify(both) == ImageInfo(FORMAT_MACHO, IMAGE_EXECUTABLE, "universal binary of 2 slices")
    assert classify(fat([macho(0x6)], wide=True)).kind == IMAGE_LIBRARY
    mixed = classify(fat([macho(0x2), macho(0x6)]))
    assert mixed == ImageInfo(FORMAT_MACHO, "", "the slices of the universal binary differ")
    assert classify(fat([macho(0xA)])).kind == ""
    with pytest.raises(ParseError, match="universal header: 0 slices"):
        classify(fat([], count=0))
    with pytest.raises(ParseError, match=f"expected 1 to {MAX_FAT_SLICES}"):
        classify(fat([macho(0x2)], count=MAX_FAT_SLICES + 1))  # also how a Java class file looks
    with pytest.raises(ParseError, match="universal slice 0: no Mach-O header"):
        classify(fat([b"\x7fELF" + bytes(60)]))
    with pytest.raises(ParseError, match="universal slice 1"):
        classify(fat([macho(0x2)], count=2))


# ------------------------------------------------------------------ general


@pytest.mark.parametrize("data", [b"", b"\x7fEL", b"\x00" * 64, b"#!/bin/sh\n", b"\xca\xfe"])
def test_other_and_short_files_are_unknown(data):
    assert classify(data) == UNKNOWN_IMAGE
    assert not classify(data).known


def test_reader_failures_become_parse_errors():
    def broken(offset, length):
        if offset == 0:
            return b"\x7fELF\x02\x01"
        raise OSError("gone")

    with pytest.raises(ParseError, match=r"could not be read \(OSError\)"):
        classify_image(broken)

    def wrong_type(offset, length):
        return b"MZ\x00\x00" if offset == 0 else "text"

    with pytest.raises(ParseError, match="returned str, not bytes"):
        classify_image(wrong_type)

    def nested(offset, length):
        if offset == 0:
            return bytearray(b"\x7fELF")
        raise ParseError("inner")

    with pytest.raises(ParseError, match="^inner$"):
        classify_image(nested)
    assert classify_image(lambda offset, length: memoryview(macho(0x2))[offset : offset + length]).known


def test_negative_offsets_are_rejected():
    data = bytearray(elf(3))
    data[32:40] = struct.pack("<q", -64)  # e_phoff read as unsigned is huge
    with pytest.raises(ParseError, match="out of range"):
        classify(bytes(data))
    data[32:40] = struct.pack("<Q", MAX_HEADER_OFFSET)  # the largest accepted offset, past the end here
    with pytest.raises(ParseError, match="the file ends"):
        classify(bytes(data))

def test_descriptions():
    assert ImageInfo(FORMAT_ELF, IMAGE_EXECUTABLE).describe() == "ELF executable"
    assert ImageInfo(FORMAT_ELF, IMAGE_LIBRARY).describe() == "ELF shared library"
    assert ImageInfo(FORMAT_PE, IMAGE_LIBRARY).describe() == "PE DLL"
    assert ImageInfo(FORMAT_MACHO, IMAGE_OBJECT).describe() == "Mach-O object file"
    assert ImageInfo(FORMAT_MACHO, "").describe() == "Mach-O file of unknown type"
    assert ImageInfo("", IMAGE_EXECUTABLE).describe() == "executable"
    assert UNKNOWN_IMAGE.describe() == "file of unknown type"


@pytest.mark.parametrize(
    "info, expected",
    [
        (ImageInfo(FORMAT_ELF, IMAGE_EXECUTABLE), False),  # .symtab globals are ordinary functions
        (ImageInfo(FORMAT_MACHO, IMAGE_EXECUTABLE), False),
        (ImageInfo(FORMAT_PE, IMAGE_EXECUTABLE), True),  # the export directory
        (ImageInfo(FORMAT_ELF, IMAGE_LIBRARY), True),
        (ImageInfo(FORMAT_PE, IMAGE_LIBRARY), True),
        (ImageInfo(FORMAT_MACHO, IMAGE_OBJECT), True),
        (ImageInfo(FORMAT_ELF, ""), True),
        (UNKNOWN_IMAGE, True),
    ],
)
def test_which_global_symbols_are_exports(info, expected):
    assert global_symbols_are_exports(info) is expected


# --------------------------------------------------------------------- fuzzing

FUZZ_SEED = 1234
FUZZ_ITERATIONS = 3000


def fuzz_seeds() -> list[tuple[bytes, list[tuple[int, int, str]]]]:
    """Valid headers of every kind, each with the fields worth inflating: ``(offset, size, byte order)``."""
    seeds = []
    for wide in (True, False):
        for big in (False, True):
            order = ">" if big else "<"
            fields = [(32, 8, order), (54, 2, order), (56, 2, order)] if wide else [
                (28, 4, order), (42, 2, order), (44, 2, order)]
            table = 64 if wide else 52
            entry = 56 if wide else 32
            for index in range(3):  # p_offset and p_filesz of the first program headers
                base = table + index * entry
                fields += [(base + 8, 8, order), (base + 32, 8, order)] if wide else [
                    (base + 4, 4, order), (base + 16, 4, order)]
            seeds.append((elf(2, wide=wide, big=big), fields))
            seeds.append((elf(3, wide=wide, big=big, interp=True, dynamic=[(DT_NEEDED, 1), (DT_FLAGS_1, DF_1_PIE)]),
                          fields))
            seeds.append((elf(3, wide=wide, big=big, dynamic=[(DT_SONAME, 1)]), fields))
            seeds.append((macho(0x2, wide=wide, big=big), [(12, 4, order)]))
    pe_fields = [(0x3C, 4, "<"), (0x80 + 22, 2, "<")]
    seeds.append((pe(0x0102), pe_fields))
    seeds.append((pe(0x2102), pe_fields))
    for wide in (False, True):
        entry = 32 if wide else 20
        fields = [(4, 4, ">")]
        for index in range(2):
            fields.append((8 + index * entry + 8, 8 if wide else 4, ">"))
        seeds.append((fat([macho(0x2), macho(0x6, wide=False)], wide=wide), fields))
    return seeds


def inflated(size: int, data_length: int, rng: random.Random) -> int:
    top = (1 << (8 * size)) - 1
    value = rng.choice([0, 1, 2, top, top - 1, top // 2 + 1, data_length, data_length + 1, data_length - 1,
                        MAX_HEADER_OFFSET, MAX_HEADER_OFFSET + 1, MAX_PROGRAM_HEADERS, MAX_PROGRAM_HEADERS + 1,
                        MAX_FAT_SLICES, MAX_FAT_SLICES + 1, rng.randrange(top + 1)])
    return value & top


def mutate_image(data: bytes, fields: list[tuple[int, int, str]], seeds, rng: random.Random) -> bytes:
    buffer = bytearray(data)
    for _ in range(rng.randint(1, 4)):
        choice = rng.randrange(6)
        if choice == 0 and buffer:  # bit flip
            position = rng.randrange(len(buffer))
            buffer[position] ^= 1 << rng.randrange(8)
        elif choice == 1:  # truncation
            del buffer[rng.randrange(len(buffer) + 1):]
        elif choice == 2:  # splice in part of another header or random bytes
            other = rng.choice(seeds)[0] if rng.random() < 0.7 else bytes(rng.randrange(256) for _ in range(16))
            start = rng.randrange(len(other) + 1)
            piece = other[start : start + rng.randint(1, 64)]
            position = rng.randrange(len(buffer) + 1)
            buffer[position : position + rng.randint(0, len(piece))] = piece
        elif choice in (3, 4):  # an inflated length, count or offset field
            offset, size, order = rng.choice(fields)
            if offset + size <= len(buffer):
                value = inflated(size, len(buffer), rng)
                buffer[offset : offset + size] = value.to_bytes(size, "big" if order == ">" else "little")
        elif buffer:  # random overwrite
            position = rng.randrange(len(buffer))
            buffer[position : position + 4] = bytes(rng.randrange(256) for _ in range(4))
    return bytes(buffer)


def test_fuzz_classify_image():
    """Mutated headers only ever give an ImageInfo or a ParseError, and quickly."""
    rng = random.Random(FUZZ_SEED)
    seeds = fuzz_seeds()
    outcomes = {"info": 0, "error": 0}
    started = time.perf_counter()
    for _ in range(FUZZ_ITERATIONS):
        data, fields = rng.choice(seeds)
        mutated = mutate_image(data, fields, seeds, rng)
        try:
            info = classify(mutated)
        except ParseError:
            outcomes["error"] += 1
            continue
        assert isinstance(info, ImageInfo)
        assert info.kind in ("", IMAGE_EXECUTABLE, IMAGE_LIBRARY, IMAGE_OBJECT)
        outcomes["info"] += 1
    # Loose bound: only an algorithmic regression (a huge read, a hang) would come near it.
    elapsed = time.perf_counter() - started
    if os.environ.get("CALL_PATHS_PERF"):
        assert elapsed < 30.0
    assert outcomes["info"] and outcomes["error"]  # the mutations reach both outcomes
