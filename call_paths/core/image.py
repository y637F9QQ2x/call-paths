"""What kind of image a file is (executable, shared library, object), read from its header.

Call Paths uses this to decide which function symbols are real exports.  In an
unstripped ELF or Mach-O executable nearly every non-static function has a
global symbol (from ``.symtab`` or the ``nlist`` table): those are not entry
points of the program, so they are only treated as exports in shared
libraries, DLLs and object files.  A PE file's global function symbols come
from its export directory, so they are exports in executables as well.

:func:`classify_image` reads the file through a ``read(offset, length)``
callback.  Every read is bounds-checked; a header that is too short or
inconsistent raises :class:`ParseError`, a format it does not know gives
:data:`UNKNOWN_IMAGE`.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Callable

from .errors import ParseError

__all__ = [
    "FORMAT_ELF",
    "FORMAT_MACHO",
    "FORMAT_PE",
    "IMAGE_EXECUTABLE",
    "IMAGE_KINDS",
    "IMAGE_LIBRARY",
    "IMAGE_OBJECT",
    "MAX_FAT_SLICES",
    "MAX_HEADER_OFFSET",
    "MAX_PROGRAM_HEADERS",
    "MAX_PROGRAM_HEADER_SIZE",
    "ImageInfo",
    "UNKNOWN_IMAGE",
    "classify_image",
    "global_symbols_are_exports",
]

FORMAT_ELF = "ELF"
FORMAT_PE = "PE"
FORMAT_MACHO = "Mach-O"

IMAGE_EXECUTABLE = "executable"
IMAGE_LIBRARY = "library"
IMAGE_OBJECT = "object"
IMAGE_KINDS = (IMAGE_EXECUTABLE, IMAGE_LIBRARY, IMAGE_OBJECT)

MAX_HEADER_OFFSET = 1 << 40
"""Largest file offset a header may point to (larger values are corrupt)."""
MAX_PROGRAM_HEADERS = 4096
MAX_PROGRAM_HEADER_SIZE = 1024
MAX_DYNAMIC_ENTRIES = 8192
MAX_FAT_SLICES = 32

ReadFunction = Callable[[int, int], bytes]

# ELF
_ET_REL, _ET_EXEC, _ET_DYN = 1, 2, 3
_PT_DYNAMIC, _PT_INTERP = 2, 3
_DT_NULL, _DT_SONAME, _DT_FLAGS_1 = 0, 14, 0x6FFFFFFB
_DF_1_PIE = 0x08000000
# PE
_IMAGE_FILE_DLL = 0x2000
# Mach-O
_MH_OBJECT, _MH_EXECUTE, _MH_DYLINKER = 0x1, 0x2, 0x7
_MH_LIBRARIES = (0x6, 0x8, 0x9, 0xB)  # MH_DYLIB, MH_BUNDLE, MH_DYLIB_STUB, MH_KEXT_BUNDLE
_MACHO_MAGICS = (
    (b"\xce\xfa\xed\xfe", "<"), (b"\xcf\xfa\xed\xfe", "<"), (b"\xfe\xed\xfa\xce", ">"), (b"\xfe\xed\xfa\xcf", ">"),
)
_FAT_MAGIC, _FAT_MAGIC_64 = b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf"


@dataclass(frozen=True)
class ImageInfo:
    """The file format (``"ELF"``, ``"PE"``, ``"Mach-O"`` or ``""``) and kind of an image.

    ``kind`` is one of :data:`IMAGE_KINDS`, or ``""`` when it is not known.
    ``reason`` says in a few words how the kind was decided.
    """

    format: str = ""
    kind: str = ""
    reason: str = ""

    @property
    def known(self) -> bool:
        return bool(self.kind)

    def describe(self) -> str:
        """``"ELF executable"``, ``"PE library"``, ... or ``"file of unknown type"``."""
        if not self.kind:
            return f"{self.format} file of unknown type" if self.format else "file of unknown type"
        noun = self.kind
        if self.kind == IMAGE_LIBRARY:
            noun = "DLL" if self.format == FORMAT_PE else "shared library"
        elif self.kind == IMAGE_OBJECT:
            noun = "object file"
        return f"{self.format} {noun}" if self.format else noun


UNKNOWN_IMAGE = ImageInfo()


def global_symbols_are_exports(info: ImageInfo) -> bool:
    """Whether function symbols with global or weak binding are exports of ``info``'s file.

    They are in libraries, object files and PE files (whose global symbols are
    the export directory), and when the kind is unknown (nothing better is
    available).  In ELF and Mach-O executables they are ordinary functions.
    """
    if info.kind != IMAGE_EXECUTABLE:
        return True
    return info.format not in (FORMAT_ELF, FORMAT_MACHO)


class _Reader:
    def __init__(self, read: ReadFunction) -> None:
        self._read = read

    def bytes(self, offset: int, length: int, what: str) -> bytes:
        if offset < 0 or offset > MAX_HEADER_OFFSET or length < 0:
            raise ParseError(f"{what}: offset {offset:#x} is out of range")
        try:
            data = self._read(offset, length)
        except ParseError:
            raise
        except Exception as exc:
            raise ParseError(f"{what}: the file could not be read ({type(exc).__name__})") from None
        if not isinstance(data, (bytes, bytearray, memoryview)):
            raise ParseError(f"{what}: the reader returned {type(data).__name__}, not bytes")
        data = bytes(data)
        if len(data) < length:
            raise ParseError(f"{what}: the file ends {length - len(data)} bytes early")
        return data[:length]

    def unpack(self, fmt: str, offset: int, what: str) -> tuple:
        return struct.unpack(fmt, self.bytes(offset, struct.calcsize(fmt), what))


def classify_image(read: ReadFunction) -> ImageInfo:
    """The :class:`ImageInfo` of the file ``read(offset, length)`` returns bytes of.

    ``read`` may return fewer bytes than asked for at the end of the file.
    Raises :class:`ParseError` for a recognised but truncated or inconsistent
    header; returns :data:`UNKNOWN_IMAGE` for other formats.
    """
    reader = _Reader(read)
    try:
        magic = reader.bytes(0, 4, "header")
    except ParseError:
        return UNKNOWN_IMAGE  # shorter than any header we know
    if magic == b"\x7fELF":
        return _classify_elf(reader)
    if magic[:2] == b"MZ":
        return _classify_pe(reader)
    order = _macho_order(magic)
    if order:
        return _classify_macho(reader, 0, order)
    if magic in (_FAT_MAGIC, _FAT_MAGIC_64):
        return _classify_fat(reader, magic == _FAT_MAGIC_64)
    return UNKNOWN_IMAGE


# ---------------------------------------------------------------------- ELF


def _classify_elf(reader: _Reader) -> ImageInfo:
    ident_class, ident_data = reader.unpack("BB", 4, "ELF identification")
    if ident_class not in (1, 2) or ident_data not in (1, 2):
        raise ParseError(f"ELF header: unsupported class {ident_class} or data encoding {ident_data}")
    wide = ident_class == 2
    order = "<" if ident_data == 1 else ">"
    (e_type,) = reader.unpack(order + "H", 16, "ELF header")
    if e_type == _ET_REL:
        return ImageInfo(FORMAT_ELF, IMAGE_OBJECT, "relocatable object (ET_REL)")
    if e_type == _ET_EXEC:
        return ImageInfo(FORMAT_ELF, IMAGE_EXECUTABLE, "ET_EXEC")
    if e_type != _ET_DYN:
        return ImageInfo(FORMAT_ELF, "", f"ELF type {e_type}")
    if wide:
        (phoff,) = reader.unpack(order + "Q", 32, "ELF header")
        phentsize, phnum = reader.unpack(order + "HH", 54, "ELF header")
        minimum = 56
    else:
        (phoff,) = reader.unpack(order + "I", 28, "ELF header")
        phentsize, phnum = reader.unpack(order + "HH", 42, "ELF header")
        minimum = 32
    if phnum == 0:
        return ImageInfo(FORMAT_ELF, IMAGE_LIBRARY, "ET_DYN without program headers")
    if not minimum <= phentsize <= MAX_PROGRAM_HEADER_SIZE:
        raise ParseError(f"ELF header: program header entries of {phentsize} bytes (expected {minimum} to "
                         f"{MAX_PROGRAM_HEADER_SIZE})")
    if phnum > MAX_PROGRAM_HEADERS:
        raise ParseError(f"ELF header: more than {MAX_PROGRAM_HEADERS} program headers")
    table = reader.bytes(phoff, phnum * phentsize, "ELF program headers")
    # p_type, then p_offset and p_filesz (Elf64_Phdr: offset 8 and 32; Elf32_Phdr: offset 4 and 16)
    layout = order + ("I4xQ16xQ" if wide else "II8xI")
    interp = False
    dynamic: tuple[int, int] | None = None
    for base in range(0, len(table), phentsize):
        p_type, p_offset, p_filesz = struct.unpack_from(layout, table, base)
        if p_type == _PT_INTERP:
            interp = True
        elif p_type == _PT_DYNAMIC and dynamic is None:
            dynamic = (p_offset, p_filesz)
    soname = pie = False
    if dynamic is not None:
        soname, pie = _elf_dynamic_flags(reader, order, wide, *dynamic)
    if pie:
        return ImageInfo(FORMAT_ELF, IMAGE_EXECUTABLE, "position-independent executable (DF_1_PIE)")
    if interp and not soname:
        return ImageInfo(FORMAT_ELF, IMAGE_EXECUTABLE, "position-independent executable (interpreter, no soname)")
    return ImageInfo(FORMAT_ELF, IMAGE_LIBRARY, "shared object (ET_DYN)")


def _elf_dynamic_flags(reader: _Reader, order: str, wide: bool, offset: int, size: int) -> tuple[bool, bool]:
    """``(has DT_SONAME, has DF_1_PIE)`` from the dynamic section at ``offset``."""
    entry = 16 if wide else 8
    count = min(size // entry, MAX_DYNAMIC_ENTRIES)
    data = reader.bytes(offset, count * entry, "ELF dynamic section")
    layout = order + ("qQ" if wide else "iI")
    soname = pie = False
    for tag, value in struct.iter_unpack(layout, data):
        if tag == _DT_NULL:
            break
        if tag == _DT_SONAME:
            soname = True
        elif tag == _DT_FLAGS_1 and value & _DF_1_PIE:
            pie = True
    return soname, pie


# ----------------------------------------------------------------------- PE


def _classify_pe(reader: _Reader) -> ImageInfo:
    (e_lfanew,) = reader.unpack("<I", 0x3C, "DOS header")
    signature = reader.bytes(e_lfanew, 4, "PE header")
    if signature != b"PE\x00\x00":
        return UNKNOWN_IMAGE  # a DOS (or NE/LE) program
    (characteristics,) = reader.unpack("<H", e_lfanew + 22, "COFF header")
    if characteristics & _IMAGE_FILE_DLL:
        return ImageInfo(FORMAT_PE, IMAGE_LIBRARY, "IMAGE_FILE_DLL")
    return ImageInfo(FORMAT_PE, IMAGE_EXECUTABLE, "no IMAGE_FILE_DLL flag")


# ------------------------------------------------------------------- Mach-O


def _macho_order(magic: bytes) -> str:
    """``"<"`` or ``">"`` for a thin Mach-O magic number, ``""`` for anything else."""
    for known, order in _MACHO_MAGICS:
        if magic == known:
            return order
    return ""


def _classify_macho(reader: _Reader, offset: int, order: str) -> ImageInfo:
    (filetype,) = reader.unpack(order + "I", offset + 12, "Mach-O header")
    if filetype == _MH_OBJECT:
        return ImageInfo(FORMAT_MACHO, IMAGE_OBJECT, "MH_OBJECT")
    if filetype in (_MH_EXECUTE, _MH_DYLINKER):
        return ImageInfo(FORMAT_MACHO, IMAGE_EXECUTABLE, "MH_EXECUTE" if filetype == _MH_EXECUTE else "MH_DYLINKER")
    if filetype in _MH_LIBRARIES:
        return ImageInfo(FORMAT_MACHO, IMAGE_LIBRARY, f"file type {filetype:#x}")
    return ImageInfo(FORMAT_MACHO, "", f"file type {filetype:#x}")


def _classify_fat(reader: _Reader, wide: bool) -> ImageInfo:
    """A universal binary: the kind its slices agree on (unknown if they differ)."""
    (count,) = reader.unpack(">I", 4, "universal header")
    if not 1 <= count <= MAX_FAT_SLICES:
        raise ParseError(f"universal header: {count} slices (expected 1 to {MAX_FAT_SLICES})")
    kinds = set()
    for index in range(count):
        where = f"universal slice {index}"
        if wide:
            (offset,) = reader.unpack(">Q", 8 + index * 32 + 8, where)
        else:
            (offset,) = reader.unpack(">I", 8 + index * 20 + 8, where)
        magic = reader.bytes(offset, 4, where)
        order = _macho_order(magic)
        if not order:
            raise ParseError(f"{where}: no Mach-O header at {offset:#x}")
        kinds.add(_classify_macho(reader, offset, order).kind)
    if len(kinds) == 1:
        kind = next(iter(kinds))
        return ImageInfo(FORMAT_MACHO, kind, f"universal binary of {count} slices")
    return ImageInfo(FORMAT_MACHO, "", "the slices of the universal binary differ")
