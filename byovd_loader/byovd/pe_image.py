"""Bounded PE32+ file inspection, without executing an image or mapping it."""

from __future__ import annotations

from pathlib import Path
import struct


class PEFormatError(ValueError):
    pass


class ExecutableImage:
    def __init__(self, path: str):
        self.path = Path(path)
        self.data = self.path.read_bytes()
        data = self.data
        if len(data) < 0x40 or data[:2] != b"MZ":
            raise PEFormatError(f"Not a PE image: {path}")
        nt = int.from_bytes(data[0x3c:0x40], "little")
        if not 0x40 <= nt <= len(data) - 0x108:
            raise PEFormatError("Invalid NT-header offset")
        if data[nt:nt + 4] != b"PE\0\0":
            raise PEFormatError("Missing NT signature")
        if int.from_bytes(data[nt + 4:nt + 6], "little") != 0x8664:
            raise PEFormatError("Only AMD64 PE images are supported")
        optional_size = int.from_bytes(data[nt + 0x14:nt + 0x16], "little")
        optional = nt + 0x18
        if optional_size < 0x70 or optional + optional_size > len(data):
            raise PEFormatError("Invalid optional header")
        if int.from_bytes(data[optional:optional + 2], "little") != 0x20b:
            raise PEFormatError("Only PE32+ images are supported")
        section_alignment = int.from_bytes(data[optional + 0x20:optional + 0x24], "little")
        if section_alignment != 0x1000:
            raise PEFormatError(
                f"Unexpected section alignment {section_alignment:#x} in {path} at {optional + 0x20:#x}")
        self.size_of_image = int.from_bytes(data[optional + 0x38:optional + 0x3c], "little")
        if not 0x1000 <= self.size_of_image <= 0x20000000:
            raise PEFormatError("Invalid image size")
        self._image_base = int.from_bytes(data[optional + 0x18:optional + 0x20], "little")
        self._optional = optional
        self._data_directories = int.from_bytes(data[optional + 0x6c:optional + 0x70], "little")
        if self._data_directories > (optional_size - 0x70) // 8:
            raise PEFormatError("Data directories exceed the optional header")
        self.code_directory = None
        if self._data_directories > 3:
            rva, size = self.directory(3)
            if size:
                self.code_directory = (rva, size)

    def directory(self, index: int) -> tuple[int, int]:
        if not 0 <= index < self._data_directories:
            return 0, 0
        offset = self._optional + 0x70 + index * 8
        return tuple(int.from_bytes(self.data[offset + step:offset + step + 4], "little")
                     for step in (0, 4))

    def verify_directory(self, index: int, minimum_size: int) -> tuple[int, int]:
        rva, size = self.directory(index)
        if not rva or not minimum_size <= size <= self.size_of_image - rva:
            raise PEFormatError(f"Invalid image directory {index}")
        self.offset(rva, size)
        return rva, size

    def offset(self, rva: int, size: int = 1) -> int:
        data = self.data
        if size < 0 or not 0 <= rva <= self.size_of_image - size:
            raise PEFormatError(f"Out-of-image RVA {rva:#x}")
        count = int.from_bytes(data[self._optional - 0x12:self._optional - 0x10], "little")
        if count > 96:
            raise PEFormatError("Too many image sections")
        section_table = self._optional + int.from_bytes(
            data[self._optional - 4:self._optional - 2], "little")
        if section_table + count * 40 > len(data):
            raise PEFormatError("Truncated section table")
        for index in range(count):
            offset = section_table + index * 40
            virtual_size, virtual_address, raw_size, raw_offset = [
                int.from_bytes(data[offset + pos:offset + pos + 4], "little")
                for pos in (8, 12, 16, 20)
            ]
            if raw_offset + raw_size > len(data):
                raise PEFormatError("Section exceeds the file")
            if virtual_address <= rva and rva + size <= virtual_address + raw_size:
                return raw_offset + rva - virtual_address
            if virtual_address + raw_size < virtual_address + virtual_size:
                available = virtual_address + virtual_size - rva
                if rva + size <= virtual_address + virtual_size and size <= available:
                    raise PEFormatError("Requested RVAs are zero-filled, not file content")
        raise PEFormatError(f"No file-backed section for RVA {rva:#x}")

    def read_rva(self, rva: int, size: int) -> bytes:
        offset = self.offset(rva, size)
        return self.data[offset:offset + size]

    def export_offset(self, name: str) -> int:
        """Resolve one non-forwarded export without accepting BSS symbols."""
        if not name or not name.isascii():
            raise ValueError("Export name must be printable ASCII")
        encoded = name.encode("ascii")
        rva, size = self.verify_directory(0, 40)
        table = self.read_rva(rva, 40)
        counts = struct.unpack("<IIIIIIIIII", table)
        number_functions, number_names = counts[5:7]
        functions, names, ordinals = counts[7:10]
        if not 0 < number_names <= 0x100000 or not 0 < number_functions <= 0x100000:
            raise PEFormatError("Invalid export-array sizes")
        self.read_rva(functions, number_functions * 4)
        self.read_rva(names, number_names * 4)
        self.read_rva(ordinals, number_names * 2)
        low = 0
        high = number_names
        while low < high:
            middle = (low + high) // 2
            name_rva = int.from_bytes(self.read_rva(names + middle * 4, 4), "little")
            start = self.offset(name_rva)
            end = self.data.find(b"\0", start, start + 256)
            if end < 0:
                raise PEFormatError("Unterminated export name")
            candidate = self.data[start:end]
            if candidate == encoded:
                ordinal = int.from_bytes(
                    self.read_rva(ordinals + middle * 2, 2), "little")
                if ordinal >= number_functions:
                    raise PEFormatError(
                        f"Ordinal {ordinal:#x} outside {number_functions:#x} entries for {name}")
                function_rva = int.from_bytes(
                    self.read_rva(functions + ordinal * 4, 4), "little")
                if rva <= function_rva < rva + size:
                    raise PEFormatError(f"Forwarded export {name}")
                # Access exactly the exported address, not uninitialized BSS.
                self.offset(function_rva)
                return function_rva
            if candidate < encoded:
                low = middle + 1
            else:
                high = middle
        raise PEFormatError(f"Export absent: {name}")
