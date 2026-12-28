"""DBUtilDrv2.sys installation and kernel read/write interface.

The IOCTL request is METHOD_BUFFERED: a 0x18-byte head precedes
both functions' data, and both function and device use the DBUtil_2_5
name. Only the exact validated v2.5 PnP package is accepted. The driver
has no working service stop control; removal leaves its module loaded
until a boot with the removed service registration.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass
from typing import Self

from . import winapi

DEVICE_PATH = r"\\.\DBUtil_2_5"
IOCTL_READ = 0x9B0C1EC4
IOCTL_WRITE = 0x9B0C1EC8
IOCTL_PHYSICAL_READ = 0x9B0C1F40
IOCTL_PHYSICAL_WRITE = 0x9B0C1F44
PACKAGE_HASHES = {
    "2e6b339597a89e875f175023ed952aaac64e9d20d457bbc07acf1586e7fe2df8":
        "4e2aa67daab4c4acac3d6d13490f93d42516fa76b8fda87c880969fc793a3b42",
}


class DBUtilError(RuntimeError):
    pass


@dataclass
class _Installed:
    devinfo: int
    devinfo_data: object


class DBUtil:
    def __init__(self, sys_path: str, inf_path: str | None = None):
        self.sys_path = os.path.abspath(sys_path)
        self.inf_path = os.path.abspath(inf_path) if inf_path else \
            os.path.splitext(self.sys_path)[0] + ".inf"
        self._handle: int | None = None
        self._installed: _Installed | None = None

    def verify_package(self) -> None:
        digest = self.verify_hash()
        expected = PACKAGE_HASHES[digest]
        if not os.path.isfile(self.inf_path):
            raise DBUtilError(f"inf not found: {self.inf_path}")
        with open(self.inf_path, "rb") as f:
            if hashlib.sha256(f.read()).hexdigest() != expected:
                raise DBUtilError("Unverified DBUtil INF; refusing installation")

    def verify_hash(self) -> str:
        h = hashlib.sha256()
        with open(self.sys_path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        digest = h.hexdigest()
        if digest not in PACKAGE_HASHES:
            raise DBUtilError(
                f"{os.path.basename(self.sys_path)}: unknown SHA256 {digest}. "
                "Refusing to load an unverified driver binary.")
        return digest

    def install(self) -> None:
        self.verify_package()
        self._installed = _Installed(*winapi.install_driver(self.inf_path))

    def open(self) -> None:
        self._handle = winapi.create_file(DEVICE_PATH)

    def close(self) -> None:
        if self._handle is not None:
            winapi.close_handle(self._handle)
            self._handle = None

    def remove(self) -> None:
        if self._installed is not None:
            winapi.remove_driver(self._installed.devinfo,
                                 self._installed.devinfo_data)
            self._installed = None

    def __enter__(self) -> Self:
        self.install()
        try:
            self.open()
        except BaseException:
            self.remove()
            raise
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        try:
            self.close()
        finally:
            self.remove()

    def read(self, address: int, size: int) -> bytes:
        if not 0 < size <= 0x2000:
            raise ValueError("kernel-read requests are limited to 8192 bytes")
        buf = bytearray(0x18 + size)
        buf[8:16] = address.to_bytes(8, "little")
        winapi.device_io_control(self._handle, IOCTL_READ,
                                 buf, len(buf), out_buffer=buf)
        return bytes(buf[0x18:])

    def read_u64(self, address: int) -> int:
        return int.from_bytes(self.read(address, 8), "little")

    def read_exact(self, address: int, size: int) -> bytes:
        if size < 0:
            raise ValueError("size must not be negative")
        return b"".join(self.read(address + offset, min(size - offset, 0x1000))
                        for offset in range(0, size, 0x1000))

    def write(self, address: int, data: bytes) -> None:
        if not 0 < len(data) <= 0x2000:
            raise ValueError("kernel-write requests are limited to 8192 bytes")
        buf = bytearray(0x18 + len(data))
        buf[8:16] = address.to_bytes(8, "little")
        buf[0x18:] = data
        winapi.device_io_control(self._handle, IOCTL_WRITE,
                                 buf, len(buf), out_buffer=buf)

        # Prove a write or restore before failing: an error-free IOCTL can
        # still mean that this exact binary ignored the operation.
        verification = bytearray(0x18 + len(data))
        verification[8:16] = address.to_bytes(8, "little")
        winapi.device_io_control(self._handle, IOCTL_READ,
                                 verification, len(verification), out_buffer=verification)
        if verification[0x18:] != data:
            raise DBUtilError(f"kernel-write verification failed at {address:#x}")

    def write_u64(self, address: int, value: int) -> None:
        """One naturally aligned copy unit emitted by DBUtil's short memcpy."""
        if address & 7:
            raise ValueError("write_u64 requires 8-byte-aligned target memory")
        self.write(address, value.to_bytes(8, "little"))

    def physical_read(self, address: int, size: int) -> bytes:
        if not 0 < size <= 0x1000:
            raise ValueError("physical-read requests are limited to 4096 bytes")
        buf = bytearray(0x10 + size)
        buf[8:16] = address.to_bytes(8, "little")
        winapi.device_io_control(self._handle, IOCTL_PHYSICAL_READ,
                                 buf, len(buf), out_buffer=buf)
        return bytes(buf[0x10:])

    def physical_u64(self, address: int) -> int:
        return int.from_bytes(self.physical_read(address, 8), "little")

    def physical_read_exact(self, address: int, size: int) -> bytes:
        if size < 0:
            raise ValueError("size must not be negative")
        return b"".join(self.physical_read(address + offset, min(size - offset, 0x1000))
                        for offset in range(0, size, 0x1000))

    def physical_write(self, address: int, data: bytes) -> None:
        if not 0 < len(data) <= 0x1000:
            raise ValueError("physical-write requests are limited to 4096 bytes")
        buf = bytearray(0x10 + len(data))
        buf[8:16] = address.to_bytes(8, "little")
        buf[0x10:] = data
        winapi.device_io_control(self._handle, IOCTL_PHYSICAL_WRITE, buf, len(buf), out_buffer=buf)
        verification = bytearray(0x10 + len(data))
        verification[8:16] = address.to_bytes(8, "little")
        winapi.device_io_control(self._handle, IOCTL_PHYSICAL_READ,
                                 verification, len(verification), out_buffer=verification)
        if verification[0x10:] != data:
            raise DBUtilError(f"physical-write verification failed at {address:#x}")
