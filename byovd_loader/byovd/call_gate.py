"""One-thread, immediately restored kernel call gate via nt!NtAddAtom.

The caller supplies only file-validated export addresses. The gate never
creates a driver object, device, service registration, or page-table mapping.
"""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
from dataclasses import dataclass

from .dbutil import DBUtilError
from .winapi import kernel32, ntdll

c_void_p = ctypes.c_void_p


class CallGateError(RuntimeError):
    pass


class RestorationUncertain(CallGateError):
    pass


@dataclass(frozen=True)
class KernelCall:
    target: int
    gate: int
    target_bytes: bytes
    gate_bytes: bytes


class NtAddAtomCall:
    """A tiny gate, usable only by its owning user thread, inside ``run``."""

    def __init__(self, db):
        self.db = db
        self.state = "CLOSED"
        self._owner = None
        self._call = None
        self._nt_add_atom = ntdll.NtAddAtom
        self._nt_add_atom.restype = ctypes.c_uint64

    def validate_target(self, target: int, target_bytes: bytes) -> None:
        if len(target_bytes) < 0x40:
            raise CallGateError("Target needs a full validated prologue")
        if self.db.read(target, len(target_bytes)) != target_bytes:
            raise CallGateError(f"Target {target:#x} does not match its on-disk bytes")

    def open(self) -> None:
        if self.state != "CLOSED":
            raise CallGateError(f"Call gate is {self.state}")
        self.state = "OPEN"
        self._owner = kernel32.GetCurrentThreadId()

    def _restore(self, call: KernelCall, state: str) -> None:
        if self.db.read(call.gate, 8) != call.gate_bytes:
            raise RestorationUncertain("Refusing to overwrite a third-party NtAddAtom hook")
        try:
            self.db.write_u64(call.gate, int.from_bytes(call.gate_bytes, "little"))
        except (OSError, DBUtilError) as error:
            self.state = "UNCERTAIN"
            raise RestorationUncertain(f"Restore failed: {error}") from error
        if self.db.read(call.gate, 8) != call.gate_bytes:
            self.state = "UNCERTAIN"
            raise RestorationUncertain("NtAddAtom prologue read-back differs")
        if self.db.read(call.target, len(call.target_bytes)) != call.target_bytes:
            self.state = "UNCERTAIN"
            raise RestorationUncertain("Called target was modified")
        self.state = state

    def run(self, target: int, target_bytes: bytes, gate: int, gate_bytes: bytes,
            gate_readback: bytes, args: tuple[int, ...] = ()) -> int:
        if len(args) > 4 or any(not isinstance(arg, int) or not 0 <= arg < (1 << 64)
                                 for arg in args):
            raise CallGateError("Expected at most four uint64 arguments")
        if self.state != "OPEN" or kernel32.GetCurrentThreadId() != self._owner:
            raise CallGateError("Gate must be used by its opening user thread")
        self.validate_target(target, target_bytes)
        if gate & 7 or self.db.read(gate, len(gate_bytes)) != gate_bytes:
            raise CallGateError("NtAddAtom prologue is unaligned or changed")
        delta = target - (gate + 5)
        if not -(1 << 31) <= delta < (1 << 31):
            raise CallGateError("Target is outside the relative-jump range")
        patch = b"\xe9" + (delta & 0xffffffff).to_bytes(4, "little") + gate_bytes[5:8]
        call = KernelCall(target, gate, target_bytes, gate_bytes)
        self._call = call
        self.state = "INSTALLING"
        try:
            self.db.write_u64(gate, int.from_bytes(patch, "little"))
            if self.db.read(gate, 8) != patch or self.db.read(gate, len(gate_readback)) != gate_readback:
                raise CallGateError("NtAddAtom patch read-back failed")
            self.state = "CALLING"
            result = self._nt_add_atom(*args)
            self.state = "RESTORING"
            self._restore(call, "CLOSED")
            self._call = None
            return result
        except BaseException as error:
            if self.state not in ("UNCERTAIN", "CLOSED"):
                try:
                    self._restore(call, "CLOSED")
                except BaseException as restore_error:
                    raise RestorationUncertain(
                        f"Gate restoration failed after {error}: {restore_error}"
                    ) from restore_error
                finally:
                    self._call = None
            raise

    def close(self) -> None:
        if self.state != "CLOSED":
            raise CallGateError(f"Cannot close a {self.state} gate")


def read_only_thread(db, target: int, target_bytes: bytes,
                     gate: int, gate_bytes: bytes, gate_readback: bytes) -> int:
    """Read this thread's KTHREAD; no user pointers are dereferenced by it."""
    call = NtAddAtomCall(db)
    call.open()
    try:
        return call.run(target, target_bytes, gate, gate_bytes, gate_readback)
    finally:
        call.close()
