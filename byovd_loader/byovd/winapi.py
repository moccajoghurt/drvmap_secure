"""ctypes bindings for the Win32/ntdll APIs used by the loader."""

import ctypes
import ctypes.wintypes as wt
import sys
from dataclasses import dataclass

from ctypes import POINTER, byref, c_void_p, c_wchar_p, sizeof

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
newdev = ctypes.WinDLL("newdev", use_last_error=True)
setupapi = ctypes.WinDLL("setupapi", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")

# ---------------------------------------------------------------------------
# Device I/O
# ---------------------------------------------------------------------------

GENERIC_READ = 0x80000000
GENERIC_WRITE = 0x40000000
OPEN_EXISTING = 3
INVALID_HANDLE_VALUE = c_void_p(-1).value

kernel32.CreateFileW.restype = wt.HANDLE
kernel32.CreateFileW.argtypes = [c_wchar_p, wt.DWORD, wt.DWORD, c_void_p,
                                 wt.DWORD, wt.DWORD, wt.HANDLE]
kernel32.DeviceIoControl.argtypes = [wt.HANDLE, wt.DWORD, c_void_p, wt.DWORD,
                                     c_void_p, wt.DWORD, POINTER(wt.DWORD), c_void_p]
kernel32.CloseHandle.argtypes = [wt.HANDLE]


def create_file(path: str) -> int:
    h = kernel32.CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, None,
                             OPEN_EXISTING, 0, None)
    if h in (None, INVALID_HANDLE_VALUE):
        raise OSError(ctypes.get_last_error(), f"CreateFileW({path}) failed")
    return h


def device_io_control(handle: int, ioctl: int, in_buf: bytes | bytearray,
                      out_len: int, out_buffer: bytearray | None = None) -> bytes:
    if out_buffer is not None:
        if in_buf is not out_buffer or len(in_buf) != out_len:
            raise ValueError("Overlapped IOCTL needs identical input and output buffers")
    elif len(in_buf) != out_len:
        raise ValueError("Overlapped IOCTL needs identical input/output sizes")
    buf = in_buf if out_buffer is None else out_buffer
    if not buf:
        raise ValueError("IOCTL request must not be empty")
    if out_buffer is None:
        out_len = 0
    ctl_buf = (ctypes.c_char * out_len)()
    ctypes.memmove(ctl_buf, bytes(buf), len(buf))
    returned = wt.DWORD(0)
    ok = kernel32.DeviceIoControl(handle, ioctl, ctl_buf, len(buf),
                                  ctl_buf, out_len, byref(returned), None)
    if not ok:
        raise OSError(ctypes.get_last_error(),
                      f"DeviceIoControl(0x{ioctl:08X}) failed")
    if returned.value > out_len:
        raise OSError(f"DeviceIoControl returned {returned.value} > {out_len}")
    if out_buffer is not None:
        out_buffer[:] = bytes(ctl_buf)
    return bytes(ctl_buf)[:returned.value]


def close_handle(handle: int) -> None:
    kernel32.CloseHandle(handle)


# ---------------------------------------------------------------------------
# Service control manager
# ---------------------------------------------------------------------------

SC_MANAGER_ALL_ACCESS = 0xF003F
SERVICE_ALL_ACCESS = 0xF01FF
SERVICE_KERNEL_DRIVER = 0x00000001
SERVICE_DEMAND_START = 3
SERVICE_ERROR_IGNORE = 0

advapi32.OpenSCManagerW.restype = wt.SC_HANDLE
advapi32.OpenSCManagerW.argtypes = [c_wchar_p, c_wchar_p, wt.DWORD]
advapi32.CreateServiceW.restype = wt.SC_HANDLE
advapi32.CreateServiceW.argtypes = [wt.SC_HANDLE, c_wchar_p, c_wchar_p, wt.DWORD,
                                    wt.DWORD, wt.DWORD, wt.DWORD, c_wchar_p,
                                    c_wchar_p, POINTER(wt.DWORD), c_wchar_p,
                                    c_wchar_p, c_wchar_p]
advapi32.OpenServiceW.restype = wt.SC_HANDLE
advapi32.OpenServiceW.argtypes = [wt.SC_HANDLE, c_wchar_p, wt.DWORD]
advapi32.StartServiceW.argtypes = [wt.SC_HANDLE, wt.DWORD, POINTER(c_wchar_p)]
class _SERVICE_STATUS(ctypes.Structure):
    _fields_ = [(name, wt.DWORD) for name in (
        "dwServiceType", "dwCurrentState", "dwControlsAccepted",
        "dwWin32ExitCode", "dwServiceSpecificExitCode", "dwCheckPoint",
        "dwWaitHint")]


advapi32.ControlService.argtypes = [wt.SC_HANDLE, wt.DWORD,
                                    POINTER(_SERVICE_STATUS)]
advapi32.DeleteService.argtypes = [wt.SC_HANDLE]
advapi32.CloseServiceHandle.argtypes = [wt.SC_HANDLE]


def open_sc_manager(access=SC_MANAGER_ALL_ACCESS) -> int:
    h = advapi32.OpenSCManagerW(None, None, access)
    if not h:
        raise OSError(ctypes.get_last_error(), "OpenSCManagerW failed")
    return h


def create_service(scm: int, name: str, display: str, bin_path: str) -> int:
    h = advapi32.CreateServiceW(scm, name, display, SERVICE_ALL_ACCESS,
                                SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START,
                                SERVICE_ERROR_IGNORE, bin_path, None, None,
                                None, None, None)
    if not h:
        raise OSError(ctypes.get_last_error(), f"CreateServiceW({name}) failed")
    return h


def open_service(scm: int, name: str, access=SERVICE_ALL_ACCESS) -> int:
    h = advapi32.OpenServiceW(scm, name, access)
    if not h:
        raise OSError(ctypes.get_last_error(), f"OpenServiceW({name}) failed")
    return h


def start_service(h: int) -> None:
    if not advapi32.StartServiceW(h, 0, None):
        raise OSError(ctypes.get_last_error(), "StartServiceW failed")


def stop_service(h: int) -> None:
    SERVICE_CONTROL_STOP = 1
    status = _SERVICE_STATUS()
    if not advapi32.ControlService(h, SERVICE_CONTROL_STOP, byref(status)):
        raise OSError(ctypes.get_last_error(), "ControlService(STOP) failed")


def delete_service(h: int) -> None:
    if not advapi32.DeleteService(h):
        raise OSError(ctypes.get_last_error(), "DeleteService failed")


def close_service_handle(h: int) -> None:
    advapi32.CloseServiceHandle(h)


# ---------------------------------------------------------------------------
# Driver installation via newdev/setupapi (same technique as dellicious)
# ---------------------------------------------------------------------------

INSTALLFLAG_FORCE = 0x00000001
INSTALLFLAG_NONINTERACTIVE = 0x00000002
DICD_GENERATE_ID = 0x00000001
DICS_ENABLE = 0x00000001
DICS_FLAG_GLOBAL = 0x00000001
DIF_INSTALLDEVICE = 0x00000019


_GUID = ctypes.c_byte * 16  # raw GUID


class _SP_DEVINFO_DATA(ctypes.Structure):
    _fields_ = [("cbSize", wt.DWORD),
                ("ClassGuid", _GUID),
                ("DevInst", wt.DWORD),
                ("Reserved", ctypes.POINTER(wt.ULONG))]


setupapi.SetupDiGetINFClassW.argtypes = [c_wchar_p, POINTER(_GUID),
                                         c_wchar_p, wt.DWORD, POINTER(wt.DWORD)]
setupapi.SetupDiCreateDeviceInfoList.argtypes = [POINTER(_GUID), wt.HWND]
setupapi.SetupDiCreateDeviceInfoList.restype = wt.HANDLE
setupapi.SetupDiCreateDeviceInfoW.argtypes = [wt.HANDLE, c_wchar_p, POINTER(_GUID),
                                              c_wchar_p, wt.HWND, wt.DWORD,
                                              POINTER(_SP_DEVINFO_DATA)]
setupapi.SetupDiSetDeviceRegistryPropertyW.argtypes = [wt.HANDLE,
                                                       POINTER(_SP_DEVINFO_DATA),
                                                       wt.DWORD, c_void_p,
                                                       wt.DWORD]
setupapi.SetupDiCallClassInstaller.argtypes = [wt.DWORD, wt.HANDLE,
                                               POINTER(_SP_DEVINFO_DATA)]
setupapi.SetupDiRemoveDevice.argtypes = [wt.HANDLE, POINTER(_SP_DEVINFO_DATA)]
setupapi.SetupDiDestroyDeviceInfoList.argtypes = [wt.HANDLE]
newdev.UpdateDriverForPlugAndPlayDevicesW.argtypes = [wt.HWND, c_wchar_p, c_wchar_p,
                                                      wt.DWORD,
                                                      POINTER(wt.BOOL)]


def install_driver(inf_path: str) -> tuple:
    guid = _GUID()
    classname = ctypes.create_unicode_buffer(256)
    if not setupapi.SetupDiGetINFClassW(inf_path, byref(guid), classname, 256, None):
        raise OSError(ctypes.get_last_error(), "SetupDiGetINFClassW failed")

    devinfo = setupapi.SetupDiCreateDeviceInfoList(byref(guid), None)
    if devinfo in (None, INVALID_HANDLE_VALUE):
        raise OSError(ctypes.get_last_error(), "SetupDiCreateDeviceInfoList failed")

    did = _SP_DEVINFO_DATA()
    did.cbSize = sizeof(_SP_DEVINFO_DATA)
    if not setupapi.SetupDiCreateDeviceInfoW(devinfo, classname.value, byref(guid),
                                             None, None, DICD_GENERATE_ID, byref(did)):
        setupapi.SetupDiDestroyDeviceInfoList(devinfo)
        raise OSError(ctypes.get_last_error(), "SetupDiCreateDeviceInfoW failed")

    hwid_buf = ctypes.create_unicode_buffer("ROOT\\DBUtilDrv2\x00")
    # SPDRP_HARDWAREID = 1
    try:
        if not setupapi.SetupDiSetDeviceRegistryPropertyW(
                devinfo, byref(did), 1, hwid_buf, sizeof(hwid_buf)):
            raise OSError(ctypes.get_last_error(),
                          "SetupDiSetDeviceRegistryPropertyW failed")

        if not setupapi.SetupDiCallClassInstaller(DIF_INSTALLDEVICE, devinfo, byref(did)):
            raise OSError(ctypes.get_last_error(), "SetupDiCallClassInstaller failed")

        restart = wt.BOOL(0)
        if not newdev.UpdateDriverForPlugAndPlayDevicesW(
                None, "ROOT\\DBUtilDrv2", inf_path,
                INSTALLFLAG_FORCE | INSTALLFLAG_NONINTERACTIVE, byref(restart)):
            raise OSError(ctypes.get_last_error(),
                          "UpdateDriverForPlugAndPlayDevicesW failed")
    except BaseException:
        remove_driver(devinfo, did)
        raise
    return devinfo, did


def remove_driver(devinfo: int, did: _SP_DEVINFO_DATA) -> None:
    try:
        if not setupapi.SetupDiRemoveDevice(devinfo, byref(did)):
            raise OSError(ctypes.get_last_error(), "SetupDiRemoveDevice failed")
    finally:
        setupapi.SetupDiDestroyDeviceInfoList(devinfo)


# ---------------------------------------------------------------------------
# System information
# ---------------------------------------------------------------------------

class SYSTEM_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [("Reserved", wt.ULONG * 4),
                ("TimerResolution", wt.ULONG),
                ("PageSize", wt.ULONG),
                ("NumberOfPhysicalPages", wt.ULONG),
                ("LowestPhysicalPageNumber", wt.ULONG),
                ("HighestPhysicalPageNumber", wt.ULONG),
                ("AllocationGranularity", wt.ULONG),
                ("MinimumUserModeAddress", ctypes.c_size_t),
                ("MaximumUserModeAddress", ctypes.c_size_t),
                ("ActiveProcessorsAffinityMask", ctypes.c_size_t),
                ("NumberOfProcessors", ctypes.c_ubyte)]


SystemBasicInformation = 0

ntdll.NtQuerySystemInformation.argtypes = [ctypes.c_uint, c_void_p, wt.ULONG,
                                           POINTER(wt.ULONG)]


def page_size() -> int:
    sbi = SYSTEM_BASIC_INFORMATION()
    ret_len = wt.ULONG(0)
    status = ntdll.NtQuerySystemInformation(SystemBasicInformation, byref(sbi),
                                            sizeof(sbi), byref(ret_len))
    if status != 0:
        raise OSError(f"NtQuerySystemInformation failed: 0x{status & 0xFFFFFFFF:08X}")
    return sbi.PageSize


SystemSuperfetchInformation = 79
SuperfetchPfnQuery = 6
SuperfetchMemoryRangesQuery = 17

PF_REQUEST_HEADER = 0xc0
PF_PFN_ENTRY = 24


class SUPERFETCH_INFORMATION(ctypes.Structure):
    _fields_ = [("Version", wt.ULONG), ("Magic", wt.ULONG),
                ("InfoClass", wt.ULONG), ("Data", c_void_p),
                ("Length", wt.ULONG)]


class PF_MEMORY_RANGE_INFO_V1(ctypes.Structure):
    _fields_ = [("Version", wt.ULONG), ("RangeCount", wt.ULONG)]


class PF_MEMORY_RANGE_INFO_V2(ctypes.Structure):
    _fields_ = [("Version", wt.ULONG), ("Flags", wt.ULONG),
                ("RangeCount", wt.ULONG), ("Reserved", wt.ULONG)]


class PF_PHYSICAL_MEMORY_RANGE(ctypes.Structure):
    _fields_ = [("BasePfn", ctypes.c_size_t), ("PageCount", ctypes.c_size_t)]


class PF_PFN_PRIO_REQUEST(ctypes.Structure):
    _fields_ = [("Version", wt.ULONG), ("RequestFlags", wt.ULONG),
                ("PfnCount", ctypes.c_size_t),
                ("MemInfo", ctypes.c_ubyte * (PF_REQUEST_HEADER - 16))]


class MMPFN_IDENTITY(ctypes.Structure):
    _fields_ = [("u1", ctypes.c_uint64), ("PageFrameIndex", ctypes.c_size_t),
                ("u2", ctypes.c_uint64)]


assert sizeof(SUPERFETCH_INFORMATION) == 32
assert sizeof(PF_MEMORY_RANGE_INFO_V1) == 8
assert sizeof(PF_MEMORY_RANGE_INFO_V2) == 16
assert sizeof(PF_PHYSICAL_MEMORY_RANGE) == 16
assert sizeof(PF_PFN_PRIO_REQUEST) == 0xc0
assert sizeof(MMPFN_IDENTITY) == PF_PFN_ENTRY


@dataclass(frozen=True)
class PfnEntry:
    va: int | None
    pfn: int
    use: int
    list: int
    page_directory_base: int
    unique_process_key: int


def enable_profile_privilege() -> None:
    old = wt.BOOLEAN()
    status = ntdll.RtlAdjustPrivilege(13, True, False, byref(old))
    if status < 0:
        raise OSError(f"SeProfileSingleProcessPrivilege failed: {status & 0xffffffff:#x}")


def _superfetch(info_class: int, request: bytearray) -> bytearray:
    source = (ctypes.c_char).from_buffer(request)
    address = ctypes.addressof(source)
    if address & 7:
        raise ValueError("Superfetch payload must be 8-byte aligned")
    info = SUPERFETCH_INFORMATION(45, 0x6B756843, info_class, address, len(request))
    ret_len = wt.ULONG()
    status = ntdll.NtQuerySystemInformation(SystemSuperfetchInformation,
                                            byref(info), sizeof(info), byref(ret_len))
    if status < 0:
        raise OSError(status & 0xffffffff,
                      f"Superfetch class {info_class}: {status & 0xffffffff:#x}; required: 0x{ret_len.value:x}")
    return request


def query_memory_ranges(version: int) -> list[tuple[int, int]]:
    if version not in (1, 2):
        raise ValueError("Only PFN range-query versions 1 and 2 are defined")
    sizes = (4096, 65536, 1048576, 8388608)
    for index, size in enumerate(sizes):
        request = bytearray(size)
        request[0:8] = version.to_bytes(4, "little") + (0).to_bytes(4, "little")
        try:
            data = _superfetch(SuperfetchMemoryRangesQuery, request)
        except OSError as error:
            if error.winerror == 0xC0000023 and index + 1 < len(sizes):
                continue
            raise
        break
    header = sizeof(PF_MEMORY_RANGE_INFO_V2 if version == 2 else PF_MEMORY_RANGE_INFO_V1)
    count = int.from_bytes(data[8:12] if version == 2 else data[4:8], "little")
    if not 0 < count <= (len(data) - header) // sizeof(PF_PHYSICAL_MEMORY_RANGE):
        raise OSError("Invalid Superfetch PFN-range count")
    ranges = []
    for offset in range(header, header + count * sizeof(PF_PHYSICAL_MEMORY_RANGE),
                        sizeof(PF_PHYSICAL_MEMORY_RANGE)):
        base, count = [int.from_bytes(data[offset + i:offset + i + 8], "little")
                       for i in (0, 8)]
        if not count:
            raise OSError("Superfetch returned an empty PFN range")
        ranges.append((base, count))
    return ranges


def query_pfn_range(base: int, count: int) -> list[PfnEntry]:
    if base < 0 or not 0 < count <= 1048576:
        raise ValueError("Invalid PFN request range")
    request = bytearray(PF_REQUEST_HEADER + count * PF_PFN_ENTRY)
    request[:16] = (b"\x01\0\0\0\x01\0\0\0" + count.to_bytes(8, "little"))
    for index in range(count):
        offset = PF_REQUEST_HEADER + index * PF_PFN_ENTRY
        request[offset + 8:offset + 16] = (base + index).to_bytes(8, "little")
    data = _superfetch(SuperfetchPfnQuery, request)
    entries = []
    for index in range(count):
        offset = PF_REQUEST_HEADER + index * PF_PFN_ENTRY
        value1, pfn, value2 = [int.from_bytes(data[offset + pos:offset + pos + 8], "little")
                               for pos in (0, 8, 16)]
        if pfn != base + index:
            raise OSError("PFN reply has changed its request index")
        entries.append(PfnEntry(value2 or None, pfn, value1 & 0xf,
                                (value1 >> 4) & 7, (value1 >> 9) << 12, value1))
    return entries


def windows_build() -> int:
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
        val, _ = winreg.QueryValueEx(k, "CurrentBuild")
        return int(val)


if sys.platform != "win32":
    raise RuntimeError("byovd requires Windows")
