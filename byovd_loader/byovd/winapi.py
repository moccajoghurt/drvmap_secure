"""ctypes bindings for the Win32/ntdll APIs used by the loader."""

import ctypes
import ctypes.wintypes as wt
import sys

from ctypes import POINTER, byref, c_void_p, c_wchar_p, c_ulong, c_ubyte, sizeof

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


def device_io_control(handle: int, ioctl: int, in_buf: bytes, out_len: int) -> bytes:
    out_buf = ctypes.create_string_buffer(out_len)
    returned = wt.DWORD(0)
    ok = kernel32.DeviceIoControl(handle, ioctl, in_buf, len(in_buf),
                                  out_buf, out_len, byref(returned), None)
    if not ok:
        raise OSError(ctypes.get_last_error(),
                      f"DeviceIoControl(0x{ioctl:08X}) failed")
    return out_buf.raw[:returned.value]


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
advapi32.ControlService.argtypes = [wt.SC_HANDLE, wt.DWORD, c_void_p]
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
    advapi32.ControlService(h, SERVICE_CONTROL_STOP, None)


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
setupapi.SetupDiCreateDeviceInfoW.argtypes = [wt.HANDLE, c_wchar_p, POINTER(_GUID),
                                              c_wchar_p, wt.HWND, wt.DWORD,
                                              POINTER(_SP_DEVINFO_DATA)]
setupapi.SetupDiSetDeviceRegistryPropertyW.argtypes = [wt.HANDLE,
                                                       POINTER(_SP_DEVINFO_DATA),
                                                       wt.DWORD, c_ubyte * 1,
                                                       wt.DWORD]
setupapi.SetupDiCallClassInstaller.argtypes = [wt.DWORD, wt.HANDLE,
                                               POINTER(_SP_DEVINFO_DATA)]
setupapi.SetupDiRemoveDevice.argtypes = [wt.HANDLE, POINTER(_SP_DEVINFO_DATA)]
newdev.UpdateDriverForPlugAndPlayDevicesW.argtypes = [wt.HWND, c_wchar_p, c_wchar_p,
                                                      wt.DWORD,
                                                      POINTER(wt.BOOL)]


def install_driver(inf_path: str) -> tuple:
    """Install the driver package; returns (devInfo, devInfoData) for removal."""
    guid = _GUID()  # filled by SetupDiGetINFClassW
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
        raise OSError(ctypes.get_last_error(), "SetupDiCreateDeviceInfoW failed")

    hwid = "ROOT\\DBUtilDrv2\x00"
    buf = (ctypes.c_ubyte * (len(hwid) * 2)).from_buffer_copy(
        hwid.encode("utf-16-le"))
    # SPDRP_HARDWAREID = 1
    if not setupapi.SetupDiSetDeviceRegistryPropertyW(devinfo, byref(did), 1,
                                                      buf, len(buf)):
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
    return devinfo, did


def remove_driver(devinfo: int, did: _SP_DEVINFO_DATA) -> None:
    setupapi.SetupDiRemoveDevice(devinfo, byref(did))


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


def windows_build() -> int:
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                        r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
        val, _ = winreg.QueryValueEx(k, "CurrentBuild")
        return int(val)


if sys.platform != "win32":
    raise RuntimeError("byovd requires Windows")
