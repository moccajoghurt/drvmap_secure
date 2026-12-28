#include <ntddk.h>
#include <wdm.h>
#include <wdmsec.h>
#include <aux_klib.h>

#define PROBE_DEVICE_NAME L"\\Device\\TurboKernelProbe"
#define PROBE_DOS_DEVICE_NAME L"\\DosDevices\\TurboKernelProbe"
#define IOCTL_PROBE_HEALTH CTL_CODE(FILE_DEVICE_UNKNOWN, 0x800, METHOD_BUFFERED, FILE_READ_DATA)
#define PROBE_PROTOCOL_VERSION 0x00010000UL
#define PROBE_DISPOSABLE_TEST_DRIVER 0x00000001UL
#define PROBE_MODULE_DIRECTORY_LIMIT (256 * sizeof(AUX_MODULE_EXTENDED_INFO))
#define PROBE_CLASS_GUID {0xc8d04ebf, 0xee70, 0x4382, {0x86, 0x54, 0x68, 0xc7, 0x25, 0xa4, 0x22, 0x41}}

typedef struct _PROBE_HEALTH_REPORT {
    ULONG Protocol;
    ULONG Flags;
    ULONGLONG KernelBase;
    ULONGLONG DriverStart;
    ULONGLONG DriverSize;
    NTSTATUS EntryStatus;
    UCHAR Marker[16];
} PROBE_HEALTH_REPORT, *PPROBE_HEALTH_REPORT;

static const UCHAR ProbeMarker[16] = {
    'T', 'U', 'R', 'B', 'O', '-', 'P', 'R', 'O', 'B', 'E', '-', '2', '6', '3', '0'
};
static DECLSPEC_ALIGN(8) ULONGLONG CachedKernelBase;
static DECLSPEC_ALIGN(8) NTSTATUS KernelQueryStatus;

static NTSTATUS ProbeQueryKernelBase(ULONGLONG *KernelBase)
{
    CONST CHAR targetName[] = "ntoskrnl.exe";
    PAUX_MODULE_EXTENDED_INFO modules = NULL;
    ULONG byteCount = 0;
    NTSTATUS status = STATUS_UNSUCCESSFUL;
    ULONG i;

    *KernelBase = 0;
    if (KeGetCurrentIrql() != PASSIVE_LEVEL) {
        return STATUS_INVALID_LEVEL;
    }
    status = AuxKlibInitialize();
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = AuxKlibQueryModuleInformation(
        &byteCount, sizeof(AUX_MODULE_EXTENDED_INFO), NULL);
    if (status != STATUS_BUFFER_TOO_SMALL
        || !byteCount || byteCount % sizeof(AUX_MODULE_EXTENDED_INFO) != 0
        || byteCount > PROBE_MODULE_DIRECTORY_LIMIT - sizeof(AUX_MODULE_EXTENDED_INFO)) {
        return NT_SUCCESS(status) ? STATUS_INVALID_BUFFER_SIZE : status;
    }
    for (i = 0; i < 2; ++i) {
        byteCount += sizeof(AUX_MODULE_EXTENDED_INFO);
        modules = (PAUX_MODULE_EXTENDED_INFO)ExAllocatePool2(
            POOL_FLAG_NON_PAGED, byteCount, 'pKrT');
        if (modules == NULL) {
            return STATUS_INSUFFICIENT_RESOURCES;
        }
        status = AuxKlibQueryModuleInformation(
            &byteCount, sizeof(AUX_MODULE_EXTENDED_INFO), modules);
        if (status != STATUS_BUFFER_TOO_SMALL) {
            break;
        }
        ExFreePool(modules);
        modules = NULL;
        if (byteCount % sizeof(AUX_MODULE_EXTENDED_INFO)
            || byteCount > PROBE_MODULE_DIRECTORY_LIMIT - sizeof(AUX_MODULE_EXTENDED_INFO)) {
            return STATUS_INVALID_BUFFER_SIZE;
        }
    }
    if (!NT_SUCCESS(status)
        || byteCount < sizeof(AUX_MODULE_EXTENDED_INFO)
        || byteCount % sizeof(AUX_MODULE_EXTENDED_INFO) != 0
        || byteCount > PROBE_MODULE_DIRECTORY_LIMIT) {
        status = NT_SUCCESS(status) ? STATUS_INVALID_BUFFER_SIZE : status;
        goto Done;
    }
    for (i = 0; i < byteCount / sizeof(AUX_MODULE_EXTENDED_INFO); ++i) {
        CONST PAUX_MODULE_EXTENDED_INFO module = &modules[i];
        if (module->FileNameOffset < AUX_KLIB_MODULE_PATH_LEN
            && _stricmp(targetName,
                        (CONST char *)module->FullPathName + module->FileNameOffset) == 0) {
            *KernelBase = (ULONGLONG)(ULONG_PTR)module->BasicInfo.ImageBase;
            status = STATUS_SUCCESS;
            goto Done;
        }
    }
    status = STATUS_NOT_FOUND;
Done:
    if (modules != NULL) {
        ExFreePool(modules);
    }
    return status;
}

static NTSTATUS ProbeComplete(_Inout_ PIRP Irp, _In_ NTSTATUS Status,
                              _In_ ULONG_PTR Information)
{
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

static NTSTATUS ProbeCreateClose(_Inout_ PDEVICE_OBJECT Device,
                                  _Inout_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(Device);
    return ProbeComplete(Irp, STATUS_SUCCESS, 0);
}

static NTSTATUS ProbeIoctl(_Inout_ PDEVICE_OBJECT Device, _Inout_ PIRP Irp)
{
    PIO_STACK_LOCATION stack = IoGetCurrentIrpStackLocation(Irp);
    NTSTATUS status = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR information = 0;
    if (stack->Parameters.DeviceIoControl.IoControlCode == IOCTL_PROBE_HEALTH) {
        if (stack->Parameters.DeviceIoControl.InputBufferLength != 0) {
            status = STATUS_INVALID_BUFFER_SIZE;
        } else if (stack->Parameters.DeviceIoControl.OutputBufferLength
                   != sizeof(PROBE_HEALTH_REPORT)) {
            status = STATUS_BUFFER_TOO_SMALL;
        } else {
            PPROBE_HEALTH_REPORT report =
                (PPROBE_HEALTH_REPORT)Irp->AssociatedIrp.SystemBuffer;
            report->Protocol = PROBE_PROTOCOL_VERSION;
            report->Flags = PROBE_DISPOSABLE_TEST_DRIVER;
            report->KernelBase = CachedKernelBase;
            report->DriverStart = (ULONGLONG)(ULONG_PTR)Device->DriverObject->DriverStart;
            report->DriverSize = Device->DriverObject->DriverSize;
            report->EntryStatus = KernelQueryStatus;
            memcpy(report->Marker, ProbeMarker, sizeof(ProbeMarker));
            status = KernelQueryStatus;
            information = sizeof(*report);
        }
    }
    return ProbeComplete(Irp, status, information);
}

static VOID ProbeUnload(_In_ PDRIVER_OBJECT DriverObject)
{
    UNICODE_STRING link;
    RtlInitUnicodeString(&link, PROBE_DOS_DEVICE_NAME);
    IoDeleteSymbolicLink(&link);
    IoDeleteDevice(DriverObject->DeviceObject);
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
               "Turbo kernel probe unloaded\n");
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject,
                     _In_ PUNICODE_STRING RegistryPath)
{
    UNICODE_STRING device;
    UNICODE_STRING link;
    UNICODE_STRING sddl;
    PDEVICE_OBJECT object = NULL;
    CONST GUID classGuid = PROBE_CLASS_GUID;
    NTSTATUS status;

    UNREFERENCED_PARAMETER(RegistryPath);
    KernelQueryStatus = ProbeQueryKernelBase(&CachedKernelBase);
    DriverObject->MajorFunction[IRP_MJ_CREATE] = ProbeCreateClose;
    DriverObject->MajorFunction[IRP_MJ_CLOSE] = ProbeCreateClose;
    DriverObject->MajorFunction[IRP_MJ_DEVICE_CONTROL] = ProbeIoctl;
    DriverObject->DriverUnload = ProbeUnload;
    RtlInitUnicodeString(&device, PROBE_DEVICE_NAME);
    RtlInitUnicodeString(&link, PROBE_DOS_DEVICE_NAME);
    RtlInitUnicodeString(&sddl, L"D:P(A;;GA;;;SY)(A;;GA;;;BA)");
    status = IoCreateDeviceSecure(DriverObject, 0, &device,
                                  FILE_DEVICE_UNKNOWN, FILE_DEVICE_SECURE_OPEN,
                                  FALSE, &sddl, &classGuid, &object);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    object->Flags |= DO_BUFFERED_IO;
    status = IoCreateSymbolicLink(&link, &device);
    if (!NT_SUCCESS(status)) {
        IoDeleteDevice(object);
        return status;
    }
    object->Flags &= ~DO_DEVICE_INITIALIZING;
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL,
               "Turbo kernel probe entered\n");
    return STATUS_SUCCESS;
}
