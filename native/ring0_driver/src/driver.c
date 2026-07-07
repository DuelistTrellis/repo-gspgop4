/*
 * driver.c — MeruKmon WDM driver entry, device/IOCTL plumbing.
 *
 * MeruKmon is the ring-0 "anchor" of the platform (plan D17): it delivers
 * process/thread/image/file telemetry to ring 3, shields the analyzer process,
 * and (later) allocates VMXON/VMCS regions and loads the ring-1 VMM. This file
 * owns lifetime + the IOCTL surface; callbacks.c/protect.c/events.c do the work.
 *
 * Build: see native/ring0_driver/README.md (EWDK or VS+WDK). Load on a
 * test-signed box: `bcdedit /set testsigning on`, `sc create MeruKmon type= kernel
 * binPath= <path>`, `sc start MeruKmon`.
 */
#include "meru_kmon.h"

DRIVER_INITIALIZE DriverEntry;
static DRIVER_UNLOAD MeruUnload;
_Dispatch_type_(IRP_MJ_CREATE)
_Dispatch_type_(IRP_MJ_CLOSE)
static DRIVER_DISPATCH MeruCreateClose;
_Dispatch_type_(IRP_MJ_DEVICE_CONTROL)
static DRIVER_DISPATCH MeruDeviceControl;

static NTSTATUS MeruComplete(PIRP Irp, NTSTATUS status, ULONG_PTR info)
{
    Irp->IoStatus.Status = status;
    Irp->IoStatus.Information = info;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return status;
}

static NTSTATUS MeruCreateClose(PDEVICE_OBJECT dev, PIRP Irp)
{
    UNREFERENCED_PARAMETER(dev);
    return MeruComplete(Irp, STATUS_SUCCESS, 0);
}

static NTSTATUS MeruDoStart(PMERU_START_REQUEST req)
{
    NTSTATUS st;
    ExAcquireFastMutex(&g_Meru.session_lock);

    if (g_Meru.session.active) {
        ExReleaseFastMutex(&g_Meru.session_lock);
        return STATUS_DEVICE_BUSY;
    }

    RtlZeroMemory(&g_Meru.session, sizeof(g_Meru.session));
    g_Meru.session.target_pid = req->target_pid;
    g_Meru.session.policy = req->policy;
    if (req->target_pid == 0 && req->image_path_cch > 0) {
        USHORT cch = req->image_path_cch;
        if (cch > MERU_EVENT_PATH_CCH) cch = MERU_EVENT_PATH_CCH;
        RtlCopyMemory(g_Meru.session.image_path, req->image_path,
                      cch * sizeof(WCHAR));
        g_Meru.session.image_cch = cch;
    }
    g_Meru.session.active = TRUE;

    st = MeruCallbacksStart(req->policy);
    if (!NT_SUCCESS(st)) {
        g_Meru.session.active = FALSE;
    }
    ExReleaseFastMutex(&g_Meru.session_lock);
    return st;
}

static VOID MeruDoStop(VOID)
{
    ExAcquireFastMutex(&g_Meru.session_lock);
    MeruCallbacksStop();
    MeruProtectDisable();
    g_Meru.session.active = FALSE;
    g_Meru.session.target_pid = 0;
    ExReleaseFastMutex(&g_Meru.session_lock);
}

static NTSTATUS MeruDoPull(PVOID out, ULONG outLen, ULONG_PTR *written)
{
    PMERU_PULL_HEADER hdr;
    MERU_EVENT *recs;
    ULONG capacity, count, dropped;

    if (outLen < sizeof(MERU_PULL_HEADER) + sizeof(MERU_EVENT))
        return STATUS_BUFFER_TOO_SMALL;

    hdr = (PMERU_PULL_HEADER)out;
    recs = (MERU_EVENT *)(hdr + 1);
    capacity = (outLen - sizeof(MERU_PULL_HEADER)) / sizeof(MERU_EVENT);

    count = MeruRingDrain(&g_Meru.ring, recs, capacity, &dropped);
    hdr->count = count;
    hdr->dropped = dropped;

    *written = sizeof(MERU_PULL_HEADER) + (ULONG_PTR)count * sizeof(MERU_EVENT);
    return STATUS_SUCCESS;
}

/*
 * Forward a hypercall to the ring-1 MeruVMM. The `vmcall` instruction only
 * exists in a guest context, so we gate on g_Meru.vmm_active: without a
 * hyperjacked VMM the instruction would #UD and bugcheck. When inactive we
 * still complete the IRP successfully with a MERU_VMCALL_NO_VMM reply so the
 * ring-3 bridge can degrade gracefully.
 */
static NTSTATUS MeruDoVmcall(PVOID buf, ULONG inLen, ULONG outLen, ULONG_PTR *info)
{
    MERU_VMCALL_REQUEST req;
    MERU_VMCALL_REPLY reply;

    if (outLen < sizeof(MERU_VMCALL_REPLY))
        return STATUS_BUFFER_TOO_SMALL;

    RtlZeroMemory(&reply, sizeof(reply));

    if (inLen < sizeof(MERU_VMCALL_REQUEST)) {
        reply.status = MERU_VMCALL_BAD_REQUEST;
    } else {
        /* Copy out of the shared buffer before use (packed, may be misaligned). */
        RtlCopyMemory(&req, buf, sizeof(req));
        if (g_Meru.vmm_active) {
            /* `reply` is packed, so `&reply.payload` may be unaligned (C4366);
             * pass an aligned local and copy the scalar back into the reply. */
            ULONGLONG payload = 0;
            reply.status = MeruHypercall(req.cmd, req.arg1, req.arg2, &payload);
            reply.payload = payload;
            /* On a successful DUMP_PAGE the VMM has copied the guest page into
             * the shared dump frame; record where it came from and how many
             * bytes are valid so IOCTL_MERU_READ_DUMP can lift them out. The
             * VMM returns the byte count (<= one page) in the payload. */
            if (reply.status == MERU_VMCALL_OK &&
                (req.cmd & 0xFFFFu) == MERU_VMCALL_CMD_DUMP_PAGE &&
                g_Meru.dump_frame != NULL) {
                g_Meru.dump_gpa = req.arg1;
                g_Meru.dump_len = (meru_u32)min(reply.payload, MERU_PAGE_SIZE);
            }
        } else {
            reply.status = MERU_VMCALL_NO_VMM;
        }
    }

    RtlCopyMemory(buf, &reply, sizeof(reply));
    *info = sizeof(reply);
    return STATUS_SUCCESS;
}

/*
 * Copy the shared W^X dump frame out to ring 3: a MERU_DUMP_REPLY header
 * (gpa + len) followed by `len` page bytes. When no page has been dumped the
 * header reports len == 0. The output buffer must hold the header and, if it is
 * large enough, the page bytes; a short buffer still receives the header so the
 * caller learns the true length.
 */
static NTSTATUS MeruDoReadDump(PVOID buf, ULONG outLen, ULONG_PTR *info)
{
    MERU_DUMP_REPLY hdr;
    meru_u32 len = g_Meru.dump_len;

    if (outLen < sizeof(MERU_DUMP_REPLY))
        return STATUS_BUFFER_TOO_SMALL;

    if (len > MERU_PAGE_SIZE)
        len = MERU_PAGE_SIZE;

    /* Clamp the payload to what the caller's buffer can actually hold. */
    if (outLen - sizeof(MERU_DUMP_REPLY) < len)
        len = (meru_u32)(outLen - sizeof(MERU_DUMP_REPLY));

    hdr.gpa = g_Meru.dump_gpa;
    hdr.len = len;
    RtlCopyMemory(buf, &hdr, sizeof(hdr));
    if (len != 0 && g_Meru.dump_frame != NULL) {
        RtlCopyMemory((PUCHAR)buf + sizeof(MERU_DUMP_REPLY), g_Meru.dump_frame, len);
    }

    *info = sizeof(MERU_DUMP_REPLY) + (ULONG_PTR)len;
    return STATUS_SUCCESS;
}

static NTSTATUS MeruDeviceControl(PDEVICE_OBJECT dev, PIRP Irp)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    ULONG code = sp->Parameters.DeviceIoControl.IoControlCode;
    ULONG inLen = sp->Parameters.DeviceIoControl.InputBufferLength;
    ULONG outLen = sp->Parameters.DeviceIoControl.OutputBufferLength;
    PVOID buf = Irp->AssociatedIrp.SystemBuffer;  /* METHOD_BUFFERED */
    NTSTATUS st = STATUS_INVALID_DEVICE_REQUEST;
    ULONG_PTR info = 0;

    UNREFERENCED_PARAMETER(dev);

    switch (code) {
    case IOCTL_MERU_START:
        if (inLen < sizeof(MERU_START_REQUEST)) { st = STATUS_BUFFER_TOO_SMALL; break; }
        st = MeruDoStart((PMERU_START_REQUEST)buf);
        break;

    case IOCTL_MERU_STOP:
        MeruDoStop();
        st = STATUS_SUCCESS;
        break;

    case IOCTL_MERU_PULL_EVENTS:
        st = MeruDoPull(buf, outLen, &info);
        break;

    case IOCTL_MERU_SET_POLICY:
        if (inLen < sizeof(meru_u32)) { st = STATUS_BUFFER_TOO_SMALL; break; }
        g_Meru.session.policy = *(meru_u32 *)buf;
        st = STATUS_SUCCESS;
        break;

    case IOCTL_MERU_PROTECT_PROC:
        if (inLen < sizeof(MERU_PROTECT_REQUEST)) { st = STATUS_BUFFER_TOO_SMALL; break; }
        {
            PMERU_PROTECT_REQUEST pr = (PMERU_PROTECT_REQUEST)buf;
            st = pr->enable ? MeruProtectEnable(pr->pid)
                            : (MeruProtectDisable(), STATUS_SUCCESS);
        }
        break;

    case IOCTL_MERU_VMCALL:
        st = MeruDoVmcall(buf, inLen, outLen, &info);
        break;

    case IOCTL_MERU_READ_DUMP:
        st = MeruDoReadDump(buf, outLen, &info);
        break;

    default:
        break;
    }

    return MeruComplete(Irp, st, info);
}

static VOID MeruUnload(PDRIVER_OBJECT drv)
{
    UNREFERENCED_PARAMETER(drv);
    MeruDoStop();
    MeruMinifilterUnload();
    if (g_Meru.dump_frame != NULL) {
        ExFreePoolWithTag(g_Meru.dump_frame, MERU_POOL_TAG);
        g_Meru.dump_frame = NULL;
    }
    if (g_Meru.dos_name.Buffer != NULL)
        IoDeleteSymbolicLink(&g_Meru.dos_name);
    if (g_Meru.device != NULL)
        IoDeleteDevice(g_Meru.device);
}

NTSTATUS DriverEntry(PDRIVER_OBJECT drv, PUNICODE_STRING reg)
{
    NTSTATUS st;
    UNICODE_STRING devName = RTL_CONSTANT_STRING(MERU_DEVICE_NAME);
    UNICODE_STRING dosName = RTL_CONSTANT_STRING(MERU_DOS_NAME);
    PDEVICE_OBJECT device = NULL;

    UNREFERENCED_PARAMETER(reg);

    RtlZeroMemory(&g_Meru, sizeof(g_Meru));
    g_Meru.driver = drv;
    ExInitializeFastMutex(&g_Meru.session_lock);
    MeruRingInit(&g_Meru.ring);

    st = IoCreateDevice(drv, 0, &devName, MERU_DEVICE_TYPE,
                        FILE_DEVICE_SECURE_OPEN, FALSE, &device);
    if (!NT_SUCCESS(st)) return st;

    st = IoCreateSymbolicLink(&dosName, &devName);
    if (!NT_SUCCESS(st)) {
        IoDeleteDevice(device);
        return st;
    }

    g_Meru.device = device;
    g_Meru.dos_name = dosName;

    /* Shared W^X dump frame (one page, non-paged). Its physical address is
     * handed to the VMM at hyperjack time so DUMP_PAGE can copy into it. A
     * failure here is non-fatal: W^X dumps simply report an empty page. */
    g_Meru.dump_frame = ExAllocatePool2(POOL_FLAG_NON_PAGED, MERU_PAGE_SIZE, MERU_POOL_TAG);

    /* Best-effort minifilter registration; a box without FltMgr still gets the
     * process/thread/image/protect surface. */
    (void)MeruMinifilterInit(drv);

    drv->DriverUnload = MeruUnload;
    drv->MajorFunction[IRP_MJ_CREATE] = MeruCreateClose;
    drv->MajorFunction[IRP_MJ_CLOSE] = MeruCreateClose;
    drv->MajorFunction[IRP_MJ_DEVICE_CONTROL] = MeruDeviceControl;

    device->Flags |= DO_BUFFERED_IO;
    device->Flags &= ~DO_DEVICE_INITIALIZING;

    return STATUS_SUCCESS;
}
