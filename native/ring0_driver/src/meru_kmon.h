/*
 * meru_kmon.h — shared driver-wide state and prototypes for MeruKmon.
 */
#ifndef MERU_KMON_H
#define MERU_KMON_H

#include <ntddk.h>
#include "meru_ioctl.h"
#include "events.h"

#define MERU_POOL_TAG 'nMeM'  /* "MeMn" reversed in the pooltag view */

/* Global monitoring session. A single session is active at a time (D07: one
 * strongest provider per case); guarded by `session_lock`. */
typedef struct _MERU_SESSION {
    BOOLEAN  active;
    ULONG    target_pid;    /* 0 => match by image path */
    ULONG    policy;        /* MERU_POL_* */
    ULONG    protected_pid; /* analyzer shielded via ObRegisterCallbacks */
    USHORT   image_cch;
    WCHAR    image_path[MERU_EVENT_PATH_CCH];
} MERU_SESSION, *PMERU_SESSION;

typedef struct _MERU_CONTEXT {
    PDRIVER_OBJECT driver;   /* needed to register the registry callback */
    PDEVICE_OBJECT device;
    UNICODE_STRING dos_name;
    MERU_RING      ring;
    FAST_MUTEX     session_lock;
    MERU_SESSION   session;

    /* Registration state so we only unregister what we registered. */
    BOOLEAN        cb_process;
    BOOLEAN        cb_thread;
    BOOLEAN        cb_image;
    PVOID          ob_handle;      /* ObRegisterCallbacks handle */
    LARGE_INTEGER  ob_cookie;      /* CmRegisterCallbackEx cookie */
    BOOLEAN        cb_registry;

    /* TRUE once the MeruVMM (ring_minus1) has been hyperjacked and the anchor
     * may safely issue a VMCALL. While FALSE, IOCTL_MERU_VMCALL is answered with
     * MERU_VMCALL_NO_VMM and the `vmcall` instruction is never executed (issuing
     * it without an active hypervisor raises #UD and bugchecks). */
    BOOLEAN        vmm_active;

    /* Shared W^X dump frame. The VMM copies a guest page here during a
     * DUMP_PAGE hypercall (its physical address is handed to the VMM at
     * hyperjack time); IOCTL_MERU_READ_DUMP lifts the bytes out to ring 3.
     * `dump_gpa`/`dump_len` describe the page currently parked in the frame. */
    PVOID          dump_frame;    /* MERU_PAGE_SIZE, non-paged, page-aligned  */
    meru_u64       dump_gpa;      /* gpa of the last dumped page              */
    meru_u32       dump_len;      /* valid bytes in dump_frame (<= page size) */
} MERU_CONTEXT, *PMERU_CONTEXT;

extern MERU_CONTEXT g_Meru;

/* Returns TRUE if `pid` is the currently monitored target (by pid, or by image
 * path once the create callback has bound the pid). Callers hold no lock. */
BOOLEAN MeruIsTarget(_In_ HANDLE pid);

/* Populate the common header of an event (timestamp, pid) then push it. */
VOID MeruEmit(_In_ MERU_EVENT_KIND kind,
              _In_ HANDLE pid,
              _In_ HANDLE parent_or_tid,
              _In_ ULONGLONG extra,
              _In_opt_ PCUNICODE_STRING path);

NTSTATUS MeruCallbacksStart(_In_ ULONG policy);
VOID     MeruCallbacksStop(VOID);

NTSTATUS MeruProtectEnable(_In_ ULONG pid);
VOID     MeruProtectDisable(VOID);

NTSTATUS MeruMinifilterInit(_In_ PDRIVER_OBJECT drv);
VOID     MeruMinifilterUnload(VOID);

/*
 * Issue a `vmcall` to the MeruVMM. Implemented in hypercall.asm (ml64): loads
 * RAX=cmd, RCX=arg1, RDX=arg2, executes VMCALL, and returns the VMM status
 * (guest RAX) while storing the payload (guest RDX) through `payload_out`.
 *
 * MUST only be called when g_Meru.vmm_active is TRUE — see MeruDoVmcall.
 */
ULONG MeruHypercall(_In_ ULONG cmd,
                    _In_ ULONGLONG arg1,
                    _In_ ULONGLONG arg2,
                    _Out_ ULONGLONG *payload_out);

#endif /* MERU_KMON_H */
