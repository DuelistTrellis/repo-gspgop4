/*
 * callbacks.c — process/thread/image kernel notifications for MeruKmon.
 *
 * These are the CAPE/Sandboxie-style telemetry sources (plan §157) normalized
 * into MERU_EVENT records and pushed onto the event ring for the ring-3 side to
 * fold into a BehaviorTrace.
 */
#include "meru_kmon.h"

MERU_CONTEXT g_Meru = { 0 };

BOOLEAN MeruIsTarget(_In_ HANDLE pid)
{
    /* Lock-free fast path: the target_pid field is written once under the
     * session lock at START (or bound in the process-create callback). */
    ULONG tp = g_Meru.session.target_pid;
    if (!g_Meru.session.active) return FALSE;
    if (tp != 0) return (ULONG)(ULONG_PTR)pid == tp;
    return FALSE;
}

VOID MeruEmit(_In_ MERU_EVENT_KIND kind,
              _In_ HANDLE pid,
              _In_ HANDLE parent_or_tid,
              _In_ ULONGLONG extra,
              _In_opt_ PCUNICODE_STRING path)
{
    MERU_EVENT evt;
    LARGE_INTEGER now;

    RtlZeroMemory(&evt, sizeof(evt));
    evt.kind = (meru_u32)kind;
    evt.pid = (meru_u32)(ULONG_PTR)pid;

    if (kind == MeruEvtThreadCreate || kind == MeruEvtThreadExit)
        evt.tid = (meru_u32)(ULONG_PTR)parent_or_tid;
    else
        evt.parent_pid = (meru_u32)(ULONG_PTR)parent_or_tid;

    KeQuerySystemTimePrecise(&now);
    evt.timestamp = (meru_u64)now.QuadPart;
    evt.extra = (meru_u64)extra;

    if (path != NULL && path->Buffer != NULL && path->Length > 0) {
        USHORT cch = path->Length / sizeof(WCHAR);
        if (cch > MERU_EVENT_PATH_CCH) cch = MERU_EVENT_PATH_CCH;
        RtlCopyMemory(evt.path, path->Buffer, cch * sizeof(WCHAR));
        evt.path_cch = cch;
    }

    MeruRingPush(&g_Meru.ring, &evt);
}

/* Bind the target pid the first time a matching image name is seen (path mode). */
static VOID MeruMaybeBindByImage(HANDLE pid, PCUNICODE_STRING image)
{
    if (g_Meru.session.target_pid != 0 || g_Meru.session.image_cch == 0) return;
    if (image == NULL || image->Buffer == NULL) return;

    UNICODE_STRING want;
    want.Buffer = g_Meru.session.image_path;
    want.Length = g_Meru.session.image_cch * sizeof(WCHAR);
    want.MaximumLength = want.Length;

    /* Suffix match: the notify path is a full NT path, the session stores the
     * image file name. Case-insensitive. */
    if (image->Length >= want.Length) {
        UNICODE_STRING tail;
        tail.Buffer = (PWCH)((PUCHAR)image->Buffer + image->Length - want.Length);
        tail.Length = want.Length;
        tail.MaximumLength = want.Length;
        if (RtlCompareUnicodeString(&tail, &want, TRUE) == 0) {
            InterlockedExchange((volatile LONG *)&g_Meru.session.target_pid,
                                (LONG)(ULONG_PTR)pid);
        }
    }
}

static VOID MeruProcessNotify(PEPROCESS Process,
                              HANDLE ProcessId,
                              PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    UNREFERENCED_PARAMETER(Process);

    if (CreateInfo != NULL) {
        /* Process creation. */
        if (CreateInfo->ImageFileName != NULL)
            MeruMaybeBindByImage(ProcessId, CreateInfo->ImageFileName);

        if (MeruIsTarget(ProcessId) || MeruIsTarget(CreateInfo->ParentProcessId)) {
            MeruEmit(MeruEvtProcessCreate, ProcessId,
                     CreateInfo->ParentProcessId, 0,
                     CreateInfo->ImageFileName);

            /* Isolation policy: refuse child spawns of the target (D). */
            if ((g_Meru.session.policy & MERU_POL_ISOLATE) &&
                MeruIsTarget(CreateInfo->ParentProcessId)) {
                CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
            }
        }
    } else {
        /* Process exit. */
        if (MeruIsTarget(ProcessId)) {
            MeruEmit(MeruEvtProcessExit, ProcessId, NULL, 0, NULL);
            if (g_Meru.session.target_pid == (ULONG)(ULONG_PTR)ProcessId &&
                g_Meru.session.image_cch != 0) {
                /* release the path-bound pid so a relaunch can rebind */
                InterlockedExchange((volatile LONG *)&g_Meru.session.target_pid, 0);
            }
        }
    }
}

static VOID MeruThreadNotify(HANDLE ProcessId, HANDLE ThreadId, BOOLEAN Create)
{
    if (!MeruIsTarget(ProcessId)) return;
    MeruEmit(Create ? MeruEvtThreadCreate : MeruEvtThreadExit,
             ProcessId, ThreadId, 0, NULL);
}

static VOID MeruImageNotify(PUNICODE_STRING FullImageName,
                            HANDLE ProcessId,
                            PIMAGE_INFO ImageInfo)
{
    if (!MeruIsTarget(ProcessId)) return;
    MeruEmit(MeruEvtImageLoad, ProcessId, NULL,
             (ULONGLONG)(ULONG_PTR)(ImageInfo ? ImageInfo->ImageBase : NULL),
             FullImageName);
}

/*
 * Registry telemetry via CmRegisterCallbackEx. For the monitored pid we resolve
 * the target key's full path (CmCallbackGetKeyObjectIDEx) and emit a
 * MeruEvtRegistryOp carrying the REG_NOTIFY_CLASS in `extra`. Pre-notify only;
 * we never veto, so the callback always returns STATUS_SUCCESS.
 */
static NTSTATUS MeruRegistryNotify(PVOID CallbackContext, PVOID Arg1, PVOID Arg2)
{
    REG_NOTIFY_CLASS op = (REG_NOTIFY_CLASS)(ULONG_PTR)Arg1;
    HANDLE pid = PsGetCurrentProcessId();
    PVOID keyObject = NULL;

    UNREFERENCED_PARAMETER(CallbackContext);

    if (!(g_Meru.session.policy & MERU_POL_REGISTRY) || !MeruIsTarget(pid))
        return STATUS_SUCCESS;
    if (Arg2 == NULL)
        return STATUS_SUCCESS;

    switch (op) {
    case RegNtPreSetValueKey:
        keyObject = ((PREG_SET_VALUE_KEY_INFORMATION)Arg2)->Object;
        break;
    case RegNtPreDeleteKey:
        keyObject = ((PREG_DELETE_KEY_INFORMATION)Arg2)->Object;
        break;
    case RegNtPreDeleteValueKey:
        keyObject = ((PREG_DELETE_VALUE_KEY_INFORMATION)Arg2)->Object;
        break;
    case RegNtPreCreateKeyEx:
        keyObject = ((PREG_CREATE_KEY_INFORMATION)Arg2)->RootObject;
        break;
    default:
        return STATUS_SUCCESS;
    }

    if (keyObject != NULL) {
        PCUNICODE_STRING name = NULL;
        NTSTATUS st = CmCallbackGetKeyObjectIDEx(&g_Meru.ob_cookie, keyObject,
                                                 NULL, &name, 0);
        if (NT_SUCCESS(st) && name != NULL) {
            MeruEmit(MeruEvtRegistryOp, pid, NULL, (ULONGLONG)op, name);
            CmCallbackReleaseKeyObjectIDEx(name);
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS MeruCallbacksStart(_In_ ULONG policy)
{
    NTSTATUS st;

    if (policy & MERU_POL_PROCESS) {
        st = PsSetCreateProcessNotifyRoutineEx(MeruProcessNotify, FALSE);
        if (!NT_SUCCESS(st)) return st;
        g_Meru.cb_process = TRUE;
    }
    if (policy & MERU_POL_THREAD) {
        st = PsSetCreateThreadNotifyRoutine(MeruThreadNotify);
        if (!NT_SUCCESS(st)) goto fail;
        g_Meru.cb_thread = TRUE;
    }
    if (policy & MERU_POL_IMAGE) {
        st = PsSetLoadImageNotifyRoutine(MeruImageNotify);
        if (!NT_SUCCESS(st)) goto fail;
        g_Meru.cb_image = TRUE;
    }
    if (policy & MERU_POL_REGISTRY) {
        /* Altitude must be unique per driver; 380000-389999 is the FSFilter
         * activity-monitor range CmRegisterCallbackEx expects. */
        UNICODE_STRING altitude = RTL_CONSTANT_STRING(L"380042");
        st = CmRegisterCallbackEx(MeruRegistryNotify, &altitude, g_Meru.driver,
                                  NULL, &g_Meru.ob_cookie, NULL);
        if (!NT_SUCCESS(st)) goto fail;
        g_Meru.cb_registry = TRUE;
    }
    return STATUS_SUCCESS;

fail:
    MeruCallbacksStop();
    return st;
}

VOID MeruCallbacksStop(VOID)
{
    if (g_Meru.cb_registry) {
        CmUnRegisterCallback(g_Meru.ob_cookie);
        g_Meru.ob_cookie.QuadPart = 0;
        g_Meru.cb_registry = FALSE;
    }
    if (g_Meru.cb_image) {
        PsRemoveLoadImageNotifyRoutine(MeruImageNotify);
        g_Meru.cb_image = FALSE;
    }
    if (g_Meru.cb_thread) {
        PsRemoveCreateThreadNotifyRoutine(MeruThreadNotify);
        g_Meru.cb_thread = FALSE;
    }
    if (g_Meru.cb_process) {
        PsSetCreateProcessNotifyRoutineEx(MeruProcessNotify, TRUE);
        g_Meru.cb_process = FALSE;
    }
}
