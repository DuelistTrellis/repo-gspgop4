/*
 * minifilter.c — file-system telemetry for MeruKmon via the Filter Manager
 * (plan §157: CAPE-style file traces). Registers a minifilter and emits a
 * MeruEvtFileOp for create/write/set-info operations issued by the target.
 *
 * The minifilter is registered at DriverEntry (FltRegisterFilter needs the
 * driver object) but only produces events while a session with MERU_POL_FILE is
 * active and the operation belongs to the monitored pid.
 */
#include <fltKernel.h>
#include "meru_kmon.h"

static PFLT_FILTER g_Filter = NULL;

static FLT_PREOP_CALLBACK_STATUS MeruPreFileOp(
    PFLT_CALLBACK_DATA Data,
    PCFLT_RELATED_OBJECTS FltObjects,
    PVOID *CompletionContext)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(CompletionContext);

    HANDLE pid = PsGetCurrentProcessId();

    if ((g_Meru.session.policy & MERU_POL_FILE) && MeruIsTarget(pid)) {
        PFLT_FILE_NAME_INFORMATION ni = NULL;
        NTSTATUS st = FltGetFileNameInformation(
            Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &ni);
        if (NT_SUCCESS(st) && ni != NULL) {
            FltParseFileNameInformation(ni);
            MeruEmit(MeruEvtFileOp, pid, NULL,
                     (ULONGLONG)Data->Iopb->MajorFunction, &ni->Name);
            FltReleaseFileNameInformation(ni);
        }
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static const FLT_OPERATION_REGISTRATION kOps[] = {
    { IRP_MJ_CREATE,            0, MeruPreFileOp, NULL },
    { IRP_MJ_WRITE,             0, MeruPreFileOp, NULL },
    { IRP_MJ_SET_INFORMATION,   0, MeruPreFileOp, NULL },
    { IRP_MJ_OPERATION_END }
};

static NTSTATUS MeruFilterUnloadCb(FLT_FILTER_UNLOAD_FLAGS Flags);

static const FLT_REGISTRATION kFilterReg = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    0,
    NULL,
    kOps,
    MeruFilterUnloadCb,
    NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL, NULL,
};

static NTSTATUS MeruFilterUnloadCb(FLT_FILTER_UNLOAD_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(Flags);
    if (g_Filter != NULL) {
        FltUnregisterFilter(g_Filter);
        g_Filter = NULL;
    }
    return STATUS_SUCCESS;
}

NTSTATUS MeruMinifilterInit(PDRIVER_OBJECT drv)
{
    NTSTATUS st = FltRegisterFilter(drv, &kFilterReg, &g_Filter);
    if (!NT_SUCCESS(st)) return st;

    st = FltStartFiltering(g_Filter);
    if (!NT_SUCCESS(st)) {
        FltUnregisterFilter(g_Filter);
        g_Filter = NULL;
    }
    return st;
}

VOID MeruMinifilterUnload(VOID)
{
    if (g_Filter != NULL) {
        FltUnregisterFilter(g_Filter);
        g_Filter = NULL;
    }
}
