/*
 * protect.c — analyzer self-protection for MeruKmon (plan D: "protect the
 * analyzer"). Registers an object-manager callback that strips dangerous access
 * rights (terminate / write-memory / create-thread / suspend) from handles that
 * other processes try to open to the protected analyzer pid. Malware that tries
 * to kill or tamper with the analyzer gets a neutered handle instead.
 *
 * Requires the driver image to be signed (ObRegisterCallbacks refuses unsigned
 * images unless the loader disables integrity checks on a test-signed box).
 */
#include "meru_kmon.h"

/*
 * Process-specific access rights. These live in the user-mode <winnt.h> and are
 * not exposed by the kernel headers (<ntddk.h>/<ntifs.h>), so define the subset
 * we strip here. Values mirror <winnt.h>.
 */
#ifndef PROCESS_TERMINATE
#define PROCESS_TERMINATE       0x0001
#define PROCESS_CREATE_THREAD   0x0002
#define PROCESS_VM_OPERATION    0x0008
#define PROCESS_VM_WRITE        0x0020
#define PROCESS_SET_INFORMATION 0x0200
#define PROCESS_SUSPEND_RESUME  0x0800
#endif

static const UINT16 kAltitude = 0;  /* set from the registered UNICODE altitude */
static UNICODE_STRING g_Altitude = RTL_CONSTANT_STRING(L"421000");

#define MERU_STRIP_RIGHTS \
    (PROCESS_TERMINATE | PROCESS_VM_WRITE | PROCESS_VM_OPERATION | \
     PROCESS_CREATE_THREAD | PROCESS_SUSPEND_RESUME | PROCESS_SET_INFORMATION)

static OB_PREOP_CALLBACK_STATUS MeruPreOp(PVOID Context,
                                          POB_PRE_OPERATION_INFORMATION Info)
{
    UNREFERENCED_PARAMETER(Context);
    HANDLE targetPid;
    ACCESS_MASK *desired;

    if (Info->ObjectType != *PsProcessType) return OB_PREOP_SUCCESS;
    if (g_Meru.session.protected_pid == 0) return OB_PREOP_SUCCESS;

    targetPid = PsGetProcessId((PEPROCESS)Info->Object);
    if ((ULONG)(ULONG_PTR)targetPid != g_Meru.session.protected_pid)
        return OB_PREOP_SUCCESS;

    /* Never neuter a handle the protected process opens to itself. */
    if ((ULONG)(ULONG_PTR)PsGetCurrentProcessId() == g_Meru.session.protected_pid)
        return OB_PREOP_SUCCESS;

    if (Info->Operation == OB_OPERATION_HANDLE_CREATE)
        desired = &Info->Parameters->CreateHandleInformation.DesiredAccess;
    else
        desired = &Info->Parameters->DuplicateHandleInformation.DesiredAccess;

    if (*desired & MERU_STRIP_RIGHTS) {
        MeruEmit(MeruEvtProtectDenied, targetPid,
                 PsGetCurrentProcessId(), (ULONGLONG)*desired, NULL);
        *desired &= ~MERU_STRIP_RIGHTS;
    }

    return OB_PREOP_SUCCESS;
}

NTSTATUS MeruProtectEnable(_In_ ULONG pid)
{
    NTSTATUS st;
    OB_OPERATION_REGISTRATION op;
    OB_CALLBACK_REGISTRATION reg;

    UNREFERENCED_PARAMETER(kAltitude);
    g_Meru.session.protected_pid = pid;

    if (g_Meru.ob_handle != NULL) return STATUS_SUCCESS; /* already armed */

    RtlZeroMemory(&op, sizeof(op));
    op.ObjectType = PsProcessType;
    op.Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    op.PreOperation = MeruPreOp;
    op.PostOperation = NULL;

    RtlZeroMemory(&reg, sizeof(reg));
    reg.Version = OB_FLT_REGISTRATION_VERSION;
    reg.OperationRegistrationCount = 1;
    reg.Altitude = g_Altitude;
    reg.RegistrationContext = NULL;
    reg.OperationRegistration = &op;

    st = ObRegisterCallbacks(&reg, &g_Meru.ob_handle);
    if (!NT_SUCCESS(st)) {
        g_Meru.ob_handle = NULL;
        g_Meru.session.protected_pid = 0;
    }
    return st;
}

VOID MeruProtectDisable(VOID)
{
    g_Meru.session.protected_pid = 0;
    if (g_Meru.ob_handle != NULL) {
        ObUnRegisterCallbacks(g_Meru.ob_handle);
        g_Meru.ob_handle = NULL;
    }
}
