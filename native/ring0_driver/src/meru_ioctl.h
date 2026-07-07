/*
 * meru_ioctl.h — shared ring-0 <-> ring-3 contract for the MeruKmon driver.
 *
 * This header is deliberately dependency-free (no <ntddk.h> / <windows.h>) so it
 * can be included verbatim by:
 *   - the kernel-mode driver (native/ring0_driver/src/*.c), and
 *   - the user-mode Rust bridge (engines/sandbox/crates/ring0_bridge) via its
 *     hand-mirrored definitions (kept in lock-step with this file).
 *
 * IOCTL map (plan §D22 / §277):
 *   0x800 START         — begin monitoring for a target (by pid or image path)
 *   0x801 STOP          — stop monitoring / tear down the current session
 *   0x802 PULL_EVENTS   — copy pending event records out of the kernel ring
 *   0x803 SET_POLICY    — set the monitoring/isolation policy bitmask
 *   0x804 PROTECT_PROC  — mark a pid as protected (strip dangerous handle rights)
 *   0x805 VMCALL        — forward a hypercall to the ring -1 VMM (D33)
 *   0x806 READ_DUMP     — copy the shared W^X dump frame out to ring 3 (D33)
 */
#ifndef MERU_IOCTL_H
#define MERU_IOCTL_H

#ifdef _KERNEL_MODE
#include <ntddk.h>
#else
#include <winioctl.h>
#endif

/* User-visible device path: \\.\MeruKmon */
#define MERU_DEVICE_NAME    L"\\Device\\MeruKmon"
#define MERU_DOS_NAME       L"\\DosDevices\\MeruKmon"
#define MERU_USER_PATH      L"\\\\.\\MeruKmon"

/* Custom device type (>= 0x8000 is reserved for third parties, per WDK docs). */
#define MERU_DEVICE_TYPE    0x8123

#define MERU_IOCTL(code) \
    CTL_CODE(MERU_DEVICE_TYPE, (code), METHOD_BUFFERED, FILE_ANY_ACCESS)

#define IOCTL_MERU_START         MERU_IOCTL(0x800)
#define IOCTL_MERU_STOP          MERU_IOCTL(0x801)
#define IOCTL_MERU_PULL_EVENTS   MERU_IOCTL(0x802)
#define IOCTL_MERU_SET_POLICY    MERU_IOCTL(0x803)
#define IOCTL_MERU_PROTECT_PROC  MERU_IOCTL(0x804)
#define IOCTL_MERU_VMCALL        MERU_IOCTL(0x805)
#define IOCTL_MERU_READ_DUMP     MERU_IOCTL(0x806)

/* One guest page; the shared dump frame the VMM copies pre-write bytes into. */
#define MERU_PAGE_SIZE           4096u

/* Fixed-width ints without pulling in <stdint.h> in kernel mode. */
typedef unsigned char      meru_u8;
typedef unsigned short     meru_u16;
typedef unsigned int       meru_u32;
typedef unsigned long long meru_u64;

/* ---- policy bitmask (IOCTL_MERU_SET_POLICY input) ---- */
#define MERU_POL_PROCESS    0x00000001u  /* process create/exit notifications  */
#define MERU_POL_THREAD     0x00000002u  /* thread create/exit notifications   */
#define MERU_POL_IMAGE      0x00000004u  /* image (module) load notifications  */
#define MERU_POL_FILE       0x00000008u  /* minifilter file I/O notifications  */
#define MERU_POL_REGISTRY   0x00000010u  /* CmRegisterCallbackEx notifications */
#define MERU_POL_PROTECT    0x00000020u  /* enable ObRegisterCallbacks shield  */
#define MERU_POL_ISOLATE    0x00000040u  /* block target's net/child spawns    */

/* ---- event kinds (MeruEvent.kind) ---- */
typedef enum _MERU_EVENT_KIND {
    MeruEvtProcessCreate = 1,
    MeruEvtProcessExit   = 2,
    MeruEvtThreadCreate  = 3,
    MeruEvtThreadExit    = 4,
    MeruEvtImageLoad     = 5,
    MeruEvtFileOp        = 6,
    MeruEvtRegistryOp    = 7,
    MeruEvtProtectDenied = 8,  /* a stripped handle-open attempt was observed  */
} MERU_EVENT_KIND;

#define MERU_EVENT_PATH_CCH 260  /* max UTF-16 chars in the inline path field  */

/*
 * A single monitoring event. Fixed-size so the ring is a simple array and the
 * user-mode side can map records without a secondary allocator. `path` is the
 * image/file/registry path (UTF-16, NUL-padded); `extra` carries a kind-specific
 * scalar (e.g. base address for image loads, desired-access for protect-denied).
 */
#pragma pack(push, 1)
typedef struct _MERU_EVENT {
    meru_u32 kind;        /* MERU_EVENT_KIND */
    meru_u32 pid;         /* subject process id */
    meru_u32 parent_pid;  /* for process-create; 0 otherwise */
    meru_u32 tid;         /* for thread events; 0 otherwise */
    meru_u64 timestamp;   /* KeQuerySystemTimePrecise (100ns units) */
    meru_u64 extra;       /* base addr / access mask / status, kind-specific */
    meru_u16 path_cch;    /* used chars in `path` */
    meru_u16 path[MERU_EVENT_PATH_CCH];
} MERU_EVENT, *PMERU_EVENT;
#pragma pack(pop)

/* ---- IOCTL_MERU_START input ---- */
#pragma pack(push, 1)
typedef struct _MERU_START_REQUEST {
    meru_u32 target_pid;             /* 0 => match by image path instead */
    meru_u32 policy;                 /* MERU_POL_* bitmask */
    meru_u16 image_path_cch;
    meru_u16 image_path[MERU_EVENT_PATH_CCH];
} MERU_START_REQUEST, *PMERU_START_REQUEST;
#pragma pack(pop)

/* ---- IOCTL_MERU_PROTECT_PROC input ---- */
#pragma pack(push, 1)
typedef struct _MERU_PROTECT_REQUEST {
    meru_u32 pid;      /* analyzer pid to shield */
    meru_u32 enable;   /* 1 = protect, 0 = release */
} MERU_PROTECT_REQUEST, *PMERU_PROTECT_REQUEST;
#pragma pack(pop)

/*
 * IOCTL_MERU_PULL_EVENTS: output buffer is a header followed by `count`
 * MERU_EVENT records. `dropped` reports how many events the ring had to discard
 * since the last pull (overflow), so the consumer can flag lossy traces.
 */
#pragma pack(push, 1)
typedef struct _MERU_PULL_HEADER {
    meru_u32 count;      /* records that follow this header */
    meru_u32 dropped;    /* events dropped due to ring overflow since last pull */
} MERU_PULL_HEADER, *PMERU_PULL_HEADER;
#pragma pack(pop)

/*
 * IOCTL_MERU_VMCALL (D33): the ring-0 anchor forwards a hypercall to the ring -1
 * MeruVMM on behalf of a ring-3 request. `cmd` is a `ring_minus1::vmcall::VmCall`
 * opcode; `arg1`/`arg2` land in the guest RCX/RDX. The VMM answers with a status
 * word and an optional payload scalar (mirrors `ring0_bridge`'s
 * `VMCALL_REQUEST_SIZE`/`VMCALL_REPLY_SIZE`, both packed + little-endian).
 */
#pragma pack(push, 1)
typedef struct _MERU_VMCALL_REQUEST {
    meru_u32 cmd;    /* VmCall opcode (low 16 bits significant) */
    meru_u64 arg1;   /* -> guest RCX */
    meru_u64 arg2;   /* -> guest RDX */
} MERU_VMCALL_REQUEST, *PMERU_VMCALL_REQUEST;

typedef struct _MERU_VMCALL_REPLY {
    meru_u32 status;   /* MERU_VMCALL_* status code below */
    meru_u64 payload;  /* VMM-returned scalar (guest RDX) */
} MERU_VMCALL_REPLY, *PMERU_VMCALL_REPLY;
#pragma pack(pop)

/* IOCTL_MERU_VMCALL status words (reply.status). */
#define MERU_VMCALL_OK           0u  /* VMM handled the hypercall               */
#define MERU_VMCALL_NO_VMM       1u  /* no VMM hyperjacked; hypercall not issued */
#define MERU_VMCALL_BAD_REQUEST  2u  /* malformed / short input buffer          */

/* VmCall opcode the anchor recognises so it can cache the dumped page bytes for
 * a subsequent IOCTL_MERU_READ_DUMP. Mirror of `ring_minus1::vmcall` /
 * `ring0_bridge::vmcall_cmd::DUMP_PAGE`. */
#define MERU_VMCALL_CMD_DUMP_PAGE 0x0001u

/*
 * IOCTL_MERU_READ_DUMP (D33): copy the shared dump frame — into which the VMM
 * parked a guest page during the most recent DUMP_PAGE hypercall — out to ring
 * 3. No input. Output is this header followed by `len` page bytes. `len` is 0
 * when no page has been dumped yet. Mirrors `ring0_bridge::ioctl` encode/decode.
 */
#pragma pack(push, 1)
typedef struct _MERU_DUMP_REPLY {
    meru_u64 gpa;    /* guest-physical address the page was dumped from */
    meru_u32 len;    /* valid bytes that follow (<= MERU_PAGE_SIZE)      */
    /* meru_u8 bytes[len];  — variable-length page payload follows       */
} MERU_DUMP_REPLY, *PMERU_DUMP_REPLY;
#pragma pack(pop)

#endif /* MERU_IOCTL_H */
