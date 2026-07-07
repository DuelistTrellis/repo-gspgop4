/*
 * events.h — bounded kernel event ring for MeruKmon.
 *
 * Producers are the kernel notification callbacks (DISPATCH_LEVEL and below);
 * the single consumer is the user-mode PULL_EVENTS IOCTL path (PASSIVE_LEVEL).
 * A spin lock guards the indices so producers at raised IRQL stay correct.
 */
#ifndef MERU_EVENTS_H
#define MERU_EVENTS_H

#include <ntddk.h>
#include "meru_ioctl.h"

#define MERU_RING_CAPACITY 4096  /* power of two, ~ MERU_RING_CAPACITY events */

typedef struct _MERU_RING {
    KSPIN_LOCK lock;
    volatile LONG head;   /* next write slot (mod capacity) */
    volatile LONG tail;   /* next read slot  (mod capacity) */
    volatile LONG dropped;/* overflow counter since last drain */
    MERU_EVENT   slots[MERU_RING_CAPACITY];
} MERU_RING, *PMERU_RING;

VOID   MeruRingInit(_Out_ PMERU_RING ring);

/* Enqueue a fully-populated event. Safe up to DISPATCH_LEVEL. On overflow the
 * oldest is kept and the new event is dropped (dropped counter incremented). */
VOID   MeruRingPush(_Inout_ PMERU_RING ring, _In_ const MERU_EVENT *evt);

/* Drain up to `max` events into `out`; returns count copied and reports how many
 * were dropped since the previous drain (then resets that counter). */
ULONG  MeruRingDrain(_Inout_ PMERU_RING ring,
                     _Out_writes_(max) MERU_EVENT *out,
                     _In_ ULONG max,
                     _Out_ ULONG *dropped);

#endif /* MERU_EVENTS_H */
