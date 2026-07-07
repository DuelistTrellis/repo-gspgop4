#include "events.h"

VOID MeruRingInit(_Out_ PMERU_RING ring)
{
    KeInitializeSpinLock(&ring->lock);
    ring->head = 0;
    ring->tail = 0;
    ring->dropped = 0;
    RtlZeroMemory(ring->slots, sizeof(ring->slots));
}

static ULONG MeruRingCountLocked(PMERU_RING ring)
{
    LONG h = ring->head, t = ring->tail;
    LONG n = h - t;
    if (n < 0) n += MERU_RING_CAPACITY;
    return (ULONG)n;
}

VOID MeruRingPush(_Inout_ PMERU_RING ring, _In_ const MERU_EVENT *evt)
{
    KIRQL irql;
    KeAcquireSpinLock(&ring->lock, &irql);

    /* Leave one slot empty to distinguish full from empty. */
    if (MeruRingCountLocked(ring) >= (MERU_RING_CAPACITY - 1)) {
        ring->dropped++;
        KeReleaseSpinLock(&ring->lock, irql);
        return;
    }

    ring->slots[ring->head] = *evt;
    ring->head = (ring->head + 1) % MERU_RING_CAPACITY;

    KeReleaseSpinLock(&ring->lock, irql);
}

ULONG MeruRingDrain(_Inout_ PMERU_RING ring,
                    _Out_writes_(max) MERU_EVENT *out,
                    _In_ ULONG max,
                    _Out_ ULONG *dropped)
{
    KIRQL irql;
    ULONG copied = 0;

    KeAcquireSpinLock(&ring->lock, &irql);

    while (copied < max && ring->tail != ring->head) {
        out[copied++] = ring->slots[ring->tail];
        ring->tail = (ring->tail + 1) % MERU_RING_CAPACITY;
    }

    *dropped = (ULONG)ring->dropped;
    ring->dropped = 0;

    KeReleaseSpinLock(&ring->lock, irql);
    return copied;
}
