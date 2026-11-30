/*
 * Kernel memory-order primitives for ring_core.c.
 *
 * ring_core.c includes no WDK header, so the kernel build supplies these.
 * KeMemoryBarrier is a full hardware and compiler barrier on x64 and ARM64;
 * MSVC on ARM64 defaults to /volatile:iso, so the explicit barrier is what
 * gives acquire/release ordering there.
 */
#include <wdm.h>

#include "ring_core.h"

atr_u32 atr_load_acquire_u32(const volatile atr_u32 *address)
{
    atr_u32 value = *address;
    KeMemoryBarrier();
    return value;
}

void atr_store_release_u32(volatile atr_u32 *address, atr_u32 value)
{
    KeMemoryBarrier();
    *address = value;
}

void atr_full_fence(void)
{
    KeMemoryBarrier();
}
