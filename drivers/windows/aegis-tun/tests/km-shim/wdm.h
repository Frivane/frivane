/*
 * Host stand-in for the single WDK symbol src/atr_platform_km.c uses, so the
 * host tests can execute that file unchanged. KeMemoryBarrier is a full
 * hardware and compiler barrier; a sequentially consistent fence is its
 * host equivalent.
 */
#ifndef AEGIS_TUN_TEST_WDM_SHIM_H
#define AEGIS_TUN_TEST_WDM_SHIM_H
#define KeMemoryBarrier() __atomic_thread_fence(__ATOMIC_SEQ_CST)
#endif
