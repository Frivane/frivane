/*
 * aegis-tun shared-ring ABI and the kernel-side validation core.
 *
 * This header and ring_core.c include no WDK header. The driver and the host
 * unit tests compile the same source, so every read of memory that user mode
 * can write is exercised by hostile host tests (tests/ring_core_test.c).
 *
 * The userspace half of the same ABI is aegis-core/src/aegis_tun_ring.rs and
 * the contract is docs/platforms/windows/aegis-tun-ring.md. The constants
 * below must stay equal to the Rust ones; scripts/qa/b04/
 * test_aegis_tun_ring_source.py compares them.
 *
 * Trust model: the mapping is shared with a user-mode process. The kernel
 * never reads back a header field it owns (geometry, its own cursors, its
 * counters). It reads exactly one user-owned cursor per operation, once, and
 * every record header once, into locals that are validated before use.
 */
#ifndef AEGIS_TUN_RING_CORE_H
#define AEGIS_TUN_RING_CORE_H

#include <stddef.h>

#if defined(AEGIS_TUN_KERNEL)
typedef unsigned __int8 atr_u8;
typedef unsigned __int16 atr_u16;
typedef unsigned __int32 atr_u32;
typedef unsigned __int64 atr_u64;
#else
#include <stdint.h>
typedef uint8_t atr_u8;
typedef uint16_t atr_u16;
typedef uint32_t atr_u32;
typedef uint64_t atr_u64;
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Mapping header. Little-endian, version 2. */
#define ATR_MAGIC 0x31474541u /* "AEG1" */
#define ATR_ABI_VERSION 2u
#define ATR_HEADER_BYTES 256u
#define ATR_MIN_CAPACITY 0x10000u
#define ATR_MAX_CAPACITY 0x1000000u
#define ATR_DEFAULT_CAPACITY 0x200000u
#define ATR_MIN_MTU 1280u
#define ATR_MAX_MTU 1500u
#define ATR_MIN_PACKET 20u
#define ATR_STATE_RUNNING 1u
#define ATR_STATE_STOPPED 2u
#define ATR_KIND_DATA 1u
#define ATR_KIND_PAD 2u
#define ATR_RECORD_HEADER 8u
#define ATR_MAX_RECORD ((ATR_RECORD_HEADER + ATR_MAX_MTU + 7u) & ~7u)

#define ATR_OFF_MAGIC 0u
#define ATR_OFF_ABI 4u
#define ATR_OFF_HEADER 8u
#define ATR_OFF_CAPACITY 12u
#define ATR_OFF_MTU 16u
#define ATR_OFF_STATE 20u
#define ATR_OFF_SEND_HEAD 24u    /* user-owned: user produces the send ring */
#define ATR_OFF_SEND_TAIL 28u    /* kernel-owned */
#define ATR_OFF_RECV_HEAD 32u    /* kernel-owned: kernel produces the recv ring */
#define ATR_OFF_RECV_TAIL 36u    /* user-owned */
#define ATR_OFF_SEND_DROPPED 40u /* kernel-owned */
#define ATR_OFF_RECV_DROPPED 44u /* kernel-owned */
#define ATR_OFF_SEND_WAITING 48u /* kernel-owned: 1 while the consumer sleeps */
#define ATR_OFF_RECV_WAITING 52u /* user-owned: nonzero while user mode sleeps */

/*
 * Control device: FILE_DEVICE_UNKNOWN, METHOD_BUFFERED, and the caller's
 * handle must carry FILE_READ_DATA | FILE_WRITE_DATA (access bits 3 << 14),
 * so a handle opened with lesser rights cannot issue them.
 */
#define ATR_CTL_CODE(function) ((0x22u << 16) | (3u << 14) | ((function) << 2))
#define ATR_IOCTL_CREATE ATR_CTL_CODE(0x800u)
#define ATR_IOCTL_DELETE ATR_CTL_CODE(0x801u)
#define ATR_IOCTL_EXCHANGE ATR_CTL_CODE(0x802u)

#define ATR_NAME_UNITS 64u
#define ATR_CREATE_REQUEST_BYTES 148u
#define ATR_CREATE_RESPONSE_BYTES 24u
#define ATR_EXCHANGE_RESPONSE_BYTES 56u
#define ATR_GUID_TEXT_CHARS 36u

typedef enum atr_status {
    ATR_OK = 0,
    ATR_EMPTY = 1,    /* nothing to consume */
    ATR_FULL = 2,     /* no room; the packet is dropped by the caller */
    ATR_CORRUPT = 3,  /* the peer broke the protocol; the ring is faulted */
    ATR_REJECTED = 4, /* this input is invalid; nothing was published */
    ATR_STOPPED = 5   /* the ring was stopped or faulted earlier */
} atr_status;

/*
 * Kernel view of one session mapping. Every field is kernel-private; none of
 * them is ever loaded from the shared mapping.
 */
typedef struct atr_ring {
    volatile atr_u8 *base;
    atr_u32 capacity;
    atr_u32 mtu;
    atr_u32 send_tail; /* consumer cursor, owned by the single send worker */
    atr_u32 recv_head; /* producer cursor, serialized by the caller's lock */
    atr_u32 send_dropped;
    atr_u32 recv_dropped;
    volatile atr_u32 stopped; /* sticky; 0 -> 1 only */
    volatile atr_u32 faulted; /* sticky; 0 -> 1 only */
} atr_ring;

/*
 * Copies `length` bytes of the packet to `dst` and returns the number of
 * bytes copied. Anything other than `length` cancels the record.
 */
typedef atr_u32 (*atr_gather_fn)(void *context, atr_u8 *dst, atr_u32 length);

int atr_valid_capacity(atr_u32 capacity);
int atr_valid_mtu(atr_u32 mtu);
size_t atr_mapping_bytes(atr_u32 capacity);

/* Zeroes the whole mapping and writes a running header. */
atr_status atr_ring_init(atr_ring *ring, void *mapping, size_t mapping_bytes,
                         atr_u32 capacity, atr_u32 mtu);
/* Publishes STOPPED. Queued records stay readable for user mode. */
void atr_ring_stop(atr_ring *ring);
/* Marks the ring faulted (sticky) and publishes STOPPED. */
void atr_ring_fault(atr_ring *ring);
int atr_ring_faulted(const atr_ring *ring);

/* Send ring (user -> kernel). Single consumer: the session worker. */
atr_status atr_send_pop(atr_ring *ring, atr_u8 *dst, atr_u32 dst_capacity,
                        atr_u32 *length);
/* Bytes queued by user mode, or 0 when the cursor is invalid. */
atr_u32 atr_send_backlog(atr_ring *ring);
/* Sets SEND_WAITING, then rechecks; nonzero means do not sleep. */
int atr_send_arm_wait(atr_ring *ring);
void atr_send_disarm_wait(atr_ring *ring);
void atr_send_count_drop(atr_ring *ring);

/* Recv ring (kernel -> user). Callers serialize producers with one lock. */
atr_status atr_recv_push(atr_ring *ring, atr_u32 length, atr_gather_fn gather,
                         void *context);
void atr_recv_count_drop(atr_ring *ring);
/*
 * Call after publishing recv records. Issues a full fence, then reads the
 * user-owned RECV_WAITING flag once; nonzero means signal the recv event.
 * User mode sets the flag, fences, and rechecks recv_head before sleeping.
 */
int atr_recv_wakeup_needed(atr_ring *ring);

/* IOCTL wire formats. */
typedef struct atr_create_request {
    atr_u32 abi_version;
    atr_u32 mtu;
    atr_u32 capacity; /* resolved: 0 on the wire becomes the default */
    atr_u32 name_units;
    atr_u16 name[ATR_NAME_UNITS];
} atr_create_request;

atr_status atr_parse_create_request(const void *buffer, size_t length,
                                    atr_create_request *out);
int atr_same_name(const atr_create_request *a, const atr_create_request *b);
void atr_encode_create_response(atr_u8 out[ATR_CREATE_RESPONSE_BYTES],
                                atr_u32 mtu, atr_u32 capacity, atr_u64 luid);
void atr_encode_exchange_response(atr_u8 out[ATR_EXCHANGE_RESPONSE_BYTES],
                                  atr_u32 mtu, atr_u32 capacity,
                                  atr_u64 section, atr_u64 recv_event,
                                  atr_u64 peer_lost, atr_u64 send_event);

/*
 * Stable adapter identity: RFC 4122 version 5 over the fixed namespace and
 * the UTF-8 adapter name, uppercase text without braces. Matches
 * stable_adapter_guid/instance_id in aegis_tun_ring.rs.
 */
atr_status atr_adapter_instance_id(const atr_u16 *name, atr_u32 units,
                                   char out[ATR_GUID_TEXT_CHARS + 1]);
/* PnP instance ID "...\AEGIS\<guid>" (UTF-16, `units` may include a NUL). */
int atr_instance_id_matches(const atr_u16 *instance_id, size_t units,
                            const char guid_text[ATR_GUID_TEXT_CHARS + 1]);

typedef struct atr_candidate {
    int identity_known;
    int identity_matches;
    int available;
} atr_candidate;

#define ATR_SELECT_NONE (-1)
#define ATR_SELECT_AMBIGUOUS (-2)
#define ATR_SELECT_BUSY (-3)
int atr_select_adapter(const atr_candidate *candidates, size_t count);

/* Bounded copy for OID queries. */
atr_status atr_copy_out(void *dst, atr_u32 dst_length, const void *src,
                        atr_u32 src_length, atr_u32 *written, atr_u32 *needed);

/* Exposed for tests. */
void atr_sha1(const atr_u8 *data, size_t length, atr_u8 digest[20]);

/*
 * Memory-order primitives on the shared mapping. The host build uses
 * compiler atomics; the kernel build links atr_platform_km.c, which uses
 * KeMemoryBarrier.
 */
atr_u32 atr_load_acquire_u32(const volatile atr_u32 *address);
void atr_store_release_u32(volatile atr_u32 *address, atr_u32 value);
void atr_full_fence(void);

#ifdef __cplusplus
}
#endif

#endif /* AEGIS_TUN_RING_CORE_H */
