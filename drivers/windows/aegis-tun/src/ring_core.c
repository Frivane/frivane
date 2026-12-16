/*
 * aegis-tun kernel ring core. No WDK header: see ring_core.h.
 *
 * Rules applied throughout:
 *  - Geometry, the kernel's own cursors and counters come from atr_ring,
 *    never from the mapping.
 *  - A user-owned word (send_head, recv_tail, a record kind/length) is loaded
 *    exactly once per operation into a local, then validated, then used.
 *  - All arithmetic is on 32-bit values bounded by ATR_MAX_CAPACITY and
 *    ATR_MAX_RECORD, so no sum below can wrap.
 *  - Payload bytes are copied once between the mapping and kernel memory;
 *    the kernel never parses a packet in place.
 */
#include "ring_core.h"

#include <string.h>

#if defined(ATR_TEST_HOOKS)
/*
 * Provided by the host tests: observe (and may rewrite) each shared load,
 * observe each shared store and each full fence, so the tests can check the
 * order the wakeup handshake depends on. The kernel build has no hooks.
 */
void atr_test_after_read(const atr_ring *ring, atr_u32 offset, atr_u32 value);
void atr_test_after_write(const atr_ring *ring, atr_u32 offset, atr_u32 value);
void atr_test_on_fence(void);
#define ATR_AFTER_READ(ring, offset, value) atr_test_after_read((ring), (offset), (value))
#define ATR_AFTER_WRITE(ring, offset, value) atr_test_after_write((ring), (offset), (value))
#define ATR_ON_FENCE() atr_test_on_fence()
#else
#define ATR_AFTER_READ(ring, offset, value) ((void)0)
#define ATR_AFTER_WRITE(ring, offset, value) ((void)0)
#define ATR_ON_FENCE() ((void)0)
#endif

#if !defined(AEGIS_TUN_KERNEL)
atr_u32 atr_load_acquire_u32(const volatile atr_u32 *address)
{
    return __atomic_load_n(address, __ATOMIC_ACQUIRE);
}

void atr_store_release_u32(volatile atr_u32 *address, atr_u32 value)
{
    __atomic_store_n(address, value, __ATOMIC_RELEASE);
}

void atr_full_fence(void)
{
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    ATR_ON_FENCE();
}
#endif

/* ------------------------------------------------------------------ */
/* Shared-memory accessors. Offsets are relative to ring->base.         */
/* ------------------------------------------------------------------ */

static volatile atr_u32 *word_at(const atr_ring *ring, atr_u32 offset)
{
    return (volatile atr_u32 *)(ring->base + offset);
}

/*
 * Bulk byte copies use memcpy/memset on the mapping. The volatile qualifier
 * matters for the single-word cursor and record-header loads above, not for
 * payload bytes that are copied exactly once.
 */
static atr_u8 *bytes_at(const atr_ring *ring, atr_u32 offset)
{
    return (atr_u8 *)(size_t)(ring->base + offset);
}

/* One acquire load of a user-owned header word. */
static atr_u32 shared_acquire(const atr_ring *ring, atr_u32 offset)
{
    atr_u32 value = atr_load_acquire_u32(word_at(ring, offset));
    ATR_AFTER_READ(ring, offset, value);
    return value;
}

/* One plain load of a word inside a published record. */
static atr_u32 shared_load(const atr_ring *ring, atr_u32 offset)
{
    atr_u32 value = *word_at(ring, offset);
    ATR_AFTER_READ(ring, offset, value);
    return value;
}

static void shared_store(const atr_ring *ring, atr_u32 offset, atr_u32 value)
{
    *word_at(ring, offset) = value;
    ATR_AFTER_WRITE(ring, offset, value);
}

static void shared_release(const atr_ring *ring, atr_u32 offset, atr_u32 value)
{
    atr_store_release_u32(word_at(ring, offset), value);
    ATR_AFTER_WRITE(ring, offset, value);
}

static atr_u32 send_data(const atr_ring *ring, atr_u32 position)
{
    (void)ring;
    return ATR_HEADER_BYTES + position;
}

static atr_u32 recv_data(const atr_ring *ring, atr_u32 position)
{
    return ATR_HEADER_BYTES + ring->capacity + position;
}

static atr_u32 record_bytes(atr_u32 length)
{
    /* length <= ATR_MAX_MTU here, so this cannot wrap. */
    return (ATR_RECORD_HEADER + length + 7u) & ~7u;
}

static int ring_closed(const atr_ring *ring)
{
    return atr_load_acquire_u32(&ring->stopped) != 0u || atr_ring_faulted(ring);
}

/* ------------------------------------------------------------------ */
/* Geometry and lifecycle.                                              */
/* ------------------------------------------------------------------ */

int atr_valid_capacity(atr_u32 capacity)
{
    return capacity >= ATR_MIN_CAPACITY && capacity <= ATR_MAX_CAPACITY &&
           (capacity & (capacity - 1u)) == 0u;
}

int atr_valid_mtu(atr_u32 mtu)
{
    return mtu >= ATR_MIN_MTU && mtu <= ATR_MAX_MTU;
}

size_t atr_mapping_bytes(atr_u32 capacity)
{
    return (size_t)ATR_HEADER_BYTES + 2u * (size_t)capacity;
}

atr_status atr_ring_init(atr_ring *ring, void *mapping, size_t mapping_bytes,
                         atr_u32 capacity, atr_u32 mtu)
{
    if (ring == NULL || mapping == NULL || ((size_t)mapping & 7u) != 0u ||
        !atr_valid_capacity(capacity) || !atr_valid_mtu(mtu) ||
        mapping_bytes < atr_mapping_bytes(capacity)) {
        return ATR_REJECTED;
    }
    memset(ring, 0, sizeof(*ring));
    ring->base = (volatile atr_u8 *)mapping;
    ring->capacity = capacity;
    ring->mtu = mtu;
    /* No stale byte from any earlier owner of these pages stays visible. */
    memset(mapping, 0, atr_mapping_bytes(capacity));
    shared_store(ring, ATR_OFF_MAGIC, ATR_MAGIC);
    shared_store(ring, ATR_OFF_ABI, ATR_ABI_VERSION);
    shared_store(ring, ATR_OFF_HEADER, ATR_HEADER_BYTES);
    shared_store(ring, ATR_OFF_CAPACITY, capacity);
    shared_store(ring, ATR_OFF_MTU, mtu);
    shared_release(ring, ATR_OFF_STATE, ATR_STATE_RUNNING);
    return ATR_OK;
}

/* Both are safe on a ring whose mapping was never set up (base NULL). */
void atr_ring_stop(atr_ring *ring)
{
    atr_store_release_u32(&ring->stopped, 1u);
    if (ring->base != NULL) {
        shared_release(ring, ATR_OFF_STATE, ATR_STATE_STOPPED);
    }
}

void atr_ring_fault(atr_ring *ring)
{
    atr_store_release_u32(&ring->faulted, 1u);
    if (ring->base != NULL) {
        shared_release(ring, ATR_OFF_STATE, ATR_STATE_STOPPED);
    }
}

int atr_ring_faulted(const atr_ring *ring)
{
    return atr_load_acquire_u32(&ring->faulted) != 0u;
}

/* ------------------------------------------------------------------ */
/* Send ring: user mode produces, the kernel worker consumes.           */
/* ------------------------------------------------------------------ */

/* Validates a captured send_head against the private tail. */
static int send_used(const atr_ring *ring, atr_u32 head, atr_u32 *used)
{
    atr_u32 distance = head - ring->send_tail;
    if ((head & 7u) != 0u || distance > ring->capacity) {
        return 0;
    }
    *used = distance;
    return 1;
}

static atr_status send_corrupt(atr_ring *ring)
{
    atr_ring_fault(ring);
    return ATR_CORRUPT;
}

atr_status atr_send_pop(atr_ring *ring, atr_u8 *dst, atr_u32 dst_capacity,
                        atr_u32 *length)
{
    atr_u32 head, used, position, skip, kind, value, record, tail;

    if (ring_closed(ring)) {
        return ATR_STOPPED;
    }
    head = shared_acquire(ring, ATR_OFF_SEND_HEAD);
    if (!send_used(ring, head, &used)) {
        return send_corrupt(ring);
    }
    if (used == 0u) {
        return ATR_EMPTY;
    }
    /* used > 0 and both cursors are 8-aligned, so used >= 8. */
    position = ring->send_tail & (ring->capacity - 1u);
    skip = 0u;
    kind = shared_load(ring, send_data(ring, position));
    value = shared_load(ring, send_data(ring, position) + 4u);
    if (kind == ATR_KIND_PAD) {
        /* A pad fills the ring exactly to its end; the record is at 0. */
        if (value < ATR_RECORD_HEADER || (value & 7u) != 0u ||
            value != ring->capacity - position || value >= used) {
            return send_corrupt(ring);
        }
        skip = value;
        position = 0u;
        kind = shared_load(ring, send_data(ring, 0u));
        value = shared_load(ring, send_data(ring, 0u) + 4u);
    }
    if (kind != ATR_KIND_DATA || value < ATR_MIN_PACKET || value > ring->mtu) {
        return send_corrupt(ring);
    }
    record = record_bytes(value);
    if (record > used - skip || record > ring->capacity - position) {
        return send_corrupt(ring);
    }
    if (dst == NULL || length == NULL || value > dst_capacity) {
        /* Caller error, not peer misbehaviour: nothing is consumed. */
        return ATR_REJECTED;
    }
    memcpy(dst, bytes_at(ring, send_data(ring, position) + ATR_RECORD_HEADER), value);
    tail = ring->send_tail + skip + record;
    ring->send_tail = tail;
    shared_release(ring, ATR_OFF_SEND_TAIL, tail);
    *length = value;
    return ATR_OK;
}

atr_u32 atr_send_backlog(atr_ring *ring)
{
    atr_u32 used = 0u;
    if (ring_closed(ring)) {
        return 0u;
    }
    if (!send_used(ring, shared_acquire(ring, ATR_OFF_SEND_HEAD), &used)) {
        return 0u;
    }
    return used;
}

int atr_send_arm_wait(atr_ring *ring)
{
    atr_u32 head;
    if (ring_closed(ring)) {
        return 1;
    }
    /*
     * Dekker handshake with the user producer, which stores send_head, then
     * issues a full fence, then loads SEND_WAITING. With a full fence on both
     * sides at least one side observes the other's store, so a packet is
     * never left behind a sleeping consumer.
     */
    /* The flag is read concurrently by user mode: atomic stores only. */
    shared_release(ring, ATR_OFF_SEND_WAITING, 1u);
    atr_full_fence();
    head = shared_acquire(ring, ATR_OFF_SEND_HEAD);
    if (head != ring->send_tail) {
        shared_release(ring, ATR_OFF_SEND_WAITING, 0u);
        return 1;
    }
    return 0;
}

void atr_send_disarm_wait(atr_ring *ring)
{
    shared_release(ring, ATR_OFF_SEND_WAITING, 0u);
}

void atr_send_count_drop(atr_ring *ring)
{
    ring->send_dropped++;
    shared_release(ring, ATR_OFF_SEND_DROPPED, ring->send_dropped);
}

/* ------------------------------------------------------------------ */
/* Recv ring: the kernel produces, user mode consumes.                  */
/* ------------------------------------------------------------------ */

atr_status atr_recv_push(atr_ring *ring, atr_u32 length, atr_gather_fn gather,
                         void *context)
{
    atr_u32 tail, used, free_bytes, position, remaining, record, advance, at;
    atr_u8 *slot;

    if (ring_closed(ring)) {
        return ATR_STOPPED;
    }
    if (gather == NULL || length < ATR_MIN_PACKET || length > ring->mtu) {
        return ATR_REJECTED;
    }
    tail = shared_acquire(ring, ATR_OFF_RECV_TAIL);
    used = ring->recv_head - tail;
    if ((tail & 7u) != 0u || used > ring->capacity) {
        atr_ring_fault(ring);
        return ATR_CORRUPT;
    }
    free_bytes = ring->capacity - used;
    record = record_bytes(length);
    position = ring->recv_head & (ring->capacity - 1u);
    remaining = ring->capacity - position; /* >= 8: everything is 8-aligned */
    if (remaining < record) {
        if (free_bytes < remaining || free_bytes - remaining < record) {
            return ATR_FULL;
        }
        advance = remaining + record;
        at = 0u;
    } else {
        if (free_bytes < record) {
            return ATR_FULL;
        }
        advance = record;
        at = position;
    }

    slot = bytes_at(ring, recv_data(ring, at));
    if (gather(context, slot + ATR_RECORD_HEADER, length) != length) {
        /* Cancelled: leave no partial packet behind, publish nothing. */
        memset(slot, 0, record);
        return ATR_REJECTED;
    }
    if (record > ATR_RECORD_HEADER + length) {
        memset(slot + ATR_RECORD_HEADER + length, 0, record - ATR_RECORD_HEADER - length);
    }
    shared_store(ring, recv_data(ring, at), ATR_KIND_DATA);
    shared_store(ring, recv_data(ring, at) + 4u, length);
    if (at != position) {
        shared_store(ring, recv_data(ring, position), ATR_KIND_PAD);
        shared_store(ring, recv_data(ring, position) + 4u, remaining);
        memset(bytes_at(ring, recv_data(ring, position) + ATR_RECORD_HEADER), 0,
               remaining - ATR_RECORD_HEADER);
    }
    ring->recv_head += advance;
    shared_release(ring, ATR_OFF_RECV_HEAD, ring->recv_head);
    return ATR_OK;
}

void atr_recv_count_drop(atr_ring *ring)
{
    ring->recv_dropped++;
    shared_release(ring, ATR_OFF_RECV_DROPPED, ring->recv_dropped);
}

int atr_recv_wakeup_needed(atr_ring *ring)
{
    /* Pairs with the user's store of RECV_WAITING, fence, load of recv_head. */
    atr_full_fence();
    return shared_acquire(ring, ATR_OFF_RECV_WAITING) != 0u;
}

/* ------------------------------------------------------------------ */
/* IOCTL wire formats (little-endian, read byte by byte).               */
/* ------------------------------------------------------------------ */

static atr_u32 get32(const atr_u8 *b, size_t offset)
{
    return (atr_u32)b[offset] | ((atr_u32)b[offset + 1] << 8) |
           ((atr_u32)b[offset + 2] << 16) | ((atr_u32)b[offset + 3] << 24);
}

static atr_u16 get16(const atr_u8 *b, size_t offset)
{
    return (atr_u16)((atr_u32)b[offset] | ((atr_u32)b[offset + 1] << 8));
}

static void put32(atr_u8 *b, size_t offset, atr_u32 value)
{
    b[offset] = (atr_u8)(value & 0xFFu);
    b[offset + 1] = (atr_u8)((value >> 8) & 0xFFu);
    b[offset + 2] = (atr_u8)((value >> 16) & 0xFFu);
    b[offset + 3] = (atr_u8)((value >> 24) & 0xFFu);
}

static void put64(atr_u8 *b, size_t offset, atr_u64 value)
{
    put32(b, offset, (atr_u32)(value & 0xFFFFFFFFu));
    put32(b, offset + 4, (atr_u32)(value >> 32));
}

atr_status atr_parse_create_request(const void *buffer, size_t length,
                                    atr_create_request *out)
{
    const atr_u8 *b = (const atr_u8 *)buffer;
    atr_create_request request;
    atr_u32 i;

    if (b == NULL || out == NULL || length != ATR_CREATE_REQUEST_BYTES) {
        return ATR_REJECTED;
    }
    memset(&request, 0, sizeof(request));
    request.abi_version = get32(b, 0);
    request.mtu = get32(b, 4);
    request.capacity = get32(b, 8);
    request.name_units = get32(b, 12);
    if (request.abi_version != ATR_ABI_VERSION || !atr_valid_mtu(request.mtu)) {
        return ATR_REJECTED;
    }
    if (request.capacity == 0u) {
        request.capacity = ATR_DEFAULT_CAPACITY;
    } else if (!atr_valid_capacity(request.capacity)) {
        return ATR_REJECTED;
    }
    if (request.name_units == 0u || request.name_units > ATR_NAME_UNITS) {
        return ATR_REJECTED;
    }
    for (i = 0; i < ATR_NAME_UNITS; ++i) {
        atr_u16 unit = get16(b, 16u + 2u * i);
        if (i < request.name_units ? unit == 0u : unit != 0u) {
            return ATR_REJECTED;
        }
        request.name[i] = unit;
    }
    if (get16(b, 144) != 0u || get16(b, 146) != 0u) {
        return ATR_REJECTED;
    }
    *out = request;
    return ATR_OK;
}

int atr_same_name(const atr_create_request *a, const atr_create_request *b)
{
    return a->name_units == b->name_units &&
           memcmp(a->name, b->name, sizeof(a->name)) == 0;
}

void atr_encode_create_response(atr_u8 out[ATR_CREATE_RESPONSE_BYTES],
                                atr_u32 mtu, atr_u32 capacity, atr_u64 luid)
{
    memset(out, 0, ATR_CREATE_RESPONSE_BYTES);
    put32(out, 0, ATR_ABI_VERSION);
    put32(out, 4, mtu);
    put32(out, 8, capacity);
    put64(out, 16, luid);
}

void atr_encode_exchange_response(atr_u8 out[ATR_EXCHANGE_RESPONSE_BYTES],
                                  atr_u32 mtu, atr_u32 capacity,
                                  atr_u64 section, atr_u64 recv_event,
                                  atr_u64 peer_lost, atr_u64 send_event)
{
    memset(out, 0, ATR_EXCHANGE_RESPONSE_BYTES);
    put32(out, 0, ATR_ABI_VERSION);
    put32(out, 4, mtu);
    put32(out, 8, capacity);
    put32(out, 12, ATR_HEADER_BYTES);
    put32(out, 16, (atr_u32)atr_mapping_bytes(capacity));
    put64(out, 24, section);
    put64(out, 32, recv_event);
    put64(out, 40, peer_lost);
    put64(out, 48, send_event);
}

/* ------------------------------------------------------------------ */
/* Identity: SHA-1 (FIPS 180-4) and the RFC 4122 version 5 GUID.         */
/* ------------------------------------------------------------------ */

typedef struct sha1_state {
    atr_u32 h[5];
    atr_u8 block[64];
    size_t used;
    atr_u64 bytes;
} sha1_state;

static atr_u32 rotl(atr_u32 value, unsigned bits)
{
    return (value << bits) | (value >> (32u - bits));
}

static void sha1_block(sha1_state *s, const atr_u8 *p)
{
    atr_u32 w[80];
    atr_u32 a, b, c, d, e, f, k, t;
    unsigned i;
    for (i = 0; i < 16u; ++i) {
        w[i] = ((atr_u32)p[4 * i] << 24) | ((atr_u32)p[4 * i + 1] << 16) |
               ((atr_u32)p[4 * i + 2] << 8) | (atr_u32)p[4 * i + 3];
    }
    for (i = 16; i < 80u; ++i) {
        w[i] = rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
    }
    a = s->h[0];
    b = s->h[1];
    c = s->h[2];
    d = s->h[3];
    e = s->h[4];
    for (i = 0; i < 80u; ++i) {
        if (i < 20u) {
            f = (b & c) | (~b & d);
            k = 0x5A827999u;
        } else if (i < 40u) {
            f = b ^ c ^ d;
            k = 0x6ED9EBA1u;
        } else if (i < 60u) {
            f = (b & c) | (b & d) | (c & d);
            k = 0x8F1BBCDCu;
        } else {
            f = b ^ c ^ d;
            k = 0xCA62C1D6u;
        }
        t = rotl(a, 5) + f + e + k + w[i];
        e = d;
        d = c;
        c = rotl(b, 30);
        b = a;
        a = t;
    }
    s->h[0] += a;
    s->h[1] += b;
    s->h[2] += c;
    s->h[3] += d;
    s->h[4] += e;
}

static void sha1_init(sha1_state *s)
{
    memset(s, 0, sizeof(*s));
    s->h[0] = 0x67452301u;
    s->h[1] = 0xEFCDAB89u;
    s->h[2] = 0x98BADCFEu;
    s->h[3] = 0x10325476u;
    s->h[4] = 0xC3D2E1F0u;
}

static void sha1_update(sha1_state *s, const atr_u8 *data, size_t length)
{
    size_t i;
    for (i = 0; i < length; ++i) {
        s->block[s->used++] = data[i];
        if (s->used == 64u) {
            sha1_block(s, s->block);
            s->used = 0;
        }
    }
    s->bytes += length;
}

static void sha1_final(sha1_state *s, atr_u8 digest[20])
{
    atr_u64 bits = s->bytes * 8u;
    atr_u8 one = 0x80u, zero = 0u, len[8];
    unsigned i;
    sha1_update(s, &one, 1);
    while (s->used != 56u) {
        sha1_update(s, &zero, 1);
    }
    for (i = 0; i < 8u; ++i) {
        len[i] = (atr_u8)((bits >> (56u - 8u * i)) & 0xFFu);
    }
    sha1_update(s, len, 8);
    for (i = 0; i < 20u; ++i) {
        digest[i] = (atr_u8)((s->h[i / 4u] >> (24u - 8u * (i % 4u))) & 0xFFu);
    }
}

void atr_sha1(const atr_u8 *data, size_t length, atr_u8 digest[20])
{
    sha1_state s;
    sha1_init(&s);
    sha1_update(&s, data, length);
    sha1_final(&s, digest);
}

/* Strict UTF-16 to UTF-8; an unpaired surrogate is rejected. */
static int utf16_to_utf8(const atr_u16 *in, atr_u32 units, atr_u8 *out,
                         size_t out_capacity, size_t *out_length)
{
    size_t n = 0;
    atr_u32 i = 0;
    while (i < units) {
        atr_u32 cp = in[i++];
        if (cp >= 0xD800u && cp <= 0xDBFFu) {
            atr_u32 low;
            if (i >= units) {
                return 0;
            }
            low = in[i++];
            if (low < 0xDC00u || low > 0xDFFFu) {
                return 0;
            }
            cp = 0x10000u + ((cp - 0xD800u) << 10) + (low - 0xDC00u);
        } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
            return 0;
        }
        if (n + 4u > out_capacity) {
            return 0;
        }
        if (cp < 0x80u) {
            out[n++] = (atr_u8)cp;
        } else if (cp < 0x800u) {
            out[n++] = (atr_u8)(0xC0u | (cp >> 6));
            out[n++] = (atr_u8)(0x80u | (cp & 0x3Fu));
        } else if (cp < 0x10000u) {
            out[n++] = (atr_u8)(0xE0u | (cp >> 12));
            out[n++] = (atr_u8)(0x80u | ((cp >> 6) & 0x3Fu));
            out[n++] = (atr_u8)(0x80u | (cp & 0x3Fu));
        } else {
            out[n++] = (atr_u8)(0xF0u | (cp >> 18));
            out[n++] = (atr_u8)(0x80u | ((cp >> 12) & 0x3Fu));
            out[n++] = (atr_u8)(0x80u | ((cp >> 6) & 0x3Fu));
            out[n++] = (atr_u8)(0x80u | (cp & 0x3Fu));
        }
    }
    *out_length = n;
    return 1;
}

atr_status atr_adapter_instance_id(const atr_u16 *name, atr_u32 units,
                                   char out[ATR_GUID_TEXT_CHARS + 1])
{
    /* a245c757-9f98-4e55-8dc1-c041b7818157, as in aegis_tun_ring.rs. */
    static const atr_u8 ns[16] = {0xa2, 0x45, 0xc7, 0x57, 0x9f, 0x98, 0x4e, 0x55,
                                  0x8d, 0xc1, 0xc0, 0x41, 0xb7, 0x81, 0x81, 0x57};
    static const char digits[] = "0123456789ABCDEF";
    atr_u8 utf8[ATR_NAME_UNITS * 4u];
    atr_u8 digest[20];
    size_t utf8_length = 0, i, o = 0;
    sha1_state s;

    if (name == NULL || out == NULL || units == 0u || units > ATR_NAME_UNITS ||
        !utf16_to_utf8(name, units, utf8, sizeof(utf8), &utf8_length)) {
        return ATR_REJECTED;
    }
    sha1_init(&s);
    sha1_update(&s, ns, sizeof(ns));
    sha1_update(&s, utf8, utf8_length);
    sha1_final(&s, digest);
    digest[6] = (atr_u8)((digest[6] & 0x0Fu) | 0x50u);
    digest[8] = (atr_u8)((digest[8] & 0x3Fu) | 0x80u);
    for (i = 0; i < 16u; ++i) {
        if (i == 4u || i == 6u || i == 8u || i == 10u) {
            out[o++] = '-';
        }
        out[o++] = digits[digest[i] >> 4];
        out[o++] = digits[digest[i] & 0x0Fu];
    }
    out[o] = '\0';
    return ATR_OK;
}

static atr_u16 ascii_upper(atr_u16 c)
{
    return (c >= 'a' && c <= 'z') ? (atr_u16)(c - ('a' - 'A')) : c;
}

int atr_instance_id_matches(const atr_u16 *instance_id, size_t units,
                            const char guid_text[ATR_GUID_TEXT_CHARS + 1])
{
    static const char enumerator[] = "\\AEGIS\\";
    const size_t prefix = sizeof(enumerator) - 1u;
    size_t length = 0, start, i;

    if (instance_id == NULL || guid_text == NULL) {
        return 0;
    }
    while (length < units && instance_id[length] != 0u) {
        ++length;
    }
    /* At least one character of bus prefix ("SWD") before "\AEGIS\". */
    if (length < 1u + prefix + ATR_GUID_TEXT_CHARS) {
        return 0;
    }
    start = length - prefix - ATR_GUID_TEXT_CHARS;
    for (i = 0; i < prefix; ++i) {
        if (ascii_upper(instance_id[start + i]) != (atr_u16)enumerator[i]) {
            return 0;
        }
    }
    for (i = 0; i < ATR_GUID_TEXT_CHARS; ++i) {
        if (ascii_upper(instance_id[start + prefix + i]) !=
            ascii_upper((atr_u16)(atr_u8)guid_text[i])) {
            return 0;
        }
    }
    return 1;
}

int atr_select_adapter(const atr_candidate *candidates, size_t count)
{
    size_t i, matches = 0, match_index = 0;
    if (candidates == NULL || count == 0u) {
        return ATR_SELECT_NONE;
    }
    for (i = 0; i < count; ++i) {
        if (candidates[i].identity_known && candidates[i].identity_matches) {
            ++matches;
            match_index = i;
        }
    }
    if (matches > 1u) {
        return ATR_SELECT_AMBIGUOUS;
    }
    if (matches == 1u) {
        return candidates[match_index].available ? (int)match_index : ATR_SELECT_BUSY;
    }
    /* No PnP identity could be read: bind only an unambiguous sole adapter. */
    if (count == 1u && !candidates[0].identity_known) {
        return candidates[0].available ? 0 : ATR_SELECT_BUSY;
    }
    return ATR_SELECT_NONE;
}

atr_status atr_copy_out(void *dst, atr_u32 dst_length, const void *src,
                        atr_u32 src_length, atr_u32 *written, atr_u32 *needed)
{
    *written = 0;
    *needed = src_length;
    if (dst == NULL || src == NULL || dst_length < src_length) {
        return ATR_REJECTED;
    }
    memcpy(dst, src, src_length);
    *written = src_length;
    *needed = 0;
    return ATR_OK;
}
