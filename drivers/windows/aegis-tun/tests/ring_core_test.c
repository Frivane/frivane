/*
 * Host unit tests for the aegis-tun kernel ring core.
 *
 * The user-mode side of every exchange is emulated here independently from
 * ring_core.c, following docs/platforms/windows/aegis-tun-ring.md. Hostile
 * cases corrupt the shared mapping the way a buggy or malicious peer could.
 * Built with AddressSanitizer and UBSan by tests/run-host-tests.sh, so any
 * out-of-bounds access in the core fails the run even if a check passes.
 */
#define _POSIX_C_SOURCE 200809L

#include "../src/ring_core.h"

#include <pthread.h>
#include <sched.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int failures;
static int checks;
static const char *current;

#define CHECK(cond)                                                          \
    do {                                                                     \
        ++checks;                                                            \
        if (!(cond)) {                                                       \
            ++failures;                                                      \
            fprintf(stderr, "FAIL %s:%d [%s] %s\n", __FILE__, __LINE__,      \
                    current, #cond);                                         \
        }                                                                    \
    } while (0)

#define CHECK_EQ(a, b) CHECK((unsigned long long)(a) == (unsigned long long)(b))

/* ------------------------------------------------------------------ */
/* Hooks (ATR_TEST_HOOKS builds only): count every shared-memory load   */
/* the core performs, rewrite a loaded word right after the load (a     */
/* TOCTOU adversary), and log loads, stores and full fences in order.   */
/* The shipped build has no hooks; tests that need them are skipped.    */
/* ------------------------------------------------------------------ */

#if defined(ATR_TEST_HOOKS)
#define HOOK_WORDS ((256u + 2u * ATR_MIN_CAPACITY) / 4u)
#define HOOK_LOG 16u

static struct {
    int enabled;
    unsigned counts[HOOK_WORDS];
    unsigned total;
    int flip_armed;
    atr_u32 flip_offset;
    atr_u32 flip_value;
    int logging;
    unsigned log_len;
    char log_kind[HOOK_LOG];
    atr_u32 log_offset[HOOK_LOG];
} hook;

static void hook_log(char kind, atr_u32 offset)
{
    if (hook.logging && hook.log_len < HOOK_LOG) {
        hook.log_kind[hook.log_len] = kind;
        hook.log_offset[hook.log_len] = offset;
        hook.log_len++;
    }
}

void atr_test_after_read(const atr_ring *ring, atr_u32 offset, atr_u32 value);
void atr_test_after_read(const atr_ring *ring, atr_u32 offset, atr_u32 value)
{
    (void)value;
    hook_log('R', offset);
    if (!hook.enabled) {
        return;
    }
    hook.total++;
    if (offset / 4u < HOOK_WORDS) {
        hook.counts[offset / 4u]++;
    }
    if (hook.flip_armed && offset == hook.flip_offset) {
        hook.flip_armed = 0;
        *(volatile atr_u32 *)(ring->base + offset) = hook.flip_value;
    }
}

void atr_test_after_write(const atr_ring *ring, atr_u32 offset, atr_u32 value);
void atr_test_after_write(const atr_ring *ring, atr_u32 offset, atr_u32 value)
{
    (void)ring;
    (void)value;
    hook_log('W', offset);
}

void atr_test_on_fence(void);
void atr_test_on_fence(void)
{
    hook_log('F', 0);
}

static void hook_reset(void)
{
    memset(&hook, 0, sizeof(hook));
}

static unsigned hook_reads(atr_u32 offset)
{
    return hook.counts[offset / 4u];
}
#endif

/* ------------------------------------------------------------------ */
/* Mapping helpers and an independent user-mode peer.                  */
/* ------------------------------------------------------------------ */

typedef struct fixture {
    atr_u8 *mem;
    size_t bytes;
    atr_ring ring;
} fixture;

/* The emulated user peer accesses shared words atomically, so the two-thread
 * tests are race-free under ThreadSanitizer. Offsets are 4-aligned. */
static atr_u32 rd(const fixture *f, size_t offset)
{
    return __atomic_load_n((const atr_u32 *)(const void *)(f->mem + offset), __ATOMIC_ACQUIRE);
}

static void wr(fixture *f, size_t offset, atr_u32 value)
{
    __atomic_store_n((atr_u32 *)(void *)(f->mem + offset), value, __ATOMIC_RELEASE);
}

static int fixture_open(fixture *f, atr_u32 capacity, atr_u32 mtu)
{
    memset(f, 0, sizeof(*f));
    f->bytes = atr_mapping_bytes(capacity);
    /* Exact size, so ASan flags any access past the mapping. */
    f->mem = (atr_u8 *)malloc(f->bytes);
    if (f->mem == NULL) {
        return 0;
    }
    memset(f->mem, 0xA5, f->bytes); /* stale garbage init must clear */
    return atr_ring_init(&f->ring, f->mem, f->bytes, capacity, mtu) == ATR_OK;
}

static void fixture_close(fixture *f)
{
    free(f->mem);
    f->mem = NULL;
}

static size_t send_data(const fixture *f) { (void)f; return ATR_HEADER_BYTES; }
static size_t recv_data(const fixture *f) { return ATR_HEADER_BYTES + f->ring.capacity; }

static atr_u32 align8(atr_u32 v) { return (v + 7u) & ~7u; }

/* User producer on the send ring. Returns 0 ok, 1 full. */
static int user_send(fixture *f, const atr_u8 *packet, atr_u32 len)
{
    atr_u32 cap = f->ring.capacity;
    atr_u32 head = rd(f, ATR_OFF_SEND_HEAD);
    atr_u32 tail = rd(f, ATR_OFF_SEND_TAIL);
    atr_u32 used = head - tail;
    atr_u32 free_bytes = cap - used;
    atr_u32 record = align8(8u + len);
    atr_u32 pos = head & (cap - 1u);
    atr_u32 remaining = cap - pos;
    atr_u32 advance = record;
    atr_u32 at = pos;
    if (((head | tail) & 7u) != 0u || used > cap) {
        return 1; /* the emulated user refuses a corrupt ring, like Rust */
    }
    if (remaining < record) {
        if (free_bytes < remaining + record) {
            return 1;
        }
        wr(f, send_data(f) + pos, ATR_KIND_PAD);
        wr(f, send_data(f) + pos + 4, remaining);
        memset(f->mem + send_data(f) + pos + 8, 0, remaining - 8u);
        advance = remaining + record;
        at = 0;
    } else if (free_bytes < record) {
        return 1;
    }
    wr(f, send_data(f) + at, ATR_KIND_DATA);
    wr(f, send_data(f) + at + 4, len);
    memcpy(f->mem + send_data(f) + at + 8, packet, len);
    memset(f->mem + send_data(f) + at + 8 + len, 0, record - 8u - len);
    wr(f, ATR_OFF_SEND_HEAD, head + advance);
    return 0;
}

/* User consumer on the recv ring. Returns length, 0 empty, -1 corrupt. */
static long user_recv(fixture *f, atr_u8 *out)
{
    atr_u32 cap = f->ring.capacity;
    atr_u32 head = rd(f, ATR_OFF_RECV_HEAD);
    atr_u32 tail = rd(f, ATR_OFF_RECV_TAIL);
    atr_u32 used = head - tail;
    atr_u32 pos = tail & (cap - 1u);
    atr_u32 skip = 0;
    atr_u32 kind, len, record;
    if (used == 0) {
        return 0;
    }
    if (used > cap) {
        return -1;
    }
    if ((head | tail) & 7u) {
        return -1;
    }
    kind = rd(f, recv_data(f) + pos);
    if (kind == ATR_KIND_PAD) {
        skip = rd(f, recv_data(f) + pos + 4);
        if (skip < 8u || (skip & 7u) || skip > used || pos + skip != cap) {
            return -1;
        }
        pos = 0;
        kind = rd(f, recv_data(f));
    }
    len = rd(f, recv_data(f) + pos + 4);
    if (kind != ATR_KIND_DATA || len < ATR_MIN_PACKET || len > f->ring.mtu) {
        return -1;
    }
    record = align8(8u + len);
    if (record > used - skip || pos + record > cap) {
        return -1;
    }
    memcpy(out, f->mem + recv_data(f) + pos + 8, len);
    wr(f, ATR_OFF_RECV_TAIL, tail + skip + record);
    return (long)len;
}

static void make_packet(atr_u8 *p, atr_u32 len, atr_u32 seed)
{
    atr_u32 i;
    for (i = 0; i < len; ++i) {
        p[i] = (atr_u8)(seed * 31u + i * 7u + (i >> 8));
    }
    p[0] = (atr_u8)(0x45u); /* IPv4 version nibble */
}

typedef struct gather_ctx {
    const atr_u8 *src;
    atr_u32 give; /* bytes the gather really copies */
    int calls;
} gather_ctx;

static atr_u32 gather_copy(void *context, atr_u8 *dst, atr_u32 length)
{
    gather_ctx *g = (gather_ctx *)context;
    atr_u32 n = g->give < length ? g->give : length;
    g->calls++;
    memcpy(dst, g->src, n);
    return n;
}

static atr_status kpush(fixture *f, const atr_u8 *packet, atr_u32 len)
{
    gather_ctx g;
    g.src = packet;
    g.give = len;
    g.calls = 0;
    return atr_recv_push(&f->ring, len, gather_copy, &g);
}

static atr_u32 xorshift(atr_u32 *s)
{
    atr_u32 x = *s;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    *s = x;
    return x;
}

/* ------------------------------------------------------------------ */

static void test_constants(void)
{
    current = "constants";
    /* FILE_DEVICE_UNKNOWN, METHOD_BUFFERED, FILE_READ_DATA|FILE_WRITE_DATA */
    CHECK_EQ(ATR_IOCTL_CREATE, 0x0022E000u);
    CHECK_EQ(ATR_IOCTL_DELETE, 0x0022E004u);
    CHECK_EQ(ATR_IOCTL_EXCHANGE, 0x0022E008u);
    CHECK_EQ(ATR_MAX_RECORD, 1512u);
    CHECK_EQ(atr_mapping_bytes(ATR_DEFAULT_CAPACITY), 256u + 2u * 0x200000u);
    CHECK(atr_valid_capacity(ATR_MIN_CAPACITY));
    CHECK(atr_valid_capacity(ATR_MAX_CAPACITY));
    CHECK(atr_valid_capacity(ATR_DEFAULT_CAPACITY));
    CHECK(!atr_valid_capacity(ATR_MIN_CAPACITY / 2u));
    CHECK(!atr_valid_capacity(ATR_MAX_CAPACITY * 2u));
    CHECK(!atr_valid_capacity(ATR_MIN_CAPACITY + 8u));
    CHECK(!atr_valid_capacity(0));
    CHECK(atr_valid_mtu(1280) && atr_valid_mtu(1500));
    CHECK(!atr_valid_mtu(1279) && !atr_valid_mtu(1501) && !atr_valid_mtu(0));
}

static void test_init_header(void)
{
    fixture f;
    size_t i;
    int clean = 1;
    current = "init_header";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    CHECK(memcmp(f.mem, "AEG1", 4) == 0);
    CHECK_EQ(rd(&f, ATR_OFF_MAGIC), ATR_MAGIC);
    CHECK_EQ(rd(&f, ATR_OFF_ABI), 2u);
    CHECK_EQ(rd(&f, ATR_OFF_HEADER), 256u);
    CHECK_EQ(rd(&f, ATR_OFF_CAPACITY), ATR_MIN_CAPACITY);
    CHECK_EQ(rd(&f, ATR_OFF_MTU), 1280u);
    CHECK_EQ(rd(&f, ATR_OFF_STATE), ATR_STATE_RUNNING);
    for (i = ATR_OFF_SEND_HEAD; i < f.bytes; ++i) {
        if (f.mem[i] != 0) {
            clean = 0;
        }
    }
    CHECK(clean); /* cursors, counters, reserved and both rings zeroed */
    fixture_close(&f);

    {
        atr_ring r;
        atr_u8 *m = (atr_u8 *)calloc(1, atr_mapping_bytes(ATR_MIN_CAPACITY) + 8);
        CHECK(atr_ring_init(&r, m, atr_mapping_bytes(ATR_MIN_CAPACITY) - 1,
                            ATR_MIN_CAPACITY, 1280) == ATR_REJECTED);
        CHECK(atr_ring_init(&r, m + 4, atr_mapping_bytes(ATR_MIN_CAPACITY),
                            ATR_MIN_CAPACITY, 1280) == ATR_REJECTED);
        CHECK(atr_ring_init(&r, m, atr_mapping_bytes(ATR_MIN_CAPACITY),
                            ATR_MIN_CAPACITY + 8u, 1280) == ATR_REJECTED);
        CHECK(atr_ring_init(&r, m, atr_mapping_bytes(ATR_MIN_CAPACITY),
                            ATR_MIN_CAPACITY, 1501) == ATR_REJECTED);
        CHECK(atr_ring_init(&r, NULL, atr_mapping_bytes(ATR_MIN_CAPACITY),
                            ATR_MIN_CAPACITY, 1280) == ATR_REJECTED);
        free(m);
    }
}

static void test_recv_golden_layout(void)
{
    fixture f;
    atr_u8 pkt[25];
    atr_u8 expect[40];
    current = "recv_golden_layout";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    memset(f.mem + recv_data(&f), 0xEE, 64); /* stale bytes in the slot */
    make_packet(pkt, sizeof(pkt), 3);
    CHECK(kpush(&f, pkt, sizeof(pkt)) == ATR_OK);
    memset(expect, 0, sizeof(expect));
    expect[0] = 1; /* KIND_DATA, little-endian */
    expect[4] = 25;
    memcpy(expect + 8, pkt, sizeof(pkt));
    CHECK(memcmp(f.mem + recv_data(&f), expect, sizeof(expect)) == 0);
    CHECK_EQ(rd(&f, ATR_OFF_RECV_HEAD), 40u);
    CHECK_EQ(rd(&f, ATR_OFF_RECV_TAIL), 0u);
    fixture_close(&f);
}

static void test_send_roundtrip_and_order(void)
{
    fixture f;
    atr_u8 in[1500], out[1500];
    atr_u32 len = 0;
    atr_u32 sizes[] = {20, 25, 40, 1279, 1280};
    size_t i;
    current = "send_roundtrip_and_order";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    CHECK(atr_send_pop(&f.ring, out, sizeof(out), &len) == ATR_EMPTY);
    for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
        make_packet(in, sizes[i], (atr_u32)i);
        CHECK(user_send(&f, in, sizes[i]) == 0);
    }
    for (i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
        make_packet(in, sizes[i], (atr_u32)i);
        CHECK(atr_send_pop(&f.ring, out, sizeof(out), &len) == ATR_OK);
        CHECK_EQ(len, sizes[i]);
        CHECK(memcmp(in, out, sizes[i]) == 0);
        CHECK_EQ(rd(&f, ATR_OFF_SEND_TAIL), f.ring.send_tail);
    }
    CHECK(atr_send_pop(&f.ring, out, sizeof(out), &len) == ATR_EMPTY);
    CHECK_EQ(rd(&f, ATR_OFF_SEND_TAIL), rd(&f, ATR_OFF_SEND_HEAD));
    fixture_close(&f);
}

static void run_stream(atr_u32 start, atr_u32 packets, atr_u32 seed_init)
{
    fixture f;
    atr_u8 in[1500], out[1500];
    atr_u32 seed = seed_init;
    atr_u32 sent_s = 0, got_s = 0, sent_r = 0, got_r = 0;
    atr_u32 len;
    int ok = 1;
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1500));
    /* Start every cursor at `start` to cross the 2^32 boundary. */
    wr(&f, ATR_OFF_SEND_HEAD, start);
    wr(&f, ATR_OFF_SEND_TAIL, start);
    wr(&f, ATR_OFF_RECV_HEAD, start);
    wr(&f, ATR_OFF_RECV_TAIL, start);
    f.ring.send_tail = start;
    f.ring.recv_head = start;
    while ((got_s < packets || got_r < packets) && ok) {
        atr_u32 burst = xorshift(&seed) % 40u;
        while (burst-- > 0 && sent_s < packets) {
            atr_u32 l = 20u + xorshift(&seed) % 1481u;
            make_packet(in, l, sent_s);
            if (user_send(&f, in, l) != 0) {
                break;
            }
            sent_s++;
        }
        burst = xorshift(&seed) % 40u;
        while (burst-- > 0 && sent_r < packets) {
            atr_u32 l = 20u + (sent_r * 13u) % 1481u;
            atr_status st;
            make_packet(in, l, sent_r + 7u);
            st = kpush(&f, in, l);
            if (st == ATR_FULL) {
                break;
            }
            if (st != ATR_OK) {
                ok = 0;
                break;
            }
            sent_r++;
        }
        burst = xorshift(&seed) % 48u;
        while (burst-- > 0 && got_s < sent_s) {
            atr_status st = atr_send_pop(&f.ring, out, sizeof(out), &len);
            if (st != ATR_OK) {
                ok = 0;
                break;
            }
            make_packet(in, len, got_s);
            if (memcmp(in, out, len) != 0) {
                ok = 0;
            }
            got_s++;
        }
        burst = xorshift(&seed) % 48u;
        while (burst-- > 0 && got_r < sent_r) {
            long n = user_recv(&f, out);
            atr_u32 l = 20u + (got_r * 13u) % 1481u;
            if (n != (long)l) {
                ok = 0;
                break;
            }
            make_packet(in, l, got_r + 7u);
            if (memcmp(in, out, l) != 0) {
                ok = 0;
            }
            got_r++;
        }
    }
    CHECK(ok);
    CHECK_EQ(got_s, packets);
    CHECK_EQ(got_r, packets);
    CHECK(!atr_ring_faulted(&f.ring));
    CHECK_EQ(rd(&f, ATR_OFF_SEND_TAIL), start + (rd(&f, ATR_OFF_SEND_HEAD) - start));
    fixture_close(&f);
}

static void test_stream_and_cursor_wrap(void)
{
    current = "stream_from_zero";
    run_stream(0, 20000, 0x1234567u);
    current = "stream_across_u32_wrap";
    run_stream(0xFFFF0000u, 20000, 0x89abcdu);
    current = "stream_starting_just_below_wrap";
    run_stream(0xFFFFFFF8u, 5000, 0x5555u);
}

static void test_recv_full_and_drop_counter(void)
{
    fixture f;
    atr_u8 pkt[20], out[1500];
    atr_u32 count = 0, head;
    current = "recv_full_and_drop_counter";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    make_packet(pkt, 20, 1);
    while (kpush(&f, pkt, 20) == ATR_OK) {
        count++;
    }
    CHECK_EQ(count, ATR_MIN_CAPACITY / 32u);
    head = rd(&f, ATR_OFF_RECV_HEAD);
    CHECK_EQ(head - rd(&f, ATR_OFF_RECV_TAIL), ATR_MIN_CAPACITY);
    CHECK(kpush(&f, pkt, 20) == ATR_FULL);
    CHECK_EQ(rd(&f, ATR_OFF_RECV_HEAD), head); /* full never moves the head */
    CHECK(!atr_ring_faulted(&f.ring));
    atr_recv_count_drop(&f.ring);
    atr_recv_count_drop(&f.ring);
    CHECK_EQ(rd(&f, ATR_OFF_RECV_DROPPED), 2u);
    CHECK(user_recv(&f, out) == 20);
    CHECK(kpush(&f, pkt, 20) == ATR_OK);
    atr_send_count_drop(&f.ring);
    CHECK_EQ(rd(&f, ATR_OFF_SEND_DROPPED), 1u);
    fixture_close(&f);
}

static void test_recv_wrap_writes_one_pad(void)
{
    fixture f;
    atr_u8 pkt[25], out[1500];
    atr_u32 count = ATR_MIN_CAPACITY / 40u, i;
    current = "recv_wrap_writes_one_pad";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    CHECK_EQ(count * 40u, ATR_MIN_CAPACITY - 16u);
    for (i = 0; i < count; ++i) {
        make_packet(pkt, 25, i);
        CHECK(kpush(&f, pkt, 25) == ATR_OK);
    }
    make_packet(pkt, 25, 999);
    CHECK(kpush(&f, pkt, 25) == ATR_FULL); /* 16 left: pad + 40 > free */
    CHECK(user_recv(&f, out) == 25);
    /* 56 free: 16-byte pad at the end, then the record at offset 0. */
    memset(f.mem + recv_data(&f) + ATR_MIN_CAPACITY - 16u + 8u, 0xCC, 8);
    CHECK(kpush(&f, pkt, 25) == ATR_OK);
    CHECK_EQ(rd(&f, recv_data(&f) + ATR_MIN_CAPACITY - 16u), ATR_KIND_PAD);
    CHECK_EQ(rd(&f, recv_data(&f) + ATR_MIN_CAPACITY - 12u), 16u);
    CHECK_EQ(rd(&f, recv_data(&f) + ATR_MIN_CAPACITY - 8u), 0u); /* pad body zeroed */
    CHECK_EQ(rd(&f, recv_data(&f) + ATR_MIN_CAPACITY - 4u), 0u);
    CHECK_EQ(rd(&f, recv_data(&f)), ATR_KIND_DATA);
    CHECK_EQ(rd(&f, ATR_OFF_RECV_HEAD), count * 40u + 16u + 40u);
    for (i = 1; i < count; ++i) {
        make_packet(pkt, 25, i);
        CHECK(user_recv(&f, out) == 25 && memcmp(out, pkt, 25) == 0);
    }
    make_packet(pkt, 25, 999);
    CHECK(user_recv(&f, out) == 25 && memcmp(out, pkt, 25) == 0);
    CHECK(user_recv(&f, out) == 0);
    fixture_close(&f);
}

static void test_send_wrap_consumes_pad(void)
{
    fixture f;
    atr_u8 pkt[25], out[1500];
    atr_u32 count = ATR_MIN_CAPACITY / 40u, i, len;
    current = "send_wrap_consumes_pad";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    for (i = 0; i < count; ++i) {
        make_packet(pkt, 25, i);
        CHECK(user_send(&f, pkt, 25) == 0);
    }
    CHECK(atr_send_pop(&f.ring, out, sizeof(out), &len) == ATR_OK);
    make_packet(pkt, 25, 777);
    CHECK(user_send(&f, pkt, 25) == 0); /* pad + record at 0 */
    for (i = 1; i < count; ++i) {
        make_packet(pkt, 25, i);
        CHECK(atr_send_pop(&f.ring, out, sizeof(out), &len) == ATR_OK);
        CHECK(len == 25 && memcmp(out, pkt, 25) == 0);
    }
    make_packet(pkt, 25, 777);
    CHECK(atr_send_pop(&f.ring, out, sizeof(out), &len) == ATR_OK);
    CHECK(len == 25 && memcmp(out, pkt, 25) == 0);
    CHECK_EQ(f.ring.send_tail, count * 40u + 16u + 40u);
    CHECK(atr_send_pop(&f.ring, out, sizeof(out), &len) == ATR_EMPTY);
    fixture_close(&f);
}

/* Each hostile setup must fault the ring without moving the tail. */
static void expect_send_corrupt(fixture *f, const char *what)
{
    atr_u8 out[1500];
    atr_u32 len = 0xDEADu;
    atr_u32 tail_before = rd(f, ATR_OFF_SEND_TAIL);
    atr_u32 private_before = f->ring.send_tail;
    atr_status st = atr_send_pop(&f->ring, out, sizeof(out), &len);
    current = what;
    CHECK(st == ATR_CORRUPT);
    CHECK_EQ(len, 0xDEADu);
    CHECK_EQ(rd(f, ATR_OFF_SEND_TAIL), tail_before);
    CHECK_EQ(f->ring.send_tail, private_before);
    CHECK(atr_ring_faulted(&f->ring));
    CHECK_EQ(rd(f, ATR_OFF_STATE), ATR_STATE_STOPPED);
    /* Sticky: no further consumption, no busy loop on the bad record. */
    CHECK(atr_send_pop(&f->ring, out, sizeof(out), &len) == ATR_STOPPED);
}

static void hostile_send_case(const char *name, void (*mutate)(fixture *))
{
    fixture f;
    atr_u8 pkt[100];
    current = name;
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    make_packet(pkt, sizeof(pkt), 1);
    CHECK(user_send(&f, pkt, sizeof(pkt)) == 0);
    mutate(&f);
    expect_send_corrupt(&f, name);
    fixture_close(&f);
}

static void m_head_unaligned(fixture *f) { wr(f, ATR_OFF_SEND_HEAD, 1); }
/* Unaligned, yet long enough to cover the queued record. */
static void m_head_unaligned_covering(fixture *f) { wr(f, ATR_OFF_SEND_HEAD, 113); }
static void m_head_beyond_capacity(fixture *f)
{
    wr(f, ATR_OFF_SEND_HEAD, ATR_MIN_CAPACITY + 8u);
}
static void m_head_behind_tail(fixture *f) { wr(f, ATR_OFF_SEND_HEAD, 0xFFFFFFF8u); }
static void m_kind_unknown(fixture *f) { wr(f, ATR_HEADER_BYTES, 99); }
static void m_len_zero(fixture *f) { wr(f, ATR_HEADER_BYTES + 4, 0); }
static void m_len_19(fixture *f) { wr(f, ATR_HEADER_BYTES + 4, 19); }
static void m_len_over_mtu(fixture *f) { wr(f, ATR_HEADER_BYTES + 4, 1281); }
static void m_len_huge(fixture *f) { wr(f, ATR_HEADER_BYTES + 4, 0xFFFFFFFFu); }
static void m_len_past_head(fixture *f) { wr(f, ATR_HEADER_BYTES + 4, 200); }
static void m_head_short_of_record(fixture *f) { wr(f, ATR_OFF_SEND_HEAD, 8); }

/* A well-formed record longer than the session MTU but within the ABI
 * maximum, fully published: only the session-MTU check rejects it. */
static void test_send_record_over_session_mtu(void)
{
    fixture f;
    atr_u8 pkt[1288];
    current = "send_record_over_session_mtu";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    make_packet(pkt, sizeof(pkt), 1);
    CHECK(user_send(&f, pkt, sizeof(pkt)) == 0); /* the peer ignores the MTU */
    CHECK_EQ(rd(&f, ATR_OFF_SEND_HEAD), 1296u);
    expect_send_corrupt(&f, "send_record_over_session_mtu");
    fixture_close(&f);
}

static void test_hostile_send_cursors_and_records(void)
{
    hostile_send_case("send_head_unaligned", m_head_unaligned);
    hostile_send_case("send_head_unaligned_covering_record", m_head_unaligned_covering);
    hostile_send_case("send_head_beyond_capacity", m_head_beyond_capacity);
    hostile_send_case("send_head_behind_tail", m_head_behind_tail);
    hostile_send_case("send_kind_unknown", m_kind_unknown);
    hostile_send_case("send_zero_length_packet", m_len_zero);
    hostile_send_case("send_length_below_ip_header", m_len_19);
    hostile_send_case("send_length_over_mtu", m_len_over_mtu);
    hostile_send_case("send_length_0xffffffff", m_len_huge);
    hostile_send_case("send_record_past_head", m_len_past_head);
    hostile_send_case("send_head_inside_record_header", m_head_short_of_record);
}

/* Place the consumer near the end so pads and edge records can be forged. */
static void place_send_near_end(fixture *f, atr_u32 pos)
{
    wr(f, ATR_OFF_SEND_TAIL, pos);
    f->ring.send_tail = pos;
}

static void test_hostile_send_pads(void)
{
    fixture f;
    atr_u32 cap = ATR_MIN_CAPACITY;
    atr_u32 pos = cap - 64u;

    /* Pad that does not end at capacity. */
    CHECK(fixture_open(&f, cap, 1280));
    place_send_near_end(&f, pos);
    wr(&f, ATR_HEADER_BYTES + pos, ATR_KIND_PAD);
    wr(&f, ATR_HEADER_BYTES + pos + 4, 32);
    wr(&f, ATR_HEADER_BYTES, ATR_KIND_DATA);
    wr(&f, ATR_HEADER_BYTES + 4, 20);
    wr(&f, ATR_OFF_SEND_HEAD, pos + 64u + 32u);
    expect_send_corrupt(&f, "pad_not_ending_at_capacity");
    fixture_close(&f);

    /* Pad shorter than a record header. */
    CHECK(fixture_open(&f, cap, 1280));
    place_send_near_end(&f, cap - 8u);
    wr(&f, ATR_HEADER_BYTES + cap - 8u, ATR_KIND_PAD);
    wr(&f, ATR_HEADER_BYTES + cap - 4u, 4);
    wr(&f, ATR_OFF_SEND_HEAD, cap - 8u + 40u);
    expect_send_corrupt(&f, "pad_below_eight");
    fixture_close(&f);

    /* Pad longer than what the producer published, with a well-formed
     * record behind it that must not be consumed past the head. */
    CHECK(fixture_open(&f, cap, 1280));
    place_send_near_end(&f, pos);
    wr(&f, ATR_HEADER_BYTES + pos, ATR_KIND_PAD);
    wr(&f, ATR_HEADER_BYTES + pos + 4, 64);
    wr(&f, ATR_HEADER_BYTES, ATR_KIND_DATA);
    wr(&f, ATR_HEADER_BYTES + 4, 20);
    wr(&f, ATR_OFF_SEND_HEAD, pos + 32u);
    expect_send_corrupt(&f, "pad_beyond_head");
    fixture_close(&f);

    /* A published pad with no record after it. */
    CHECK(fixture_open(&f, cap, 1280));
    place_send_near_end(&f, pos);
    wr(&f, ATR_HEADER_BYTES + pos, ATR_KIND_PAD);
    wr(&f, ATR_HEADER_BYTES + pos + 4, 64);
    wr(&f, ATR_OFF_SEND_HEAD, pos + 64u);
    expect_send_corrupt(&f, "pad_without_record");
    fixture_close(&f);

    /* Pad followed by a second pad (only one pad per wrap is legal). */
    CHECK(fixture_open(&f, cap, 1280));
    place_send_near_end(&f, pos);
    wr(&f, ATR_HEADER_BYTES + pos, ATR_KIND_PAD);
    wr(&f, ATR_HEADER_BYTES + pos + 4, 64);
    wr(&f, ATR_HEADER_BYTES, ATR_KIND_PAD);
    wr(&f, ATR_HEADER_BYTES + 4, cap);
    wr(&f, ATR_OFF_SEND_HEAD, pos + 64u + 40u);
    expect_send_corrupt(&f, "pad_then_pad");
    fixture_close(&f);

    /* Unaligned pad length. */
    CHECK(fixture_open(&f, cap, 1280));
    place_send_near_end(&f, pos);
    wr(&f, ATR_HEADER_BYTES + pos, ATR_KIND_PAD);
    wr(&f, ATR_HEADER_BYTES + pos + 4, 61);
    wr(&f, ATR_OFF_SEND_HEAD, pos + 64u + 40u);
    expect_send_corrupt(&f, "pad_unaligned");
    fixture_close(&f);

    /* A data record that would run past the end of the ring. */
    CHECK(fixture_open(&f, cap, 1280));
    place_send_near_end(&f, pos);
    wr(&f, ATR_HEADER_BYTES + pos, ATR_KIND_DATA);
    wr(&f, ATR_HEADER_BYTES + pos + 4, 100);
    wr(&f, ATR_OFF_SEND_HEAD, pos + 112u);
    expect_send_corrupt(&f, "record_crosses_ring_end");
    fixture_close(&f);

    /* A legal pad + record at the edge still works. */
    {
        atr_u8 out[1500];
        atr_u32 len = 0;
        current = "legal_edge_pad";
        CHECK(fixture_open(&f, cap, 1280));
        place_send_near_end(&f, pos);
        wr(&f, ATR_OFF_SEND_HEAD, pos);
        {
            atr_u8 pkt[100];
            make_packet(pkt, 100, 42);
            CHECK(user_send(&f, pkt, 100) == 0);
            CHECK(atr_send_pop(&f.ring, out, sizeof(out), &len) == ATR_OK);
            CHECK(len == 100 && memcmp(out, pkt, 100) == 0);
            CHECK_EQ(f.ring.send_tail, pos + 64u + 112u);
        }
        fixture_close(&f);
    }
}

static void test_hostile_recv_tail(void)
{
    fixture f;
    atr_u8 pkt[20];
    make_packet(pkt, 20, 9);

    current = "recv_tail_unaligned";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    CHECK(kpush(&f, pkt, 20) == ATR_OK);
    wr(&f, ATR_OFF_RECV_TAIL, 4);
    CHECK(kpush(&f, pkt, 20) == ATR_CORRUPT);
    CHECK_EQ(rd(&f, ATR_OFF_RECV_HEAD), 32u);
    CHECK(atr_ring_faulted(&f.ring));
    CHECK_EQ(rd(&f, ATR_OFF_STATE), ATR_STATE_STOPPED);
    CHECK(kpush(&f, pkt, 20) == ATR_STOPPED);
    fixture_close(&f);

    current = "recv_tail_ahead_of_head";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    CHECK(kpush(&f, pkt, 20) == ATR_OK);
    wr(&f, ATR_OFF_RECV_TAIL, 64); /* used wraps to ~4 GiB */
    CHECK(kpush(&f, pkt, 20) == ATR_CORRUPT);
    CHECK_EQ(rd(&f, ATR_OFF_RECV_HEAD), 32u);
    fixture_close(&f);

    current = "recv_tail_exactly_full_is_not_corrupt";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    f.ring.recv_head = ATR_MIN_CAPACITY;
    wr(&f, ATR_OFF_RECV_HEAD, ATR_MIN_CAPACITY);
    wr(&f, ATR_OFF_RECV_TAIL, 0);
    CHECK(kpush(&f, pkt, 20) == ATR_FULL);
    CHECK(!atr_ring_faulted(&f.ring));
    fixture_close(&f);

    current = "recv_user_rewrites_kernel_head";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    CHECK(kpush(&f, pkt, 20) == ATR_OK);
    wr(&f, ATR_OFF_RECV_HEAD, 0x7777770u); /* ignored: kernel keeps its own */
    CHECK(kpush(&f, pkt, 20) == ATR_OK);
    CHECK_EQ(rd(&f, ATR_OFF_RECV_HEAD), 64u);
    fixture_close(&f);
}

static void test_recv_rejects_bad_lengths_and_short_gather(void)
{
    fixture f;
    atr_u8 pkt[1500];
    gather_ctx g;
    size_t i;
    int zeroed = 1;
    current = "recv_rejects_bad_lengths";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    make_packet(pkt, sizeof(pkt), 2);
    CHECK(kpush(&f, pkt, 0) == ATR_REJECTED);  /* zero-length packet */
    CHECK(kpush(&f, pkt, 19) == ATR_REJECTED);
    CHECK(kpush(&f, pkt, 1281) == ATR_REJECTED);
    CHECK(kpush(&f, pkt, 0xFFFFFFFFu) == ATR_REJECTED);
    CHECK_EQ(rd(&f, ATR_OFF_RECV_HEAD), 0u);
    CHECK(!atr_ring_faulted(&f.ring));

    current = "recv_short_gather_publishes_nothing";
    g.src = pkt;
    g.give = 50;
    g.calls = 0;
    CHECK(atr_recv_push(&f.ring, 100, gather_copy, &g) == ATR_REJECTED);
    CHECK_EQ(g.calls, 1);
    CHECK_EQ(rd(&f, ATR_OFF_RECV_HEAD), 0u);
    CHECK_EQ(f.ring.recv_head, 0u);
    for (i = 0; i < 112; ++i) {
        if (f.mem[recv_data(&f) + i] != 0) {
            zeroed = 0;
        }
    }
    CHECK(zeroed); /* the cancelled slot holds no partial packet */
    CHECK(!atr_ring_faulted(&f.ring));
    CHECK(kpush(&f, pkt, 100) == ATR_OK);
    fixture_close(&f);
}

static void test_no_uninitialised_bytes_in_records(void)
{
    fixture f;
    atr_u8 pkt[21];
    current = "slack_bytes_are_zero";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    memset(f.mem + recv_data(&f), 0xAB, 256); /* stale data in the slot */
    make_packet(pkt, sizeof(pkt), 5);
    CHECK(kpush(&f, pkt, sizeof(pkt)) == ATR_OK);
    /* record = align8(8 + 21) = 32: bytes 29..31 must be zero. */
    CHECK(f.mem[recv_data(&f) + 29] == 0);
    CHECK(f.mem[recv_data(&f) + 30] == 0);
    CHECK(f.mem[recv_data(&f) + 31] == 0);
    fixture_close(&f);
}

#if defined(ATR_TEST_HOOKS)
static void test_single_fetch_and_toctou(void)
{
    fixture f;
    atr_u8 pkt[100], out[1500];
    atr_u32 len = 0;
    unsigned total;

    current = "send_pop_reads_each_field_once";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    make_packet(pkt, 100, 1);
    CHECK(user_send(&f, pkt, 100) == 0);
    hook_reset();
    hook.enabled = 1;
    CHECK(atr_send_pop(&f.ring, out, sizeof(out), &len) == ATR_OK);
    hook.enabled = 0;
    CHECK_EQ(hook_reads(ATR_OFF_SEND_HEAD), 1u);
    CHECK_EQ(hook_reads(ATR_HEADER_BYTES), 1u);     /* kind */
    CHECK_EQ(hook_reads(ATR_HEADER_BYTES + 4), 1u); /* length */
    total = hook.total;
    CHECK_EQ(total, 3u); /* nothing else is loaded from shared memory */
    fixture_close(&f);

    current = "send_pop_length_flip_after_read";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    CHECK(user_send(&f, pkt, 100) == 0);
    hook_reset();
    hook.enabled = 1;
    hook.flip_armed = 1;
    hook.flip_offset = ATR_HEADER_BYTES + 4;
    hook.flip_value = 0x7FFFFFF0u;
    CHECK(atr_send_pop(&f.ring, out, sizeof(out), &len) == ATR_OK);
    hook.enabled = 0;
    CHECK_EQ(len, 100u);
    CHECK(memcmp(out, pkt, 100) == 0);
    CHECK_EQ(f.ring.send_tail, 112u);
    fixture_close(&f);

    current = "send_pop_head_flip_after_read";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    CHECK(user_send(&f, pkt, 100) == 0);
    hook_reset();
    hook.enabled = 1;
    hook.flip_armed = 1;
    hook.flip_offset = ATR_OFF_SEND_HEAD;
    hook.flip_value = 0xFFFFFFFFu;
    CHECK(atr_send_pop(&f.ring, out, sizeof(out), &len) == ATR_OK);
    hook.enabled = 0;
    CHECK_EQ(len, 100u);
    fixture_close(&f);

    current = "send_pop_pad_length_flip_after_read";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    place_send_near_end(&f, ATR_MIN_CAPACITY - 64u);
    wr(&f, ATR_OFF_SEND_HEAD, ATR_MIN_CAPACITY - 64u);
    CHECK(user_send(&f, pkt, 100) == 0);
    hook_reset();
    hook.enabled = 1;
    hook.flip_armed = 1;
    hook.flip_offset = ATR_HEADER_BYTES + ATR_MIN_CAPACITY - 60u;
    hook.flip_value = 8;
    CHECK(atr_send_pop(&f.ring, out, sizeof(out), &len) == ATR_OK);
    hook.enabled = 0;
    CHECK(len == 100 && memcmp(out, pkt, 100) == 0);
    CHECK_EQ(hook_reads(ATR_HEADER_BYTES + ATR_MIN_CAPACITY - 60u), 1u);
    fixture_close(&f);

    current = "recv_push_reads_tail_once";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    hook_reset();
    hook.enabled = 1;
    hook.flip_armed = 1;
    hook.flip_offset = ATR_OFF_RECV_TAIL;
    hook.flip_value = 3; /* would be corrupt if re-read */
    CHECK(kpush(&f, pkt, 100) == ATR_OK);
    hook.enabled = 0;
    CHECK_EQ(hook_reads(ATR_OFF_RECV_TAIL), 1u);
    CHECK_EQ(hook.total, 1u);
    CHECK(!atr_ring_faulted(&f.ring));
    fixture_close(&f);
}

static void test_kernel_ignores_user_rewritten_header(void)
{
    fixture f;
    atr_u8 pkt[60], out[1500];
    atr_u32 len = 0;
    current = "kernel_ignores_user_rewritten_header";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    make_packet(pkt, 60, 4);
    CHECK(user_send(&f, pkt, 60) == 0);
    wr(&f, ATR_OFF_MAGIC, 0);
    wr(&f, ATR_OFF_ABI, 0xFFFF);
    wr(&f, ATR_OFF_HEADER, 0);
    wr(&f, ATR_OFF_CAPACITY, 0xFFFFFFFFu);
    wr(&f, ATR_OFF_MTU, 0xFFFFFFFFu);
    wr(&f, ATR_OFF_SEND_TAIL, 0x12345678u);
    wr(&f, ATR_OFF_SEND_DROPPED, 77);
    hook_reset();
    hook.enabled = 1;
    CHECK(atr_send_pop(&f.ring, out, sizeof(out), &len) == ATR_OK);
    CHECK(kpush(&f, pkt, 60) == ATR_OK);
    hook.enabled = 0;
    CHECK(len == 60 && memcmp(out, pkt, 60) == 0);
    CHECK_EQ(hook_reads(ATR_OFF_MAGIC) + hook_reads(ATR_OFF_ABI) +
                 hook_reads(ATR_OFF_HEADER) + hook_reads(ATR_OFF_CAPACITY) +
                 hook_reads(ATR_OFF_MTU) + hook_reads(ATR_OFF_STATE) +
                 hook_reads(ATR_OFF_SEND_TAIL) + hook_reads(ATR_OFF_RECV_HEAD) +
                 hook_reads(ATR_OFF_SEND_DROPPED) +
                 hook_reads(ATR_OFF_RECV_DROPPED) +
                 hook_reads(ATR_OFF_SEND_WAITING),
             0u);
    CHECK_EQ(rd(&f, ATR_OFF_SEND_TAIL), 72u); /* republished from private */
    fixture_close(&f);
}

/*
 * The wakeup handshake is a store-buffering (Dekker) pattern: it is correct
 * only with a full fence between the sleeper's flag store and its head load,
 * and between the producer's head store and its flag load. Host atomics are
 * stronger than the kernel's on some CPUs, so a missing fence would not show
 * up as a lost wakeup here; the order itself is checked instead.
 */
static void test_wakeup_fences_sit_between_store_and_load(void)
{
    fixture f;
    atr_u8 pkt[20];
    unsigned i, head_store = 0, fence_after = 0;
    current = "wakeup_fence_order";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));

    hook_reset();
    hook.logging = 1;
    CHECK(atr_send_arm_wait(&f.ring) == 0);
    hook.logging = 0;
    CHECK_EQ(hook.log_len, 3u);
    CHECK(hook.log_kind[0] == 'W' && hook.log_offset[0] == ATR_OFF_SEND_WAITING);
    CHECK(hook.log_kind[1] == 'F');
    CHECK(hook.log_kind[2] == 'R' && hook.log_offset[2] == ATR_OFF_SEND_HEAD);
    atr_send_disarm_wait(&f.ring);

    hook_reset();
    hook.logging = 1;
    (void)atr_recv_wakeup_needed(&f.ring);
    hook.logging = 0;
    CHECK_EQ(hook.log_len, 2u);
    CHECK(hook.log_kind[0] == 'F');
    CHECK(hook.log_kind[1] == 'R' && hook.log_offset[1] == ATR_OFF_RECV_WAITING);

    /* Producer side as the send handler runs it: publish, then check. */
    make_packet(pkt, 20, 1);
    hook_reset();
    hook.logging = 1;
    CHECK(kpush(&f, pkt, 20) == ATR_OK);
    (void)atr_recv_wakeup_needed(&f.ring);
    hook.logging = 0;
    for (i = 0; i < hook.log_len; ++i) {
        if (hook.log_kind[i] == 'W' && hook.log_offset[i] == ATR_OFF_RECV_HEAD) {
            head_store = i + 1u;
        }
        if (head_store != 0u && i >= head_store && hook.log_kind[i] == 'F') {
            fence_after = i + 1u;
        }
    }
    CHECK(head_store != 0u);
    CHECK(fence_after != 0u);
    CHECK(hook.log_len > 0u && hook.log_kind[hook.log_len - 1u] == 'R' &&
          hook.log_offset[hook.log_len - 1u] == ATR_OFF_RECV_WAITING);
    fixture_close(&f);
}
#endif

static void test_stop_and_fault_are_sticky(void)
{
    fixture f;
    atr_u8 pkt[40], out[1500];
    atr_u32 len;
    current = "stop_is_sticky";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    make_packet(pkt, 40, 3);
    CHECK(user_send(&f, pkt, 40) == 0);
    atr_ring_stop(&f.ring);
    CHECK_EQ(rd(&f, ATR_OFF_STATE), ATR_STATE_STOPPED);
    CHECK(kpush(&f, pkt, 40) == ATR_STOPPED);
    CHECK(atr_send_pop(&f.ring, out, sizeof(out), &len) == ATR_STOPPED);
    CHECK(!atr_ring_faulted(&f.ring));
    wr(&f, ATR_OFF_STATE, ATR_STATE_RUNNING); /* user cannot restart it */
    CHECK(kpush(&f, pkt, 40) == ATR_STOPPED);
    fixture_close(&f);

    current = "fault_is_sticky";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    atr_ring_fault(&f.ring);
    CHECK(atr_ring_faulted(&f.ring));
    CHECK_EQ(rd(&f, ATR_OFF_STATE), ATR_STATE_STOPPED);
    CHECK(kpush(&f, pkt, 40) == ATR_STOPPED);
    fixture_close(&f);

    current = "small_destination_is_rejected_without_advance";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    CHECK(user_send(&f, pkt, 40) == 0);
    CHECK(atr_send_pop(&f.ring, out, 39, &len) == ATR_REJECTED);
    CHECK_EQ(f.ring.send_tail, 0u);
    CHECK(atr_send_pop(&f.ring, out, 40, &len) == ATR_OK);
    fixture_close(&f);
}

/* Teardown of a session whose mapping was never set up (driver review L5). */
static void test_stop_and_fault_on_an_unmapped_ring(void)
{
    atr_ring ring;
    current = "stop_unmapped_ring";
    memset(&ring, 0, sizeof(ring));
    atr_ring_stop(&ring);
    atr_ring_fault(&ring);
    CHECK(ring.stopped != 0u);
    CHECK(atr_ring_faulted(&ring));
}

static void test_wait_flag_protocol(void)
{
    fixture f;
    atr_u8 pkt[20], out[1500];
    atr_u32 len;
    current = "wait_flag_protocol";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    CHECK(atr_send_arm_wait(&f.ring) == 0); /* empty: may sleep */
    CHECK_EQ(rd(&f, ATR_OFF_SEND_WAITING), 1u);
    make_packet(pkt, 20, 1);
    CHECK(user_send(&f, pkt, 20) == 0);
    /* The user peer sees the flag after publishing and signals the event. */
    CHECK_EQ(rd(&f, ATR_OFF_SEND_WAITING), 1u);
    atr_send_disarm_wait(&f.ring);
    CHECK_EQ(rd(&f, ATR_OFF_SEND_WAITING), 0u);
    CHECK(atr_send_arm_wait(&f.ring) != 0); /* queued: do not sleep */
    CHECK_EQ(rd(&f, ATR_OFF_SEND_WAITING), 0u);
    CHECK_EQ(atr_send_backlog(&f.ring), 32u);
    CHECK(atr_send_pop(&f.ring, out, sizeof(out), &len) == ATR_OK);
    CHECK_EQ(atr_send_backlog(&f.ring), 0u);
    wr(&f, ATR_OFF_SEND_HEAD, 5);
    CHECK_EQ(atr_send_backlog(&f.ring), 0u);
    CHECK(atr_send_arm_wait(&f.ring) != 0); /* garbage: go and fault */
    CHECK(!atr_ring_faulted(&f.ring));
    fixture_close(&f);
}

static void test_recv_wakeup_flag(void)
{
    fixture f;
    atr_u8 pkt[20];
    current = "recv_wakeup_flag";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1280));
    make_packet(pkt, 20, 1);
    CHECK(kpush(&f, pkt, 20) == ATR_OK);
    CHECK(atr_recv_wakeup_needed(&f.ring) == 0); /* user not sleeping */
    wr(&f, ATR_OFF_RECV_WAITING, 1);             /* user armed before sleeping */
    CHECK(kpush(&f, pkt, 20) == ATR_OK);
    CHECK(atr_recv_wakeup_needed(&f.ring) != 0);
    wr(&f, ATR_OFF_RECV_WAITING, 0x80000000u); /* any nonzero value means asleep */
    CHECK(atr_recv_wakeup_needed(&f.ring) != 0);
    wr(&f, ATR_OFF_RECV_WAITING, 0);
    CHECK(atr_recv_wakeup_needed(&f.ring) == 0);
    /* The flag word is user-owned; pushing never writes it. */
    wr(&f, ATR_OFF_RECV_WAITING, 7);
    CHECK(kpush(&f, pkt, 20) == ATR_OK);
    CHECK_EQ(rd(&f, ATR_OFF_RECV_WAITING), 7u);
    fixture_close(&f);
}

static void test_random_hostile_mutation(void)
{
    /* Arbitrary user writes anywhere in the mapping must never make the
     * core touch memory outside it (ASan) or return out-of-range lengths. */
    fixture f;
    atr_u8 pkt[1500], out[1500];
    atr_u32 seed = 0xC0FFEEu, round, len;
    int bad = 0;
    current = "random_hostile_mutation";
    CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1500));
    for (round = 0; round < 200000u; ++round) {
        atr_u32 r = xorshift(&seed);
        atr_u32 action = r % 8u;
        if (action == 0) {
            atr_u32 off = xorshift(&seed) % (atr_u32)(f.bytes - 4);
            wr(&f, off & ~3u, xorshift(&seed));
        } else if (action == 1) {
            atr_u32 which = xorshift(&seed) % 4u;
            static const atr_u32 offs[4] = {ATR_OFF_SEND_HEAD, ATR_OFF_RECV_TAIL,
                                            ATR_OFF_SEND_HEAD, ATR_OFF_RECV_TAIL};
            wr(&f, offs[which], rd(&f, offs[which]) + (xorshift(&seed) % 64u) - 32u);
        } else if (action < 4) {
            atr_u32 l = 20u + xorshift(&seed) % 1481u;
            make_packet(pkt, l, round);
            (void)user_send(&f, pkt, l);
        } else if (action < 6) {
            atr_status st = atr_send_pop(&f.ring, out, sizeof(out), &len);
            if (st == ATR_OK && (len < 20u || len > 1500u)) {
                bad = 1;
            }
        } else {
            atr_u32 l = xorshift(&seed) % 1600u;
            make_packet(pkt, l < 1500u ? l : 1500u, round);
            (void)kpush(&f, pkt, l);
            (void)user_recv(&f, out);
        }
        if (atr_ring_faulted(&f.ring)) {
            /* Start a fresh session, as the driver would after teardown. */
            fixture_close(&f);
            CHECK(fixture_open(&f, ATR_MIN_CAPACITY, 1500));
        }
    }
    CHECK(!bad);
    fixture_close(&f);
}

/* ------------------------------------------------------------------ */
/* Two threads: ordering and lost-wakeup races.                         */
/* The kernel side is the real ring_core.c; the user side is emulated.  */
/* An auto-reset event is a mutex + condition variable + flag. A wait   */
/* that times out while the ring holds data is a lost wakeup.           */
/* ------------------------------------------------------------------ */

typedef struct auto_event {
    pthread_mutex_t lock;
    pthread_cond_t cond;
    int set;
} auto_event;

static void event_init(auto_event *e)
{
    pthread_mutex_init(&e->lock, NULL);
    pthread_cond_init(&e->cond, NULL);
    e->set = 0;
}

static void event_destroy(auto_event *e)
{
    pthread_cond_destroy(&e->cond);
    pthread_mutex_destroy(&e->lock);
}

static void event_signal(auto_event *e)
{
    pthread_mutex_lock(&e->lock);
    e->set = 1;
    pthread_cond_signal(&e->cond);
    pthread_mutex_unlock(&e->lock);
}

/* Returns 1 when signaled, 0 on timeout. Auto-reset: consumes the signal. */
static int event_wait(auto_event *e, long timeout_ms)
{
    struct timespec deadline;
    int signaled;
    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_sec += timeout_ms / 1000;
    deadline.tv_nsec += (timeout_ms % 1000) * 1000000L;
    if (deadline.tv_nsec >= 1000000000L) {
        deadline.tv_sec += 1;
        deadline.tv_nsec -= 1000000000L;
    }
    pthread_mutex_lock(&e->lock);
    while (!e->set) {
        if (pthread_cond_timedwait(&e->cond, &e->lock, &deadline) != 0) {
            break;
        }
    }
    signaled = e->set;
    e->set = 0;
    pthread_mutex_unlock(&e->lock);
    return signaled;
}

static atr_u32 load_counter(const atr_u32 *counter)
{
    return __atomic_load_n(counter, __ATOMIC_ACQUIRE);
}

static void bump_counter(atr_u32 *counter)
{
    __atomic_fetch_add(counter, 1u, __ATOMIC_RELEASE);
}

/*
 * Every fourth packet the producer waits until the consumer has taken it.
 * Each such handoff moves the ring from empty to non-empty while the
 * consumer is arming or asleep, and no later packet can rescue a lost
 * wakeup: the consumer's wait then times out, which the test counts.
 */
static void handoff(const atr_u32 *received, const atr_u32 *bad, atr_u32 sent)
{
    if ((sent & 3u) == 0u) {
        while (load_counter(received) < sent && !load_counter(bad)) {
            sched_yield();
        }
    }
}

/* Overridable so mutation runs finish quickly. */
#ifndef RACE_PACKETS
#define RACE_PACKETS 20000u
#endif
#ifndef RACE_WAIT_MS
#define RACE_WAIT_MS 2000L
#endif

typedef struct race {
    fixture f;
    auto_event event;
    atr_u32 received;     /* atomic */
    atr_u32 lost_wakeups; /* consumer thread only */
    atr_u32 bad;          /* atomic */
} race;

/* Kernel consumer of the send ring: the driver worker loop, minus NDIS. */
static void *send_consumer(void *arg)
{
    race *r = (race *)arg;
    atr_u8 out[1500], want[1500];
    while (load_counter(&r->received) < RACE_PACKETS && !load_counter(&r->bad)) {
        atr_u32 len = 0;
        atr_status st = atr_send_pop(&r->f.ring, out, sizeof(out), &len);
        if (st == ATR_OK) {
            atr_u32 index = load_counter(&r->received);
            atr_u32 expect = 20u + (index * 7u) % 200u;
            make_packet(want, expect, index);
            if (len != expect || memcmp(out, want, len) != 0) {
                bump_counter(&r->bad);
            }
            bump_counter(&r->received);
            continue;
        }
        if (st != ATR_EMPTY) {
            bump_counter(&r->bad);
            break;
        }
        if (atr_send_arm_wait(&r->f.ring)) {
            continue;
        }
        if (!event_wait(&r->event, RACE_WAIT_MS)) {
            r->lost_wakeups++;
        }
        atr_send_disarm_wait(&r->f.ring);
    }
    return NULL;
}

static void test_send_doorbell_race(void)
{
    race r;
    pthread_t consumer;
    atr_u8 pkt[1500];
    atr_u32 i;
    current = "send_doorbell_two_threads";
    memset(&r, 0, sizeof(r));
    CHECK(fixture_open(&r.f, ATR_MIN_CAPACITY, 1280));
    event_init(&r.event);
    CHECK(pthread_create(&consumer, NULL, send_consumer, &r) == 0);
    for (i = 0; i < RACE_PACKETS; ++i) {
        atr_u32 len = 20u + (i * 7u) % 200u;
        make_packet(pkt, len, i);
        while (user_send(&r.f, pkt, len) != 0) {
            sched_yield();
        }
        /* User side of the handshake: publish head, full fence, read flag. */
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if (rd(&r.f, ATR_OFF_SEND_WAITING) != 0u) {
            event_signal(&r.event);
        }
        handoff(&r.received, &r.bad, i + 1u);
    }
    pthread_join(consumer, NULL);
    CHECK(!r.bad);
    CHECK_EQ(r.received, RACE_PACKETS);
    CHECK_EQ(r.lost_wakeups, 0u);
    event_destroy(&r.event);
    fixture_close(&r.f);
}

/* Kernel producer of the recv ring: the send handler, minus NDIS. */
static void *recv_producer(void *arg)
{
    race *r = (race *)arg;
    atr_u8 pkt[1500];
    atr_u32 i;
    for (i = 0; i < RACE_PACKETS && !load_counter(&r->bad); ++i) {
        atr_u32 len = 20u + (i * 11u) % 300u;
        atr_status st;
        make_packet(pkt, len, i + 3u);
        while ((st = kpush(&r->f, pkt, len)) == ATR_FULL) {
            sched_yield();
        }
        if (st != ATR_OK) {
            bump_counter(&r->bad);
            break;
        }
        if (atr_recv_wakeup_needed(&r->f.ring)) {
            event_signal(&r->event);
        }
        handoff(&r->received, &r->bad, i + 1u);
    }
    return NULL;
}

static void test_recv_event_race(void)
{
    race r;
    pthread_t producer;
    atr_u8 out[1500], want[1500];
    current = "recv_event_two_threads";
    memset(&r, 0, sizeof(r));
    CHECK(fixture_open(&r.f, ATR_MIN_CAPACITY, 1280));
    event_init(&r.event);
    CHECK(pthread_create(&producer, NULL, recv_producer, &r) == 0);
    while (load_counter(&r.received) < RACE_PACKETS && !load_counter(&r.bad)) {
        long n = user_recv(&r.f, out);
        if (n > 0) {
            atr_u32 index = load_counter(&r.received);
            atr_u32 expect = 20u + (index * 11u) % 300u;
            make_packet(want, expect, index + 3u);
            if ((atr_u32)n != expect || memcmp(out, want, expect) != 0) {
                bump_counter(&r.bad);
            }
            bump_counter(&r.received);
            continue;
        }
        if (n < 0) {
            bump_counter(&r.bad);
            break;
        }
        /* User side of the handshake: set flag, full fence, recheck head. */
        wr(&r.f, ATR_OFF_RECV_WAITING, 1);
        __atomic_thread_fence(__ATOMIC_SEQ_CST);
        if (rd(&r.f, ATR_OFF_RECV_HEAD) != rd(&r.f, ATR_OFF_RECV_TAIL)) {
            wr(&r.f, ATR_OFF_RECV_WAITING, 0);
            continue;
        }
        if (!event_wait(&r.event, RACE_WAIT_MS)) {
            r.lost_wakeups++;
        }
        wr(&r.f, ATR_OFF_RECV_WAITING, 0);
    }
    pthread_join(producer, NULL);
    CHECK(!r.bad);
    CHECK_EQ(r.received, RACE_PACKETS);
    CHECK_EQ(r.lost_wakeups, 0u);
    event_destroy(&r.event);
    fixture_close(&r.f);
}

/* ------------------------------------------------------------------ */
/* IOCTL wire formats.                                                  */
/* ------------------------------------------------------------------ */

static void put32(atr_u8 *b, size_t off, atr_u32 v)
{
    b[off] = (atr_u8)v;
    b[off + 1] = (atr_u8)(v >> 8);
    b[off + 2] = (atr_u8)(v >> 16);
    b[off + 3] = (atr_u8)(v >> 24);
}

static void build_request(atr_u8 *b, atr_u32 abi, atr_u32 mtu, atr_u32 cap,
                          const char *ascii_name)
{
    size_t n = strlen(ascii_name), i;
    memset(b, 0, ATR_CREATE_REQUEST_BYTES);
    put32(b, 0, abi);
    put32(b, 4, mtu);
    put32(b, 8, cap);
    put32(b, 12, (atr_u32)n);
    for (i = 0; i < n; ++i) {
        b[16 + 2 * i] = (atr_u8)ascii_name[i];
    }
}

static void test_create_request_parsing(void)
{
    atr_u8 raw[ATR_CREATE_REQUEST_BYTES + 1];
    atr_u8 *b = raw + 1; /* deliberately misaligned */
    atr_create_request req, other;
    current = "create_request_parsing";

    build_request(b, 2, 1280, 0, "AEGIS");
    CHECK(atr_parse_create_request(b, ATR_CREATE_REQUEST_BYTES, &req) == ATR_OK);
    CHECK_EQ(req.abi_version, 2u);
    CHECK_EQ(req.mtu, 1280u);
    CHECK_EQ(req.capacity, ATR_DEFAULT_CAPACITY);
    CHECK_EQ(req.name_units, 5u);
    CHECK(req.name[0] == 'A' && req.name[4] == 'S' && req.name[5] == 0);

    build_request(b, 2, 1500, ATR_MIN_CAPACITY, "AEGIS");
    CHECK(atr_parse_create_request(b, ATR_CREATE_REQUEST_BYTES, &other) == ATR_OK);
    CHECK(atr_same_name(&req, &other));
    build_request(b, 2, 1500, ATR_MIN_CAPACITY, "AEGIT");
    CHECK(atr_parse_create_request(b, ATR_CREATE_REQUEST_BYTES, &other) == ATR_OK);
    CHECK(!atr_same_name(&req, &other));

    build_request(b, 2, 1280, 0, "AEGIS");
    CHECK(atr_parse_create_request(b, 147, &req) == ATR_REJECTED);
    CHECK(atr_parse_create_request(b, 149, &req) == ATR_REJECTED);
    CHECK(atr_parse_create_request(b, 0, &req) == ATR_REJECTED);
    CHECK(atr_parse_create_request(NULL, ATR_CREATE_REQUEST_BYTES, &req) == ATR_REJECTED);

    build_request(b, 1, 1280, 0, "AEGIS"); /* the old version-1 client */
    CHECK(atr_parse_create_request(b, ATR_CREATE_REQUEST_BYTES, &req) == ATR_REJECTED);
    build_request(b, 2, 1279, 0, "AEGIS");
    CHECK(atr_parse_create_request(b, ATR_CREATE_REQUEST_BYTES, &req) == ATR_REJECTED);
    build_request(b, 2, 1501, 0, "AEGIS");
    CHECK(atr_parse_create_request(b, ATR_CREATE_REQUEST_BYTES, &req) == ATR_REJECTED);
    build_request(b, 2, 1280, ATR_MIN_CAPACITY + 8u, "AEGIS");
    CHECK(atr_parse_create_request(b, ATR_CREATE_REQUEST_BYTES, &req) == ATR_REJECTED);
    build_request(b, 2, 1280, ATR_MAX_CAPACITY * 2u, "AEGIS");
    CHECK(atr_parse_create_request(b, ATR_CREATE_REQUEST_BYTES, &req) == ATR_REJECTED);
    build_request(b, 2, 1280, 0, "");
    CHECK(atr_parse_create_request(b, ATR_CREATE_REQUEST_BYTES, &req) == ATR_REJECTED);

    build_request(b, 2, 1280, 0, "AEGIS");
    put32(b, 12, 65);
    CHECK(atr_parse_create_request(b, ATR_CREATE_REQUEST_BYTES, &req) == ATR_REJECTED);
    put32(b, 12, 0xFFFFFFFFu);
    CHECK(atr_parse_create_request(b, ATR_CREATE_REQUEST_BYTES, &req) == ATR_REJECTED);

    build_request(b, 2, 1280, 0, "AEGIS");
    b[16 + 2 * 2] = 0; /* NUL inside the name */
    CHECK(atr_parse_create_request(b, ATR_CREATE_REQUEST_BYTES, &req) == ATR_REJECTED);

    build_request(b, 2, 1280, 0, "AEGIS");
    b[16 + 2 * 7] = 'x'; /* garbage after name_units */
    CHECK(atr_parse_create_request(b, ATR_CREATE_REQUEST_BYTES, &req) == ATR_REJECTED);

    build_request(b, 2, 1280, 0, "AEGIS");
    b[144] = 1; /* name_nul */
    CHECK(atr_parse_create_request(b, ATR_CREATE_REQUEST_BYTES, &req) == ATR_REJECTED);
    build_request(b, 2, 1280, 0, "AEGIS");
    b[147] = 1; /* pad */
    CHECK(atr_parse_create_request(b, ATR_CREATE_REQUEST_BYTES, &req) == ATR_REJECTED);

    {
        /* All 64 units are allowed. */
        char name[65];
        memset(name, 'N', 64);
        name[64] = 0;
        build_request(b, 2, 1280, 0, name);
        CHECK(atr_parse_create_request(b, ATR_CREATE_REQUEST_BYTES, &req) == ATR_OK);
        CHECK_EQ(req.name_units, 64u);
    }
}

static void test_response_encoding(void)
{
    atr_u8 c[ATR_CREATE_RESPONSE_BYTES];
    atr_u8 e[ATR_EXCHANGE_RESPONSE_BYTES];
    static const atr_u8 want_c[24] = {
        2, 0, 0, 0, 0x00, 0x05, 0, 0, 0, 0, 0x20, 0, 0, 0, 0, 0,
        0x08, 0x07, 0x06, 0x05, 0x04, 0x03, 0x02, 0x01};
    static const atr_u8 want_e[56] = {
        2, 0, 0, 0,          0xDC, 0x05, 0, 0, /* abi, mtu 1500 */
        0, 0, 1, 0,          0, 1, 0, 0,       /* capacity 64K, header 256 */
        0, 1, 2, 0,          0, 0, 0, 0,       /* mapping 0x20100, pad */
        0x11, 0, 0, 0, 0, 0, 0, 0,             /* section */
        0x22, 0, 0, 0, 0, 0, 0, 0,             /* recv_event */
        0x33, 0, 0, 0, 0, 0, 0, 0,             /* peer_lost */
        0x44, 0, 0, 0, 0, 0, 0, 0};            /* send_event */
    current = "response_encoding";
    memset(c, 0xFF, sizeof(c));
    atr_encode_create_response(c, 1280, ATR_DEFAULT_CAPACITY, 0x0102030405060708ull);
    CHECK(memcmp(c, want_c, sizeof(c)) == 0);
    memset(e, 0xFF, sizeof(e));
    atr_encode_exchange_response(e, 1500, ATR_MIN_CAPACITY, 0x11, 0x22, 0x33, 0x44);
    CHECK(memcmp(e, want_e, sizeof(e)) == 0);
}

/* ------------------------------------------------------------------ */
/* Identity.                                                            */
/* ------------------------------------------------------------------ */

static void hex(const atr_u8 *d, size_t n, char *out)
{
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < n; ++i) {
        out[2 * i] = digits[d[i] >> 4];
        out[2 * i + 1] = digits[d[i] & 15];
    }
    out[2 * n] = 0;
}

static void test_sha1_vectors(void)
{
    atr_u8 d[20];
    char h[41];
    static atr_u8 million_a[1000];
    current = "sha1_vectors";
    atr_sha1((const atr_u8 *)"", 0, d);
    hex(d, 20, h);
    CHECK(strcmp(h, "da39a3ee5e6b4b0d3255bfef95601890afd80709") == 0);
    atr_sha1((const atr_u8 *)"abc", 3, d);
    hex(d, 20, h);
    CHECK(strcmp(h, "a9993e364706816aba3e25717850c26c9cd0d89d") == 0);
    atr_sha1((const atr_u8 *)"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56, d);
    hex(d, 20, h);
    CHECK(strcmp(h, "84983e441c3bd26ebaae4aa1f95129e5e54670f1") == 0);
    memset(million_a, 'a', sizeof(million_a));
    atr_sha1(million_a, sizeof(million_a), d);
    hex(d, 20, h);
    CHECK(strcmp(h, "291e9a6c66994949b57ba5e650361e98fc36b1ba") == 0);
}

static int instance_for(const atr_u16 *name, atr_u32 units, const char *want)
{
    char out[ATR_GUID_TEXT_CHARS + 1];
    memset(out, 'Z', sizeof(out));
    if (atr_adapter_instance_id(name, units, out) != ATR_OK) {
        return 0;
    }
    return strcmp(out, want) == 0;
}

static void test_instance_id_matches_rust_and_rfc4122(void)
{
    static const atr_u16 aegis[] = {'A', 'E', 'G', 'I', 'S'};
    static const atr_u16 other[] = {'A', 'E', 'G', 'I', 'S', '-', 'o', 't', 'h', 'e', 'r'};
    static const atr_u16 cyr[] = {0x0410, 0x0415, 0x0413, 0x0418, 0x0421};
    static const atr_u16 emoji[] = {0xD83D, 0xDD12, 'v', 'p', 'n'};
    static const atr_u16 one[] = {'a'};
    static const atr_u16 lone_high[] = {'A', 0xD800};
    static const atr_u16 lone_low[] = {0xDC00, 'A'};
    static const atr_u16 high_then_ascii[] = {0xD83D, 'A'};
    char out[ATR_GUID_TEXT_CHARS + 1];
    current = "instance_id";
    /* Same vector as aegis_tun_ring.rs sha1_and_adapter_guid_match_the_stable_name. */
    CHECK(instance_for(aegis, 5, "686FA4CE-D968-5961-926A-AA15901EE2D0"));
    CHECK(instance_for(other, 11, "EF40795C-4AB1-59DE-A7F3-3291E4804161"));
    CHECK(instance_for(cyr, 5, "E1EA5528-E1A3-5919-8D8E-188FE85A4721"));
    CHECK(instance_for(emoji, 5, "6B1EF789-D353-5002-A818-7C9C752AA019"));
    CHECK(instance_for(one, 1, "2B6DDC1D-96B8-58B9-8293-A3B63CCA248A"));
    CHECK(atr_adapter_instance_id(lone_high, 2, out) == ATR_REJECTED);
    CHECK(atr_adapter_instance_id(lone_low, 2, out) == ATR_REJECTED);
    CHECK(atr_adapter_instance_id(high_then_ascii, 2, out) == ATR_REJECTED);
    CHECK(atr_adapter_instance_id(aegis, 0, out) == ATR_REJECTED);
    CHECK(atr_adapter_instance_id(aegis, 65, out) == ATR_REJECTED);
}

static size_t widen(const char *s, atr_u16 *out, int nul)
{
    size_t n = strlen(s), i;
    for (i = 0; i < n; ++i) {
        out[i] = (atr_u8)s[i];
    }
    if (nul) {
        out[n++] = 0;
    }
    return n;
}

static void test_instance_id_matching(void)
{
    const char *guid = "686FA4CE-D968-5961-926A-AA15901EE2D0";
    atr_u16 w[128];
    size_t n;
    current = "instance_id_matching";
    n = widen("SWD\\AEGIS\\686FA4CE-D968-5961-926A-AA15901EE2D0", w, 1);
    CHECK(atr_instance_id_matches(w, n, guid));
    n = widen("SWD\\AEGIS\\686FA4CE-D968-5961-926A-AA15901EE2D0", w, 0);
    CHECK(atr_instance_id_matches(w, n, guid));
    n = widen("swd\\aegis\\686fa4ce-d968-5961-926a-aa15901ee2d0", w, 1);
    CHECK(atr_instance_id_matches(w, n, guid));
    n = widen("SWD\\AEGIS\\EF40795C-4AB1-59DE-A7F3-3291E4804161", w, 1);
    CHECK(!atr_instance_id_matches(w, n, guid));
    n = widen("SWD\\OTHER\\686FA4CE-D968-5961-926A-AA15901EE2D0", w, 1);
    CHECK(!atr_instance_id_matches(w, n, guid));
    n = widen("SWD\\XAEGIS\\686FA4CE-D968-5961-926A-AA15901EE2D0", w, 1);
    CHECK(!atr_instance_id_matches(w, n, guid));
    n = widen("AEGIS\\686FA4CE-D968-5961-926A-AA15901EE2D0", w, 1);
    CHECK(!atr_instance_id_matches(w, n, guid)); /* no enumerator prefix */
    n = widen("SWD\\AEGIS\\686FA4CE-D968-5961-926A-AA15901EE2D0X", w, 1);
    CHECK(!atr_instance_id_matches(w, n, guid));
    n = widen("SWD\\AEGIS\\686FA4CE-D968-5961-926A-AA15901EE2D", w, 1);
    CHECK(!atr_instance_id_matches(w, n, guid));
    CHECK(!atr_instance_id_matches(w, 0, guid));
    CHECK(!atr_instance_id_matches(NULL, 10, guid));
}

static void test_adapter_selection(void)
{
    atr_candidate c[3];
    current = "adapter_selection";
    memset(c, 0, sizeof(c));
    c[0].identity_known = 1; c[0].identity_matches = 0; c[0].available = 1;
    c[1].identity_known = 1; c[1].identity_matches = 1; c[1].available = 1;
    CHECK_EQ(atr_select_adapter(c, 2), 1);
    c[1].available = 0;
    CHECK(atr_select_adapter(c, 2) == ATR_SELECT_BUSY);
    c[0].identity_matches = 1; c[1].available = 1;
    CHECK(atr_select_adapter(c, 2) == ATR_SELECT_AMBIGUOUS);
    /* Unknown identity: only the sole adapter of the driver may bind. */
    memset(c, 0, sizeof(c));
    c[0].available = 1;
    CHECK_EQ(atr_select_adapter(c, 1), 0);
    c[1].available = 1;
    CHECK(atr_select_adapter(c, 2) == ATR_SELECT_NONE);
    c[0].available = 0;
    CHECK(atr_select_adapter(c, 1) == ATR_SELECT_BUSY);
    CHECK(atr_select_adapter(c, 0) == ATR_SELECT_NONE);
    /* A known non-matching identity never binds through the fallback. */
    memset(c, 0, sizeof(c));
    c[0].identity_known = 1; c[0].available = 1;
    CHECK(atr_select_adapter(c, 1) == ATR_SELECT_NONE);
}

static void test_copy_out(void)
{
    atr_u8 dst[8];
    atr_u32 src = 0xA1B2C3D4u, w = 99, need = 99;
    current = "copy_out";
    memset(dst, 0, sizeof(dst));
    CHECK(atr_copy_out(dst, 8, &src, 4, &w, &need) == ATR_OK);
    CHECK(w == 4 && need == 0 && memcmp(dst, &src, 4) == 0);
    w = need = 99;
    CHECK(atr_copy_out(dst, 3, &src, 4, &w, &need) == ATR_REJECTED);
    CHECK(w == 0 && need == 4);
    CHECK(atr_copy_out(NULL, 0, &src, 4, &w, &need) == ATR_REJECTED);
    CHECK(need == 4);
}

int main(void)
{
    test_constants();
    test_init_header();
    test_recv_golden_layout();
    test_send_roundtrip_and_order();
    test_stream_and_cursor_wrap();
    test_recv_full_and_drop_counter();
    test_recv_wrap_writes_one_pad();
    test_send_wrap_consumes_pad();
    test_send_record_over_session_mtu();
    test_hostile_send_cursors_and_records();
    test_hostile_send_pads();
    test_hostile_recv_tail();
    test_recv_rejects_bad_lengths_and_short_gather();
    test_no_uninitialised_bytes_in_records();
#if defined(ATR_TEST_HOOKS)
    test_single_fetch_and_toctou();
    test_kernel_ignores_user_rewritten_header();
    test_wakeup_fences_sit_between_store_and_load();
#endif
    test_stop_and_fault_are_sticky();
    test_stop_and_fault_on_an_unmapped_ring();
    test_wait_flag_protocol();
    test_recv_wakeup_flag();
    test_random_hostile_mutation();
    test_send_doorbell_race();
    test_recv_event_race();
    test_create_request_parsing();
    test_response_encoding();
    test_sha1_vectors();
    test_instance_id_matches_rust_and_rfc4122();
    test_instance_id_matching();
    test_adapter_selection();
    test_copy_out();
    printf("%d checks, %d failures\n", checks, failures);
    return failures == 0 ? 0 : 1;
}
