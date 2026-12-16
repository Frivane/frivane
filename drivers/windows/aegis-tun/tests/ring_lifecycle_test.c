/* Concurrent fault publication uses the same private ring as both data paths. */
#include "ring_core.h"
#include <assert.h>
#include <pthread.h>
#include <stdlib.h>

static void *fault_writer(void *context)
{
    atr_ring *ring = context;
    unsigned i;
    for (i = 0; i < 100000u; ++i) {
        atr_ring_fault(ring);
    }
    return NULL;
}

static void *fault_reader(void *context)
{
    atr_ring *ring = context;
    unsigned i;
    for (i = 0; i < 100000u; ++i) {
        (void)atr_ring_faulted(ring);
        (void)atr_send_backlog(ring);
    }
    return NULL;
}

int main(void)
{
    atr_ring ring;
    pthread_t writer, reader;
    void *mapping = malloc(atr_mapping_bytes(ATR_MIN_CAPACITY));
    assert(mapping != NULL);
    assert(atr_ring_init(&ring, mapping, atr_mapping_bytes(ATR_MIN_CAPACITY),
                         ATR_MIN_CAPACITY, ATR_MIN_MTU) == ATR_OK);
    assert(pthread_create(&writer, NULL, fault_writer, &ring) == 0);
    assert(pthread_create(&reader, NULL, fault_reader, &ring) == 0);
    assert(pthread_join(writer, NULL) == 0);
    assert(pthread_join(reader, NULL) == 0);
    assert(atr_ring_faulted(&ring));
    free(mapping);
    return 0;
}
