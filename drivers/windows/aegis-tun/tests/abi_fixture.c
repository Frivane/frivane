/* Emit the actual C wire encoders, then validate a Rust-created request. */
#include "ring_core.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv)
{
    atr_u8 create[ATR_CREATE_RESPONSE_BYTES];
    atr_u8 exchange[ATR_EXCHANGE_RESPONSE_BYTES];
    atr_u8 wire[ATR_CREATE_REQUEST_BYTES];
    atr_create_request request;
    FILE *file;
    assert(argc == 3);
    file = fopen(argv[1], "wb");
    assert(file != NULL);
    atr_encode_create_response(create, 1280u, ATR_MIN_CAPACITY, 0x1122334455667788ULL);
    atr_encode_exchange_response(exchange, 1280u, ATR_MIN_CAPACITY,
                                  0x1122334455667788ULL, 0x2233445566778899ULL,
                                  0x33445566778899AAULL, 0x445566778899AABBULL);
    assert(fwrite(create, 1, sizeof(create), file) == sizeof(create));
    assert(fwrite(exchange, 1, sizeof(exchange), file) == sizeof(exchange));
    assert(fclose(file) == 0);
    /* Internal decoded request omits the last two wire fields intentionally. */
    printf("request %u %zu %zu %zu %zu %zu %zu\n", ATR_CREATE_REQUEST_BYTES,
           _Alignof(atr_create_request), offsetof(atr_create_request, abi_version),
           offsetof(atr_create_request, mtu), offsetof(atr_create_request, capacity),
           offsetof(atr_create_request, name_units), offsetof(atr_create_request, name));
    file = fopen(argv[2], "rb");
    assert(file != NULL);
    assert(fread(wire, 1, sizeof(wire), file) == sizeof(wire));
    assert(fgetc(file) == EOF);
    assert(fclose(file) == 0);
    assert(atr_parse_create_request(wire, sizeof(wire), &request) == ATR_OK);
    assert(request.mtu == 1280u && request.capacity == ATR_MIN_CAPACITY);
    assert(request.name_units == 5u && request.name[0] == 'A' && request.name[4] == 'S');
    return 0;
}
