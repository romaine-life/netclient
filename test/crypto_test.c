// A program that uses mbedTLS itself, as feed-client hashes an event and auth-client signs: it
// calls netclient_crypto_start, from any thread, and PSA's crypto works (ORD-226).
#include "netclient.h"

#include <test_harness.h>
#include <psa/crypto.h>

#include "platform/thread.h"

struct starter {
    enum status started;
    struct error err;
    uint8_t hash[32];
    psa_status_t hashed;
};

// Starts mbedTLS, then hashes "abc".
static void start_and_hash(void *arg) {
    struct starter *s = arg;
    s->started = netclient_crypto_start(&s->err);
    if (s->started != status_ok) {
        return;
    }
    size_t len = 0;
    s->hashed = psa_hash_compute(PSA_ALG_SHA_256, (const uint8_t *)"abc", 3, s->hash, sizeof s->hash, &len);
    if (len != sizeof s->hash) {
        s->hashed = PSA_ERROR_GENERIC_ERROR;
    }
}

TEST(crypto_starts_from_two_threads_and_hashes) {
    // FIPS 180-2's first example: SHA-256 of "abc".
    static const uint8_t want[32] = {0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40,
                                     0xde, 0x5d, 0xae, 0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17,
                                     0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad};
    struct starter starters[2] = {};
    struct platform_thread *threads[2];
    for (size_t i = 0; i < 2; i++) {
        struct error err;
        CHECK_EQ(platform_thread_start(start_and_hash, &starters[i], 0, "crypto-start", &threads[i], &err),
                 status_ok);
    }
    for (size_t i = 0; i < 2; i++) {
        platform_thread_join(threads[i]);
        EXPECT_EQ(starters[i].started, status_ok);
        EXPECT_EQ(starters[i].hashed, PSA_SUCCESS);
        EXPECT_BYTES_EQ(starters[i].hash, sizeof starters[i].hash, want, sizeof want);
    }
    // Once more, on this thread: starting again is harmless.
    struct starter again = {};
    start_and_hash(&again);
    EXPECT_EQ(again.started, status_ok);
    EXPECT_BYTES_EQ(again.hash, sizeof again.hash, want, sizeof want);
}
