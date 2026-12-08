// mbedTLS's mutexes and condition variables, as ix/platform's (kb c-world-concurrency: threads,
// mutexes and condition variables are platform's). mbedTLS 4's PSA crypto keeps global state, so
// it is built with MBEDTLS_THREADING_C and MBEDTLS_THREADING_ALT (outside.pin), on the placeholder
// types of mbedTLS's own tests/include/alt-dummy/threading_alt.h: an int each. That int names a
// slot in the tables here, one platform mutex or condition variable a slot; a slot is free again
// once mbedTLS frees what it held. mbedTLS keeps a handful (its globals, and one a random
// generator), so the tables are small and fixed.
#include "netclient_internal.h"

// mbedTLS's headers are read with the settings it is built with (outside.pin): its threads as
// tls_threads.c hands them over.
#define MBEDTLS_THREADING_C
#define MBEDTLS_THREADING_ALT
#include <mbedtls/threading.h>
#undef MBEDTLS_THREADING_C
#undef MBEDTLS_THREADING_ALT

constexpr size_t tls_slots = 256;

static struct platform_mutex tls_table_lock = PLATFORM_MUTEX_INIT;
static struct platform_mutex tls_mutexes[tls_slots];
static bool tls_mutex_used[tls_slots];
static struct platform_cond tls_conds[tls_slots];
static bool tls_cond_used[tls_slots];

// A free slot of a table, marked used, or -1 when none is.
static int tls_take(bool *used) {
    platform_mutex_lock(&tls_table_lock);
    int slot = -1;
    for (size_t i = 0; i < tls_slots && slot < 0; i++) {
        if (!used[i]) {
            used[i] = true;
            slot = (int)i;
        }
    }
    platform_mutex_unlock(&tls_table_lock);
    return slot;
}

static void tls_give(bool *used, int slot) {
    platform_mutex_lock(&tls_table_lock);
    used[slot] = false;
    platform_mutex_unlock(&tls_table_lock);
}

// mbedTLS's int: the slot plus one, so a zeroed one names none.
static int tls_slot(int dummy) {
    if (dummy < 1 || (size_t)dummy > tls_slots) {
        fault("mbedTLS used a mutex or condition variable it never made (%d)", dummy);
    }
    return dummy - 1;
}

static int tls_mutex_init(mbedtls_platform_mutex_t *m) {
    int slot = tls_take(tls_mutex_used);
    if (slot < 0) {
        return MBEDTLS_ERR_THREADING_USAGE_ERROR;
    }
    platform_mutex_init(&tls_mutexes[slot]);
    m->dummy = slot + 1;
    return 0;
}

static void tls_mutex_free(mbedtls_platform_mutex_t *m) {
    int slot = tls_slot(m->dummy);
    platform_mutex_finish(&tls_mutexes[slot]);
    m->dummy = 0;
    tls_give(tls_mutex_used, slot);
}

static int tls_mutex_lock(mbedtls_platform_mutex_t *m) {
    platform_mutex_lock(&tls_mutexes[tls_slot(m->dummy)]);
    return 0;
}

static int tls_mutex_unlock(mbedtls_platform_mutex_t *m) {
    platform_mutex_unlock(&tls_mutexes[tls_slot(m->dummy)]);
    return 0;
}

static int tls_cond_init(mbedtls_platform_condition_variable_t *c) {
    int slot = tls_take(tls_cond_used);
    if (slot < 0) {
        return MBEDTLS_ERR_THREADING_USAGE_ERROR;
    }
    platform_cond_init(&tls_conds[slot]);
    c->dummy = slot + 1;
    return 0;
}

static void tls_cond_free(mbedtls_platform_condition_variable_t *c) {
    int slot = tls_slot(c->dummy);
    platform_cond_finish(&tls_conds[slot]);
    c->dummy = 0;
    tls_give(tls_cond_used, slot);
}

static int tls_cond_signal(mbedtls_platform_condition_variable_t *c) {
    platform_cond_signal(&tls_conds[tls_slot(c->dummy)]);
    return 0;
}

static int tls_cond_broadcast(mbedtls_platform_condition_variable_t *c) {
    platform_cond_broadcast(&tls_conds[tls_slot(c->dummy)]);
    return 0;
}

static int tls_cond_wait(mbedtls_platform_condition_variable_t *c, mbedtls_platform_mutex_t *m) {
    platform_cond_wait(&tls_conds[tls_slot(c->dummy)], &tls_mutexes[tls_slot(m->dummy)]);
    return 0;
}

void netclient_tls_threads(void) {
    mbedtls_threading_set_alt(tls_mutex_init, tls_mutex_free, tls_mutex_lock, tls_mutex_unlock, tls_cond_init, tls_cond_free,
                              tls_cond_signal, tls_cond_broadcast, tls_cond_wait);
}
