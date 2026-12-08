// mbedTLS's memory, from ix/base's allocator (as src/outside_memory.c says), and its mutexes and
// condition variables, as ix/platform's (kb c-world-concurrency: threads,
// mutexes and condition variables are platform's). mbedTLS 4's PSA crypto keeps global state, so
// it is built with MBEDTLS_THREADING_C and MBEDTLS_THREADING_ALT (the world's list), on the
// placeholder types of mbedTLS's own tests/include/alt-dummy/threading_alt.h: an int each. That int
// names a slot in the tables here, one platform mutex or condition variable a slot; a slot is free
// again once mbedTLS frees what it held. mbedTLS keeps a handful (its globals, and one a random
// generator), so the tables are small and fixed.
//
// Also what curl's TLS tells: the protocol a connection's ALPN chose, which sets Go's User-Agent,
// and a refused certificate's flags in Go's words.
#include "netclient_internal.h"

// mbedTLS's headers are read with the settings it is built with (the world's list): its threads
// as tls_threads.c hands them over, and its memory set at run time (MBEDTLS_PLATFORM_MEMORY).
#define MBEDTLS_THREADING_C
#define MBEDTLS_THREADING_ALT
#define MBEDTLS_PLATFORM_MEMORY
#include <mbedtls/platform.h>
#include <mbedtls/ssl.h>
#include <mbedtls/threading.h>
#include <mbedtls/x509.h>
#include <psa/crypto.h>
#undef MBEDTLS_THREADING_C
#undef MBEDTLS_THREADING_ALT
#undef MBEDTLS_PLATFORM_MEMORY

#include <string.h>

static constexpr size_t tls_slots = 256;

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

// mbedTLS's calloc and free, from the process's heap in base's C library's shape.
static void *tls_calloc(size_t count, size_t size) {
    return alloc_c_calloc(alloc_heap(), count, size, ALLOC_SITE);
}

static void tls_free(void *ptr) {
    alloc_c_free(alloc_heap(), ptr, ALLOC_SITE);
}

void netclient_tls_start(void) {
    (void)mbedtls_platform_set_calloc_free(tls_calloc, tls_free);
    mbedtls_threading_set_alt(tls_mutex_init, tls_mutex_free, tls_mutex_lock, tls_mutex_unlock, tls_cond_init, tls_cond_free,
                              tls_cond_signal, tls_cond_broadcast, tls_cond_wait);
}

enum status netclient_crypto_start(struct error *err) {
    // The hooks first, once (with curl's global state, as before a first client), then PSA's
    // crypto, which mbedTLS makes once however many threads ask.
    netclient_outside_start();
    psa_status_t ready = psa_crypto_init();
    if (ready != PSA_SUCCESS) {
        error_set(err, "mbedTLS's crypto didn't start: psa_crypto_init said %d", (int)ready);
        return status_failed;
    }
    return status_ok;
}

// --- What the handshake chose and refused ---

// The request goes out on a connection: from here some of it may reach the server. Go's
// User-Agent follows the protocol the connection's ALPN chose.
int netclient_tls_prerequest(void *clientp, char *conn_primary_ip, char *conn_local_ip, int conn_primary_port,
                             int conn_local_port) {
    (void)conn_primary_ip;
    (void)conn_local_ip;
    (void)conn_primary_port;
    (void)conn_local_port;
    struct netclient_transfer *t = clientp;
    t->sent = true;
    struct curl_tlssessioninfo *tls = nullptr;
    t->h2 = false;
    if (curl_easy_getinfo(t->easy, CURLINFO_TLS_SSL_PTR, &tls) == CURLE_OK && tls != nullptr &&
        tls->backend == CURLSSLBACKEND_MBEDTLS && tls->internals != nullptr) {
        const char *alpn = mbedtls_ssl_get_alpn_protocol(tls->internals);
        t->h2 = alpn != nullptr && strcmp(alpn, "h2") == 0;
    }
    if (!t->agent_set) {
        (void)curl_easy_setopt(t->easy, CURLOPT_USERAGENT, t->h2 ? "Go-http-client/2.0" : "Go-http-client/1.1");
    }
    return CURL_PREREQFUNC_OK;
}

// The certificate's refusal in Go's words, from mbedTLS's verify flags.
void netclient_tls_verify_words(struct buf *out, long flags, str host) {
    if ((flags & MBEDTLS_X509_BADCERT_NOT_TRUSTED) != 0) {
        buf_put(out, STR("x509: certificate signed by unknown authority"));
    } else if ((flags & (MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCERT_FUTURE)) != 0) {
        // Windows' verifier gives Go no detail, so its text ends at the colon.
#ifdef _WIN32
        buf_put(out, STR("x509: certificate has expired or is not yet valid: "));
#else
        buf_put(out, STR("x509: certificate has expired or is not yet valid"));
#endif
    } else if ((flags & MBEDTLS_X509_BADCERT_CN_MISMATCH) != 0) {
        buf_format(out, "x509: certificate is not valid for %.*s", NETCLIENT_S(host));
    } else {
        buf_format(out, "x509: certificate refused (mbedTLS flags 0x%lx)", flags);
    }
}
