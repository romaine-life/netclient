// The outside libraries' memory, from ix/base's allocator (kb c-world-memory-model): curl, with
// nghttp2 inside it (curl hands nghttp2 its own allocator), mbedTLS (src/tls_threads.c) and zlib.
// Each hook is wired to base's C library's shape (alloc_c_malloc and the rest, which keep a
// block's size in a header, since these frees take none). netclient starts curl and mbedTLS, so
// their process-wide hooks are set here, once; zlib's are a stream's own. base's test build then
// counts their allocations with the world's own and names what the world forgot to free on every
// platform, Windows included, where LeakSanitizer doesn't run.
//
// nghttp2 allocates a session's callbacks and options (nghttp2_session_callbacks_new,
// nghttp2_option_new) with the C runtime's malloc and free, which no hook reaches; they are freed
// as they are made.
#include "netclient_internal.h"

#include <stdlib.h>
#include <string.h>

// --- curl: process-wide hooks, so the process's heap ---

static void *outside_curl_malloc(size_t size) {
    return alloc_c_malloc(alloc_heap(), size, ALLOC_SITE);
}

static void outside_curl_free(void *ptr) {
    alloc_c_free(alloc_heap(), ptr, ALLOC_SITE);
}

static void *outside_curl_realloc(void *ptr, size_t size) {
    return alloc_c_realloc(alloc_heap(), ptr, size, ALLOC_SITE);
}

static void *outside_curl_calloc(size_t count, size_t size) {
    return alloc_c_calloc(alloc_heap(), count, size, ALLOC_SITE);
}

static char *outside_curl_strdup(const char *s) {
    size_t len = strlen(s);
    char *copy = alloc_c_malloc(alloc_heap(), netclient_plus(len, 1), ALLOC_SITE);
    if (copy != nullptr) {
        memcpy(copy, s, len);
        copy[len] = '\0';
    }
    return copy;
}

// --- zlib: a stream's hooks, with its allocator as zlib's opaque ---

static voidpf outside_zlib_grab(voidpf opaque, uInt items, uInt size) {
    return alloc_c_calloc(opaque, items, size, ALLOC_SITE);
}

static void outside_zlib_drop(voidpf opaque, voidpf ptr) {
    alloc_c_free(opaque, ptr, ALLOC_SITE);
}

void netclient_zlib_memory(z_stream *z, struct allocator *a) {
    z->zalloc = outside_zlib_grab;
    z->zfree = outside_zlib_drop;
    z->opaque = a;
}

// --- Starting them ---

#ifdef AMMON_TEST
// A test build gives curl's and mbedTLS's process-wide state back at exit (curl's cleanup ends
// mbedTLS's PSA crypto), so base's leak report names only what was left live. A release build
// leaves it to the process's end, as the Rust left its statics.
static void outside_end(void) {
    curl_global_cleanup();
}
#endif

void netclient_outside_start(void) {
    static struct platform_mutex lock = PLATFORM_MUTEX_INIT;
    static bool started;
    platform_mutex_lock(&lock);
    if (!started) {
        netclient_tls_start();
        if (curl_global_init_mem(CURL_GLOBAL_DEFAULT, outside_curl_malloc, outside_curl_free, outside_curl_realloc,
                                 outside_curl_strdup, outside_curl_calloc) != CURLE_OK) {
            fault("curl_global_init_mem failed");
        }
#ifdef AMMON_TEST
        // base registers its report at the first grab, and atexit runs the last registered first:
        // one grab before registering makes the cleanup run before the report.
        alloc_drop(alloc_heap(), alloc_grab(alloc_heap(), 1, 1, 1, ALLOC_SITE), 1, 1, 1, ALLOC_SITE);
        (void)atexit(outside_end); // NOLINT(cert-env32-c): a free at exit, nothing more
#endif
        started = true;
    }
    platform_mutex_unlock(&lock);
}
