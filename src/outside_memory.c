// house: pointer-arithmetic
// The outside libraries' memory, from ix/base's allocator (kb c-world-memory-model): curl, with
// nghttp2 inside it (curl hands nghttp2 its own allocator), mbedTLS (src/tls_threads.c) and zlib.
// They are wired once, here, where netclient starts them, so base's test build counts their
// allocations with the world's own and names what the world forgot to free on every platform,
// Windows included, where LeakSanitizer doesn't run.
//
// Their frees take no size, and base's drop names the size it grabbed, so each allocation carries
// a header in front of it holding its size. The header is as wide as max_align_t's alignment, so
// what follows it is aligned as malloc's is (stepping over the header is this file's pointer
// arithmetic). Running out of memory ends the process, as base's
// grab does everywhere. A size that overflows is refused with nullptr, which each library handles.
//
// nghttp2 allocates a session's callbacks and options (nghttp2_session_callbacks_new,
// nghttp2_option_new) with the C runtime's malloc and free, which no hook reaches; they are freed
// as they are made.
#include "netclient_internal.h"

#include <stdckdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

static constexpr size_t outside_header = alignof(max_align_t);

void *netclient_outside_grab(struct allocator *a, size_t size, bool zeroed, struct alloc_site site) {
    size_t whole = 0;
    if (ckd_add(&whole, size, outside_header)) {
        return nullptr;
    }
    unsigned char *p = zeroed ? alloc_grab_zeroed(a, whole, 1, outside_header, site)
                              : alloc_grab(a, whole, 1, outside_header, site);
    memcpy(p, &size, sizeof size);
    return p + outside_header;
}

// Where the allocation holding ptr begins, and the size its header holds.
static unsigned char *outside_whole(void *ptr, size_t *size) {
    unsigned char *p = (unsigned char *)ptr - outside_header;
    memcpy(size, p, sizeof *size);
    return p;
}

void *netclient_outside_resize(struct allocator *a, void *ptr, size_t size, struct alloc_site site) {
    if (ptr == nullptr) {
        return netclient_outside_grab(a, size, false, site);
    }
    size_t whole = 0;
    if (ckd_add(&whole, size, outside_header)) {
        return nullptr;
    }
    size_t old = 0;
    unsigned char *p = outside_whole(ptr, &old);
    p = alloc_resize(a, p, netclient_plus(old, outside_header), whole, 1, outside_header, site);
    memcpy(p, &size, sizeof size);
    return p + outside_header;
}

void netclient_outside_drop(struct allocator *a, void *ptr, struct alloc_site site) {
    if (ptr == nullptr) {
        return;
    }
    size_t size = 0;
    unsigned char *p = outside_whole(ptr, &size);
    alloc_drop(a, p, netclient_plus(size, outside_header), 1, outside_header, site);
}

void *netclient_outside_grab_n(struct allocator *a, size_t count, size_t size, struct alloc_site site) {
    size_t n = 0;
    return ckd_mul(&n, count, size) ? nullptr : netclient_outside_grab(a, n, true, site);
}

// --- curl: process-wide hooks, so the process's heap ---

static void *outside_curl_malloc(size_t size) {
    return netclient_outside_grab(alloc_heap(), size, false, ALLOC_SITE);
}

static void outside_curl_free(void *ptr) {
    netclient_outside_drop(alloc_heap(), ptr, ALLOC_SITE);
}

static void *outside_curl_realloc(void *ptr, size_t size) {
    return netclient_outside_resize(alloc_heap(), ptr, size, ALLOC_SITE);
}

static void *outside_curl_calloc(size_t count, size_t size) {
    return netclient_outside_grab_n(alloc_heap(), count, size, ALLOC_SITE);
}

static char *outside_curl_strdup(const char *s) {
    size_t len = strlen(s);
    char *copy = netclient_outside_grab(alloc_heap(), netclient_plus(len, 1), false, ALLOC_SITE);
    if (copy != nullptr) {
        memcpy(copy, s, len);
        copy[len] = '\0';
    }
    return copy;
}

// --- zlib: a stream's hooks, with its allocator as zlib's opaque ---

static voidpf outside_zlib_grab(voidpf opaque, uInt items, uInt size) {
    return netclient_outside_grab_n(opaque, items, size, ALLOC_SITE);
}

static void outside_zlib_drop(voidpf opaque, voidpf ptr) {
    netclient_outside_drop(opaque, ptr, ALLOC_SITE);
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
