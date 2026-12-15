// The pieces with no network: Go's durations, the backoff, the retry and give-up lines, a stall's
// words, and the cancels (the Rust godur.rs, cancel.rs, body.rs and tests.rs unit tests); and the
// outside libraries' memory from base.
#include "../src/netclient_internal.h"

#include <test_harness.h>
#include <zlib_world.h>

// mbedTLS's header read as it is built (the world's list): its calloc and free set at run time.
#define MBEDTLS_PLATFORM_MEMORY
#include <mbedtls/platform.h>
#undef MBEDTLS_PLATFORM_MEMORY

#include <stdio.h>

static void dur(uint64_t ns, const char *want) {
    struct buf b;
    buf_init(&b, alloc_heap());
    netclient_godur(&b, ns);
    EXPECT_STR_EQ(buf_str(&b), str_from(want));
    buf_drop(&b);
}

TEST(durations_read_as_go_writes_them) {
    dur(0, "0s");
    dur(7, "7ns");
    dur(1'500, "1.5\xc2\xb5s");
    dur(500'000'000, "500ms");
    dur(1'250'000, "1.25ms");
    dur(1'000'000'000, "1s");
    dur(1'500'000'000, "1.5s");
    dur(60'000'000'000, "1m0s");
    dur(150'000'000'000, "2m30s");
    dur(600'000'000'000, "10m0s");
    dur(3'600'000'000'000, "1h0m0s");
    dur(3'723'400'000'000, "1h2m3.4s");
}

TEST(round_takes_tenths_then_seconds) {
    EXPECT_EQ(netclient_godur_round(1'049'000'000), 1'000'000'000);
    EXPECT_EQ(netclient_godur_round(1'050'000'000), 1'100'000'000);
    EXPECT_EQ(netclient_godur_round(9'960'000'000), 10'000'000'000);
    EXPECT_EQ(netclient_godur_round(10'499'000'000), 10'000'000'000);
    EXPECT_EQ(netclient_godur_round(10'500'000'000), 11'000'000'000);
}

static uint64_t backoff_clock;

static uint64_t backoff_now(void *ctx) {
    (void)ctx;
    return backoff_clock;
}

static uint64_t backoff_same(void *ctx, uint64_t pause_ms) {
    (void)ctx;
    return pause_ms;
}

TEST(backoff_doubles_to_its_cap_and_gives_up) {
    backoff_clock = 1'000'000;
    struct netclient_backoff b = {
        .give_up_ms = 10'000, .first_pause_ms = 1'000, .max_pause_ms = 4'000, .now = backoff_now, .jitter = backoff_same};
    uint64_t pauses[8];
    size_t n = 0;
    for (;;) {
        struct netclient_next next = netclient_backoff_next(&b);
        if (!next.ok) {
            EXPECT_EQ(next.tried_ms, 10'000);
            break;
        }
        CHECK_LT(n, 8);
        pauses[n++] = next.pause_ms / 1'000;
        backoff_clock += next.pause_ms;
    }
    CHECK_EQ(n, 4);
    EXPECT_EQ(pauses[0], 1);
    EXPECT_EQ(pauses[1], 2);
    EXPECT_EQ(pauses[2], 4);
    EXPECT_EQ(pauses[3], 3);
    netclient_backoff_progress(&b);
    EXPECT_EQ(netclient_backoff_next(&b).pause_ms, 1'000);
}

TEST(retry_line_is_gos) {
    struct buf b;
    buf_init(&b, alloc_heap());
    netclient_retry_line(&b, STR("h:1"), STR("EOF"), 3, 1'549);
    EXPECT_STR_EQ(buf_str(&b), STR("slow link to h:1: EOF, retrying (3) in 1.5s"));
    buf_drop(&b);
}

TEST(duration_in_a_stall_is_gos) {
    struct netclient_error e;
    netclient_set_stall(&e, STR("h:1"), 60'000);
    EXPECT_STR_EQ(netclient_error_text(&e), STR("no data from h:1 for 1m0s"));
    EXPECT_EQ(e.fault, netclient_fault_stall);
    EXPECT(e.transient);
}

TEST(a_give_up_made_outside_reads_as_netclients) {
    struct netclient_error g;
    netclient_gave_up(&g, STR("NelsonNAS"), 601'400, STR("the network name is no longer available"));
    EXPECT_STR_EQ(netclient_error_text(&g), STR("gave up on NelsonNAS after 10m1s of retrying a slow or failing link: the "
                                                "network name is no longer available"));
    EXPECT_STR_EQ(netclient_error_last(&g), STR("the network name is no longer available"));
    EXPECT_EQ(g.fault, netclient_fault_gave_up);
}

TEST(a_call_error_reads_as_gos_url_error) {
    struct netclient_error e;
    netclient_fault(&e, netclient_fault_eof, "EOF");
    netclient_fault_call(&e, STR("Get"), STR("https://h/p?q=\"x\""));
    EXPECT_STR_EQ(netclient_error_text(&e), STR("Get \"https://h/p?q=\\\"x\\\"\": EOF"));
    EXPECT_STR_EQ(netclient_error_detail(&e), STR("EOF"));
}

TEST(a_short_error_is_one_line_of_at_most_160_bytes) {
    struct netclient_error e;
    netclient_fault(&e, netclient_fault_other, "a\n  b\tc %0200d", 0);
    struct buf b;
    buf_init(&b, alloc_heap());
    netclient_fault_short(&b, &e);
    EXPECT_EQ(b.len, 160);
    EXPECT(str_starts_with(buf_str(&b), STR("a b c 000")));
    EXPECT(str_ends_with(buf_str(&b), STR("...")));
    buf_drop(&b);
}

TEST(content_range_start) {
    EXPECT(netclient_content_range_starts_at(STR("bytes 40-99/100"), 40));
    EXPECT(!netclient_content_range_starts_at(STR("bytes 41-99/100"), 40));
    EXPECT(!netclient_content_range_starts_at(STR("40-99/100"), 40));
    EXPECT(!netclient_content_range_starts_at(STR("bytes x-99/100"), 40));
}

// zlib's own message for what it read, as the body unpacks it.
static const char *inflate_says(const char *bytes, size_t n) {
    static char msg[64];
    z_stream z = {0};
    zlib_world_memory(&z, alloc_heap());
    if (inflateInit2(&z, 16 + MAX_WBITS) != Z_OK) {
        return "inflateInit2 failed";
    }
    char out[64];
    z.next_in = (Bytef *)bytes;
    z.avail_in = (uInt)n;
    z.next_out = (Bytef *)out;
    z.avail_out = sizeof out;
    int r = inflate(&z, Z_NO_FLUSH);
    snprintf(msg, sizeof msg, "%s", r == Z_DATA_ERROR && z.msg != nullptr ? z.msg : "no data error");
    inflateEnd(&z);
    return msg;
}

TEST(gzip_errors_read_as_go_words_them) {
    // Not gzip at all: a bad header.
    EXPECT_CSTR_EQ(netclient_gzip_words(inflate_says("not gzip", 8)), "gzip: invalid header");
    // A gzip header, then a block of a type deflate doesn't have.
    const char bad_block[] = {0x1f, (char)0x8b, 8, 0, 0, 0, 0, 0, 0, (char)0xff, 0x07};
    EXPECT_CSTR_EQ(netclient_gzip_words(inflate_says(bad_block, sizeof bad_block)), "flate: corrupt input");
}

// --- Cancels.

TEST(a_cancel_ends_it_and_its_children_with_gos_words) {
    struct netclient_cancel *parent = netclient_cancel_new();
    struct netclient_cancel *child = netclient_cancel_child(parent);
    struct netclient_cancel *grandchild = netclient_cancel_child_with_timeout(child, 3'600'000);
    EXPECT_EQ(netclient_cancel_ended(grandchild), netclient_ended_not);
    netclient_cancel_cancel(parent);
    EXPECT_EQ(netclient_cancel_ended(child), netclient_ended_canceled);
    EXPECT_EQ(netclient_cancel_ended(grandchild), netclient_ended_canceled);
    EXPECT_STR_EQ(netclient_ended_text(netclient_cancel_wait(grandchild)), STR("context canceled"));
    // A child of an ended one starts ended.
    struct netclient_cancel *late = netclient_cancel_child(parent);
    EXPECT_EQ(netclient_cancel_ended(late), netclient_ended_canceled);
    netclient_cancel_unref(late);
    netclient_cancel_unref(grandchild);
    netclient_cancel_unref(child);
    netclient_cancel_unref(parent);
}

TEST(a_child_ending_leaves_its_parent) {
    struct netclient_cancel *parent = netclient_cancel_new();
    struct netclient_cancel *child = netclient_cancel_child(parent);
    netclient_cancel_cancel(child);
    EXPECT_EQ(netclient_cancel_ended(parent), netclient_ended_not);
    netclient_cancel_unref(child);
    netclient_cancel_unref(parent);
}

TEST(a_deadline_ends_it_as_a_timeout) {
    struct netclient_cancel *c = netclient_cancel_with_timeout(50);
    enum netclient_ended why = netclient_cancel_wait(c);
    EXPECT_EQ(why, netclient_ended_deadline);
    EXPECT_STR_EQ(netclient_ended_text(why), STR("context deadline exceeded"));
    netclient_cancel_unref(c);
}

struct sleeper {
    struct netclient_cancel *c;
    enum netclient_ended why;
};

static void sleep_long(void *arg) {
    struct sleeper *s = arg;
    s->why = netclient_cancel_sleep(s->c, 3'600'000);
}

TEST(sleep_ends_early_when_cancelled) {
    struct netclient_cancel *c = netclient_cancel_new();
    EXPECT_EQ(netclient_cancel_sleep(c, 1), netclient_ended_not);
    struct sleeper slept = {.c = c, .why = netclient_ended_not};
    struct platform_thread *t = nullptr;
    struct error err;
    CHECK(platform_thread_start(sleep_long, &slept, 0, "sleeper", &t, &err) == status_ok);
    netclient_pause_ms(20);
    netclient_cancel_cancel(c);
    platform_thread_join(t);
    EXPECT_EQ(slept.why, netclient_ended_canceled);
    netclient_cancel_unref(c);
}

#ifdef _WIN32
// The trusted roots come from the machine's ROOT store opened read-only, which a service's virtual
// account may read (ORD-1171: NT SERVICE\source was refused the user's store, opened for writing).
TEST(windows_roots_open_the_machine_store_read_only) {
    struct curl_blob blob = {};
    const char *path = nullptr;
    struct error err;
    CHECK(netclient_os_roots(&blob, &path, &err));
    EXPECT(path == nullptr);
    EXPECT(blob.len > 0);
    struct netclient_os_roots_how how;
    netclient_os_roots_opened(&how);
    EXPECT(how.machine_store);
    EXPECT(!how.writable);
    EXPECT(how.machine_roots > 0);
}
#endif

// curl's, mbedTLS's and zlib's memory comes from base's heap (src/outside_memory.c), so base's
// test build counts it and its leak report names what the world forgot to free.
TEST(outside_libraries_allocate_from_base) {
    netclient_outside_start();
    size_t before = alloc_live();
    CURL *easy = curl_easy_init();
    CHECK(easy != nullptr);
    EXPECT(alloc_live() > before);
    curl_easy_cleanup(easy);
    EXPECT_EQ(alloc_live(), before);

    void *tls = mbedtls_calloc(3, 40);
    CHECK(tls != nullptr);
    EXPECT_EQ(alloc_live(), before + 1);
    mbedtls_free(tls);
    EXPECT_EQ(alloc_live(), before);

    z_stream z = {0};
    zlib_world_memory(&z, alloc_heap());
    CHECK(inflateInit2(&z, 16 + MAX_WBITS) == Z_OK);
    EXPECT(alloc_live() > before);
    inflateEnd(&z);
    EXPECT_EQ(alloc_live(), before);
}
