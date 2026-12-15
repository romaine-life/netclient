// The server's end of a TLS stream: the one client named by the one CA is let in and talked with, and
// every other (no certificate, or one that is out of date, early, from another CA, for another name or
// for another use) ends in the handshake, as do bytes that aren't TLS, TLS 1.2 and a client that says
// nothing. The client is netclient's own stream, with a certificate to show.
#define MBEDTLS_THREADING_C
#define MBEDTLS_THREADING_ALT
#include "../src/tls_internal.h"
#undef MBEDTLS_THREADING_C
#undef MBEDTLS_THREADING_ALT
#include "client_certs.h"

#include <test_harness.h>

#include <string.h>

#include <platform/core.h>

enum : uint64_t { WAIT_MS = 10'000 };

// A server's key and certificate, made once for the test.
struct ends {
    struct buf cert, key;
    struct netclient_tls_server *server;
    struct platform_tcp_listener listener;
    uint16_t port;
};

static void ends_open(struct ends *e) {
    struct error err = {0};
    buf_init(&e->cert, alloc_heap());
    buf_init(&e->key, alloc_heap());
    CHECK_EQ(netclient_tls_identity_new(STR("source.ix.internal"), &e->cert, &e->key, &err), status_ok);
    const struct netclient_tls_server_options o = {.cert_pem = buf_str(&e->cert),
                                                   .key_pem = buf_str(&e->key),
                                                   .client_ca_pem = str_from(test_cert_ca),
                                                   .client_name = STR("front-door")};
    CHECK_EQ(netclient_tls_server_new(&o, &e->server, &err), status_ok);
    bool in_use = false;
    CHECK_EQ(platform_tcp_listen(0, &e->listener, &e->port, &in_use, &err), status_ok);
}

static void ends_close(struct ends *e) {
    platform_tcp_listener_close(&e->listener);
    netclient_tls_server_free(e->server);
    buf_drop(&e->key);
    buf_drop(&e->cert);
}

// The server's one client: let in or not, and then a line answered with itself.
struct one {
    struct ends *ends;
    uint64_t ms;
    bool let_in;
    enum netclient_tls_failure why;
    struct error err;
    struct platform_thread *thread;
};

static void one_run(void *arg) {
    struct one *o = arg;
    struct platform_stream stream;
    struct netclient_tls *tls = nullptr;
    if (platform_tcp_accept(&o->ends->listener, &stream, &o->err) != status_ok) {
        return;
    }
    if (netclient_tls_accept(stream, o->ends->server, &tls, &o->err) == status_ok) {
        o->let_in = netclient_tls_let_in(tls, o->ms, &o->why, &o->err) == status_ok;
        char line[64];
        size_t got = 0;
        enum netclient_tls_failure why;
        struct error err;
        if (o->let_in && netclient_tls_read(tls, line, sizeof line, WAIT_MS, &got, &why, &err) == status_ok &&
            netclient_tls_write(tls, (str){line, got}, WAIT_MS, &why, &err) == status_ok) {
            netclient_tls_end(tls, WAIT_MS);
        }
        netclient_tls_free(tls);
    }
    platform_stream_shutdown(stream);
    platform_stream_close(&stream);
}

static void one_start(struct one *o, struct ends *e) {
    *o = (struct one){.ends = e, .ms = WAIT_MS};
    struct error err = {0};
    CHECK_EQ(platform_thread_start(one_run, o, 0, "tls-server", &o->thread, &err), status_ok);
}

static struct platform_stream dial(const struct ends *e) {
    struct platform_stream s;
    struct error err = {0};
    if (platform_tcp_connect(e->port, &s, &err) != status_ok) {
        fault("dial: %s", err.text);
    }
    return s;
}

// What a client showing cert and key (nullptr: none) is answered to a line, into got: nothing when it
// isn't let in.
static void ask(const struct ends *e, const char *cert, const char *key, struct buf *got) {
    struct error err = {0};
    enum netclient_tls_failure why;
    struct netclient_tls_trust *trust = nullptr;
    netclient_test_roots(buf_str(&e->cert));
    CHECK_EQ(netclient_tls_trust_new(STR(""), &trust, &err), status_ok);
    netclient_test_roots(STR(""));
    if (cert != nullptr) {
        CHECK_EQ(netclient_tls_trust_identity(trust, str_from(cert), str_from(key), &err), status_ok);
    }
    struct platform_stream s = dial(e);
    struct netclient_tls *tls = nullptr;
    // The server's own certificate holds for the name it was made for. In TLS 1.3 a client is through
    // its handshake before the server has looked at its certificate, unless the server's end of the
    // connection overtakes it.
    bool open = netclient_tls_open(s, STR("source.ix.internal"), trust, WAIT_MS, &tls, &why, &err) == status_ok;
    EXPECT(open || why != netclient_tls_certificate);
    if (open && netclient_tls_write(tls, STR("hello"), WAIT_MS, &why, &err) == status_ok) {
        char chunk[64];
        size_t n = 0;
        while (netclient_tls_read(tls, chunk, sizeof chunk, WAIT_MS, &n, &why, &err) == status_ok && n > 0) {
            buf_put(got, (str){chunk, n});
        }
    }
    netclient_tls_free(tls);
    platform_stream_close(&s);
    netclient_tls_trust_free(trust);
}

TEST(the_one_client_named_is_let_in_and_answered) {
    struct ends e;
    ends_open(&e);
    struct one o;
    one_start(&o, &e);
    struct buf got;
    buf_init(&got, alloc_heap());
    ask(&e, test_cert_good, test_key_good, &got);
    platform_thread_join(o.thread);
    EXPECT(o.let_in);
    EXPECT_STR_EQ(buf_str(&got), STR("hello"));
    buf_drop(&got);
    ends_close(&e);
}

TEST(every_other_client_ends_in_the_handshake_with_nothing_answered) {
    static const struct {
        const char *cert, *key, *says;
    } others[] = {
        {nullptr, nullptr, "it showed no certificate"},
        {test_cert_expired, test_key_expired, "its certificate has expired"},
        {test_cert_early, test_key_early, "its certificate isn't valid yet"},
        {test_cert_stranger, test_key_stranger, "its certificate isn't from the CA trusted here"},
        {test_cert_self, test_key_self, "its certificate isn't from the CA trusted here"},
        {test_cert_below, test_key_below, "its certificate isn't from the CA trusted here"},
        {test_cert_name, test_key_name, "its certificate doesn't name front-door"},
        {test_cert_unnamed, test_key_unnamed, "its certificate doesn't name front-door"},
        {test_cert_uri, test_key_uri, "its certificate doesn't name front-door"},
        {test_cert_server_use, test_key_server_use, "its certificate isn't for a client"},
        {test_cert_any_use, test_key_any_use, "its certificate isn't for a client"},
    };
    struct ends e;
    ends_open(&e);
    for (size_t i = 0; i < sizeof others / sizeof others[0]; i++) {
        struct one o;
        one_start(&o, &e);
        struct buf got;
        buf_init(&got, alloc_heap());
        ask(&e, others[i].cert, others[i].key, &got);
        platform_thread_join(o.thread);
        EXPECT(!o.let_in);
        EXPECT_EQ(o.why, netclient_tls_certificate);
        EXPECT_STR_EQ(str_from(o.err.text), str_from(others[i].says));
        EXPECT_EQ(got.len, 0u);
        buf_drop(&got);
    }
    ends_close(&e);
}

// Sends bytes as they are and reads what comes until the end.
static void send_raw(const struct ends *e, str bytes, struct buf *got) {
    struct platform_stream s = dial(e);
    struct error err = {0};
    enum platform_stream_failure why;
    size_t n = 0;
    (void)platform_stream_write_within(s, bytes, WAIT_MS, &n, &why, &err);
    char chunk[256];
    while (platform_stream_read_within(s, chunk, sizeof chunk, WAIT_MS, &n, &why, &err) == status_ok && n > 0) {
        buf_put(got, (str){chunk, n});
    }
    platform_stream_close(&s);
}

TEST(bytes_that_are_not_tls_end_the_connection) {
    static const char hello_12[] = // a ClientHello for TLS 1.2 alone, one suite, no extensions
        "\x16\x03\x01\x00\x2d\x01\x00\x00\x29\x03\x03"
        "01234567890123456789012345678901"
        "\x00\x00\x02\xc0\x2b\x01\x00";
    char noise[4096];
    uint32_t x = 2463534242U;
    for (size_t i = 0; i < sizeof noise; i++) {
        x ^= x << 13;
        x ^= x >> 17;
        x ^= x << 5;
        noise[i] = (char)(x & 0x7fU);
    }
    const str sent[] = {
        STR("GET / HTTP/1.1\r\nHost: x\r\n\r\n"),
        {hello_12, sizeof hello_12 - 1},
        {noise, sizeof noise},
        {"\x16\x03\x01\xff\xff", 5},                // a record longer than any
        {"\x16\x03\x01\x00\x04\x01\xff\xff\xff", 9}, // a message longer than its record
        {"\x17\x03\x03\x00\x01x", 6},               // a client's data before any handshake
        {"\x15\x03\x03\x00\x02\x02\x28", 7},        // an alert
    };
    struct ends e;
    ends_open(&e);
    for (size_t i = 0; i < sizeof sent / sizeof sent[0]; i++) {
        struct one o;
        one_start(&o, &e);
        o.ms = WAIT_MS;
        struct buf got;
        buf_init(&got, alloc_heap());
        // A message still to come would be waited for: the client's end tells the server it isn't.
        struct platform_stream s = dial(&e);
        platform_stream_shutdown(s);
        platform_stream_close(&s);
        platform_thread_join(o.thread);
        EXPECT(!o.let_in);
        one_start(&o, &e);
        o.ms = 500;
        send_raw(&e, sent[i], &got);
        platform_thread_join(o.thread);
        EXPECT(!o.let_in);
        EXPECT(o.err.text[0] != '\0');
        // At most a TLS alert (7 bytes a record), never anything of ours.
        EXPECT(got.len <= 14);
        EXPECT(got.len == 0 || got.ptr[0] == 0x15);
        buf_drop(&got);
    }
    ends_close(&e);
}

// A quiet client is waited for a little at a time, and let in when it speaks at last.
TEST(a_wait_that_runs_out_may_be_waited_again) {
    struct ends e;
    ends_open(&e);
    struct platform_stream client = dial(&e);
    struct platform_stream served;
    struct error err = {0};
    CHECK_EQ(platform_tcp_accept(&e.listener, &served, &err), status_ok);
    struct netclient_tls *tls = nullptr;
    CHECK_EQ(netclient_tls_accept(served, e.server, &tls, &err), status_ok);
    enum netclient_tls_failure why = netclient_tls_io;
    for (int i = 0; i < 3; i++) {
        CHECK_EQ(netclient_tls_let_in(tls, 20, &why, &err), status_failed);
        EXPECT_EQ(why, netclient_tls_timed_out);
    }
    size_t n = 0;
    enum platform_stream_failure sent;
    CHECK_EQ(platform_stream_write_within(client, STR("\x16\x03"), WAIT_MS, &n, &sent, &err), status_ok);
    CHECK_EQ(netclient_tls_let_in(tls, 50, &why, &err), status_failed);
    EXPECT_EQ(why, netclient_tls_timed_out); // two bytes of a record: still waiting
    CHECK_EQ(platform_stream_write_within(client, STR("\x01\xff\xff"), WAIT_MS, &n, &sent, &err), status_ok);
    CHECK_EQ(netclient_tls_let_in(tls, WAIT_MS, &why, &err), status_failed);
    EXPECT_EQ(why, netclient_tls_handshake);
    CHECK_EQ(netclient_tls_let_in(tls, WAIT_MS, &why, &err), status_failed); // and it stays failed
    EXPECT_EQ(why, netclient_tls_handshake);
    netclient_tls_free(tls);
    platform_stream_close(&served);
    platform_stream_close(&client);
    ends_close(&e);
}

TEST(a_server_needs_its_key_one_ca_and_a_client_named) {
    struct buf cert, key, other, two;
    struct error err = {0};
    struct buf *all[] = {&cert, &key, &other, &two};
    for (size_t i = 0; i < 4; i++) {
        buf_init(all[i], alloc_heap());
    }
    struct buf spare;
    buf_init(&spare, alloc_heap());
    CHECK_EQ(netclient_tls_identity_new(STR("a.example"), &cert, &key, &err), status_ok);
    CHECK_EQ(netclient_tls_identity_new(STR("a.example"), &spare, &other, &err), status_ok);
    buf_put(&two, str_from(test_cert_ca));
    buf_put(&two, str_from(test_cert_stranger));
    const struct netclient_tls_server_options good = {.cert_pem = buf_str(&cert),
                                                      .key_pem = buf_str(&key),
                                                      .client_ca_pem = str_from(test_cert_ca),
                                                      .client_name = STR("front-door")};
    struct netclient_tls_server_options bad[6] = {good, good, good, good, good, good};
    bad[0].client_name = STR("");
    bad[1].client_ca_pem = STR("");
    bad[2].client_ca_pem = buf_str(&two);
    bad[3].client_ca_pem = str_from(test_cert_good); // a client, not a CA
    bad[4].key_pem = buf_str(&other);                // another certificate's
    bad[5].cert_pem = STR("no certificate");
    struct netclient_tls_server *v = nullptr;
    for (size_t i = 0; i < 6; i++) {
        EXPECT_EQ(netclient_tls_server_new(&bad[i], &v, &err), status_failed);
        EXPECT(v == nullptr);
    }
    CHECK_EQ(netclient_tls_server_new(&good, &v, &err), status_ok);
    netclient_tls_server_free(v);
    EXPECT_EQ(netclient_tls_identity_new(STR(""), &spare, &spare, &err), status_failed);
    EXPECT_EQ(netclient_tls_identity_new(STR("a,O=b"), &spare, &spare, &err), status_failed);
    buf_drop(&spare);
    for (size_t i = 0; i < 4; i++) {
        buf_drop(all[i]);
    }
}
