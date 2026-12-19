// The TLS stream (ORD-392): against a local mbedTLS server, a stream checks the server's certificate
// and its name, accepts a pinned certificate whatever its name, reads and writes through TLS, sees
// the server's end, and keeps every wait within the caller's limit.
#include "../src/netclient_internal.h"

#include <test_harness.h>

// mbedTLS's headers are read with the settings it is built with (the world's list): its threads
// as tls_threads.c hands them over.
#define MBEDTLS_THREADING_C
#define MBEDTLS_THREADING_ALT
#include <mbedtls/pk.h>
#include <mbedtls/net_sockets.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#undef MBEDTLS_THREADING_C
#undef MBEDTLS_THREADING_ALT

#include <string.h>

#include <platform/core.h>

// The server's certificate (h2_test's), for localhost, self-signed, good from 2026 to 2126, and its
// key (EC P-256, PKCS #8).
static const char cert_pem[] = "-----BEGIN CERTIFICATE-----\n"
                               "MIIBljCCATugAwIBAgIUQx2dTnMl2fJKxkuz9TWGScy+lfAwCgYIKoZIzj0EAwIw\n"
                               "FDESMBAGA1UEAwwJbG9jYWxob3N0MCAXDTI2MDEwMTAwMDAwMFoYDzIxMjYwMTAx\n"
                               "MDAwMDAwWjAUMRIwEAYDVQQDDAlsb2NhbGhvc3QwWTATBgcqhkjOPQIBBggqhkjO\n"
                               "PQMBBwNCAAT9sRLeXcEA4TBBItcQvTzdIwDC1xPUOym1HCUnPNvFE+NfSTkhuZxD\n"
                               "38akKeWdTNF/70zhNvGfaPeCEXj1JPvJo2kwZzAdBgNVHQ4EFgQUXsDffnRbSZJk\n"
                               "iNDU0OZanUavlIAwHwYDVR0jBBgwFoAUXsDffnRbSZJkiNDU0OZanUavlIAwFAYD\n"
                               "VR0RBA0wC4IJbG9jYWxob3N0MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwID\n"
                               "SQAwRgIhANn2dWDMUTsRdsTW1lo2Y0Z/sCEviTFYaN1uwKRIw/jaAiEA/vJiASph\n"
                               "2B6VhoU7wAaN+fgmMt8/VeGw2yPKatM6WFY=\n"
                               "-----END CERTIFICATE-----\n";
static const char key_pem[] = "-----BEGIN PRIVATE KEY-----\n"
                              "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgKuYmZMkkz6QGR6oX\n"
                              "4G2EIZcMSqsTWTRnjnshR0ouYLehRANCAAT9sRLeXcEA4TBBItcQvTzdIwDC1xPU\n"
                              "Oym1HCUnPNvFE+NfSTkhuZxD38akKeWdTNF/70zhNvGfaPeCEXj1JPvJ\n"
                              "-----END PRIVATE KEY-----\n";
// Another self-signed certificate, for other.example: trusted, it makes the server's unknown.
static const char other_pem[] = "-----BEGIN CERTIFICATE-----\n"
                                "MIIBoTCCAUegAwIBAgIUX/DlE0jkot+rddUj3xVRZt30e0UwCgYIKoZIzj0EAwIw\n"
                                "GDEWMBQGA1UEAwwNb3RoZXIuZXhhbXBsZTAgFw0yNjAxMDEwMDAwMDBaGA8yMTI2\n"
                                "MDEwMTAwMDAwMFowGDEWMBQGA1UEAwwNb3RoZXIuZXhhbXBsZTBZMBMGByqGSM49\n"
                                "AgEGCCqGSM49AwEHA0IABLMo8CUGAL36seZbFGnfyRI/hiVoMeMYBqMd8i3BRAi3\n"
                                "p8yUGjtvqZn3mKwbvOcfnBAYcwrml8Vy6Z8pf2MSjDajbTBrMB0GA1UdDgQWBBRj\n"
                                "wtpYQCUFtGI/aU7foNuSCNdcfDAfBgNVHSMEGDAWgBRjwtpYQCUFtGI/aU7foNuS\n"
                                "CNdcfDAPBgNVHRMBAf8EBTADAQH/MBgGA1UdEQQRMA+CDW90aGVyLmV4YW1wbGUw\n"
                                "CgYIKoZIzj0EAwIDSAAwRQIhALnCl8RB1ajL82zu9Z35R2Ia7oPPjYfjqKz0O3UF\n"
                                "DnecAiAkVfV2EyJfg6BuJ5sLKt10iU+VFuE19N6PWANLLZPJOQ==\n"
                                "-----END CERTIFICATE-----\n";

// What the server does with its one connection.
enum mode : uint8_t {
    mode_echo,   // the handshake, then one line back as it came, then close_notify
    mode_quiet,  // nothing at all: no handshake
    mode_hushed, // the handshake, then nothing
};

struct server {
    enum mode mode;
    struct platform_tcp_listener listener;
    uint16_t port;
    struct platform_thread *thread;
    mbedtls_ssl_config config;
    mbedtls_x509_crt cert;
    mbedtls_pk_context key;
    struct platform_stream stream;
    bool handshook;
};

// The server's socket under mbedTLS: every wait at most ten seconds, so a test that fails never hangs.
static int server_send(void *ctx, const unsigned char *data, size_t len) {
    struct server *srv = ctx;
    size_t sent = 0;
    enum platform_stream_failure why;
    struct error err;
    if (platform_stream_write_within(srv->stream, (str){(const char *)data, len}, 10'000, &sent, &why, &err) !=
        status_ok) {
        return MBEDTLS_ERR_NET_SEND_FAILED;
    }
    return (int)len;
}

static int server_recv(void *ctx, unsigned char *data, size_t len) {
    struct server *srv = ctx;
    size_t got = 0;
    enum platform_stream_failure why;
    struct error err;
    if (platform_stream_read_within(srv->stream, data, len, 10'000, &got, &why, &err) != status_ok) {
        return MBEDTLS_ERR_NET_RECV_FAILED;
    }
    return got == 0 ? MBEDTLS_ERR_SSL_CONN_EOF : (int)got;
}

// Waits for the client to end the connection (or ten seconds).
static void server_wait_end(struct server *srv) {
    char sink[256];
    size_t got = 1;
    enum platform_stream_failure why;
    struct error err;
    while (got > 0 && platform_stream_read_within(srv->stream, sink, sizeof sink, 10'000, &got, &why, &err) == status_ok) {
    }
}

static void server_run(void *arg) {
    struct server *srv = arg;
    struct error err;
    if (platform_tcp_accept(&srv->listener, &srv->stream, &err) != status_ok) {
        return;
    }
    if (srv->mode == mode_quiet) {
        server_wait_end(srv);
        platform_stream_close(&srv->stream);
        return;
    }
    mbedtls_ssl_context ssl;
    mbedtls_ssl_init(&ssl);
    if (mbedtls_ssl_setup(&ssl, &srv->config) == 0) {
        mbedtls_ssl_set_bio(&ssl, srv, server_send, server_recv, nullptr);
        int r = 0;
        do {
            r = mbedtls_ssl_handshake(&ssl);
        } while (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE);
        srv->handshook = r == 0;
        if (r == 0 && srv->mode == mode_echo) {
            unsigned char line[256];
            size_t len = 0;
            while (len < sizeof line && (len == 0 || line[len - 1] != '\n')) {
                int n = mbedtls_ssl_read(&ssl, &line[len], sizeof line - len);
                if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE ||
                    n == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
                    continue;
                }
                if (n <= 0) {
                    break;
                }
                len += (size_t)n;
            }
            for (size_t at = 0; at < len;) {
                int w = mbedtls_ssl_write(&ssl, &line[at], len - at);
                if (w <= 0) {
                    break;
                }
                at += (size_t)w;
            }
            (void)mbedtls_ssl_close_notify(&ssl);
        }
        server_wait_end(srv);
    }
    mbedtls_ssl_free(&ssl);
    platform_stream_close(&srv->stream);
}

static void must(const char *what, int r) {
    if (r != 0) {
        fault("tls server: %s failed (%d)", what, r);
    }
}

// A server in mode with the localhost certificate; the system's roots stand in as roots.
static struct server *server_start(enum mode mode, str roots) {
    struct error err;
    if (netclient_crypto_start(&err) != status_ok) {
        fault("%s", err.text);
    }
    struct server *srv = ALLOC_ZEROED(alloc_heap(), struct server, 1);
    srv->mode = mode;
    mbedtls_x509_crt_init(&srv->cert);
    mbedtls_pk_init(&srv->key);
    mbedtls_ssl_config_init(&srv->config);
    must("mbedtls_x509_crt_parse", mbedtls_x509_crt_parse(&srv->cert, (const unsigned char *)cert_pem, sizeof cert_pem));
    must("mbedtls_pk_parse_key",
         mbedtls_pk_parse_key(&srv->key, (const unsigned char *)key_pem, sizeof key_pem, nullptr, 0));
    must("mbedtls_ssl_config_defaults", mbedtls_ssl_config_defaults(&srv->config, MBEDTLS_SSL_IS_SERVER,
                                                                    MBEDTLS_SSL_TRANSPORT_STREAM,
                                                                    MBEDTLS_SSL_PRESET_DEFAULT));
    must("mbedtls_ssl_conf_own_cert", mbedtls_ssl_conf_own_cert(&srv->config, &srv->cert, &srv->key));
    netclient_test_roots(roots);
    bool in_use = false;
    if (platform_tcp_listen(0, &srv->listener, &srv->port, &in_use, &err) != status_ok) {
        fault("tls server: listen: %s", err.text);
    }
    if (platform_thread_start(server_run, srv, 0, "tls-server", &srv->thread, &err) != status_ok) {
        fault("tls server: thread: %s", err.text);
    }
    return srv;
}

static void server_stop(struct server *srv) {
    platform_tcp_listener_stop(&srv->listener);
    platform_thread_join(srv->thread);
    platform_tcp_listener_close(&srv->listener);
    mbedtls_ssl_config_free(&srv->config);
    mbedtls_pk_free(&srv->key);
    mbedtls_x509_crt_free(&srv->cert);
    netclient_test_roots(STR(""));
    ALLOC_DROP(alloc_heap(), srv, 1);
}

static struct platform_stream dial(const struct server *srv) {
    struct platform_stream s;
    enum platform_stream_failure why;
    struct error err;
    if (platform_tcp_dial(STR("127.0.0.1"), srv->port, 10'000, 0, &s, &why, &err) != status_ok) {
        fault("dial: %s", err.text);
    }
    return s;
}

static struct netclient_tls_trust *trust_of(str extra) {
    struct netclient_tls_trust *t = nullptr;
    struct error err;
    if (netclient_tls_trust_new(extra, &t, &err) != status_ok) {
        fault("trust: %s", err.text);
    }
    return t;
}

static const str cert = {cert_pem, sizeof cert_pem - 1};
static const str other = {other_pem, sizeof other_pem - 1};

TEST(a_trusted_server_is_read_and_written_through_tls_to_its_end) {
    struct server *srv = server_start(mode_echo, cert);
    struct netclient_tls_trust *trust = trust_of(STR(""));
    struct platform_stream s = dial(srv);
    struct netclient_tls *tls = nullptr;
    enum netclient_tls_failure why = netclient_tls_io;
    struct error err = {0};
    CHECK_EQ(netclient_tls_open(s, STR("localhost"), trust, 10'000, &tls, &why, &err), status_ok);
    CHECK_EQ(netclient_tls_write(tls, STR("a1 NOOP\r\n"), 10'000, &why, &err), status_ok);
    struct buf got;
    buf_init(&got, alloc_heap());
    for (;;) {
        char chunk[64];
        size_t n = 0;
        CHECK_EQ(netclient_tls_read(tls, chunk, sizeof chunk, 10'000, &n, &why, &err), status_ok);
        if (n == 0) {
            break;
        }
        buf_put(&got, (str){chunk, n});
    }
    EXPECT_STR_EQ(buf_str(&got), STR("a1 NOOP\r\n"));
    buf_drop(&got);
    netclient_tls_free(tls);
    platform_stream_close(&s);
    server_stop(srv);
    netclient_tls_trust_free(trust);
}

TEST(a_certificate_for_another_name_is_refused) {
    struct server *srv = server_start(mode_hushed, cert);
    struct netclient_tls_trust *trust = trust_of(STR(""));
    struct platform_stream s = dial(srv);
    struct netclient_tls *tls = nullptr;
    enum netclient_tls_failure why = netclient_tls_io;
    struct error err = {0};
    CHECK_EQ(netclient_tls_open(s, STR("imap.example.org"), trust, 10'000, &tls, &why, &err), status_failed);
    EXPECT_EQ(why, netclient_tls_certificate);
    EXPECT_STR_EQ(str_from(err.text), STR("x509: certificate is not valid for imap.example.org"));
    platform_stream_close(&s);
    server_stop(srv);
    netclient_tls_trust_free(trust);
}

TEST(a_certificate_from_nobody_trusted_is_refused) {
    struct server *srv = server_start(mode_hushed, other);
    struct netclient_tls_trust *trust = trust_of(STR(""));
    struct platform_stream s = dial(srv);
    struct netclient_tls *tls = nullptr;
    enum netclient_tls_failure why = netclient_tls_io;
    struct error err = {0};
    CHECK_EQ(netclient_tls_open(s, STR("localhost"), trust, 10'000, &tls, &why, &err), status_failed);
    EXPECT_EQ(why, netclient_tls_certificate);
    EXPECT_STR_EQ(str_from(err.text), STR("x509: certificate signed by unknown authority"));
    platform_stream_close(&s);
    server_stop(srv);
    netclient_tls_trust_free(trust);
}

// The account's own certificate is accepted as the server's, whatever name it's reached by.
TEST(a_pinned_certificate_is_accepted_whatever_its_name) {
    struct server *srv = server_start(mode_echo, other);
    struct netclient_tls_trust *trust = trust_of(cert);
    struct platform_stream s = dial(srv);
    struct netclient_tls *tls = nullptr;
    enum netclient_tls_failure why = netclient_tls_io;
    struct error err = {0};
    CHECK_EQ(netclient_tls_open(s, STR("127.0.0.1"), trust, 10'000, &tls, &why, &err), status_ok);
    CHECK_EQ(netclient_tls_write(tls, STR("hi\n"), 10'000, &why, &err), status_ok);
    char chunk[16];
    size_t n = 0;
    CHECK_EQ(netclient_tls_read(tls, chunk, sizeof chunk, 10'000, &n, &why, &err), status_ok);
    str echoed = {chunk, n};
    EXPECT_STR_EQ(echoed, STR("hi\n"));
    netclient_tls_free(tls);
    platform_stream_close(&s);
    server_stop(srv);
    netclient_tls_trust_free(trust);
}

// A service of the house's own: its CA alone, TLS 1.3, the name checked.
TEST(a_trust_of_one_ca_alone_takes_its_server) {
    struct server *srv = server_start(mode_echo, other);
    struct netclient_tls_trust *trust = nullptr;
    struct error err = {0};
    CHECK_EQ(netclient_tls_trust_only(cert, &trust, &err), status_ok);
    struct platform_stream s = dial(srv);
    struct netclient_tls *tls = nullptr;
    enum netclient_tls_failure why = netclient_tls_io;
    CHECK_EQ(netclient_tls_open(s, STR("localhost"), trust, 10'000, &tls, &why, &err), status_ok);
    CHECK_EQ(netclient_tls_write(tls, STR("hi\n"), 10'000, &why, &err), status_ok);
    char chunk[16];
    size_t n = 0;
    CHECK_EQ(netclient_tls_read(tls, chunk, sizeof chunk, 10'000, &n, &why, &err), status_ok);
    EXPECT_STR_EQ(((str){chunk, n}), STR("hi\n"));
    netclient_tls_free(tls);
    platform_stream_close(&s);
    server_stop(srv);
    netclient_tls_trust_free(trust);
}

// What the OS trusts (the test's stand-in roots, which would take this server) counts for nothing.
TEST(a_trust_of_one_ca_alone_refuses_what_the_os_trusts) {
    struct server *srv = server_start(mode_hushed, cert);
    struct netclient_tls_trust *trust = nullptr;
    struct error err = {0};
    CHECK_EQ(netclient_tls_trust_only(other, &trust, &err), status_ok);
    struct platform_stream s = dial(srv);
    struct netclient_tls *tls = nullptr;
    enum netclient_tls_failure why = netclient_tls_io;
    CHECK_EQ(netclient_tls_open(s, STR("localhost"), trust, 10'000, &tls, &why, &err), status_failed);
    EXPECT_EQ(why, netclient_tls_certificate);
    EXPECT_STR_EQ(str_from(err.text), STR("x509: certificate signed by unknown authority"));
    platform_stream_close(&s);
    server_stop(srv);
    netclient_tls_trust_free(trust);
    EXPECT_EQ(netclient_tls_trust_only(STR("not a certificate"), &trust, &err), status_failed);
    EXPECT_STR_EQ(str_from(err.text), STR("no certificate in it"));
}

TEST(an_own_certificate_must_hold_a_certificate) {
    struct netclient_tls_trust *t = nullptr;
    struct error err = {0};
    EXPECT_EQ(netclient_tls_trust_new(STR("not a certificate"), &t, &err), status_failed);
    EXPECT_STR_EQ(str_from(err.text), STR("no certificate in it"));
    EXPECT_EQ(netclient_tls_trust_new(STR("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), &t, &err),
              status_failed);
    EXPECT(t == nullptr);
}

TEST(a_server_that_never_answers_the_handshake_runs_out_of_time) {
    struct server *srv = server_start(mode_quiet, cert);
    struct netclient_tls_trust *trust = trust_of(STR(""));
    struct platform_stream s = dial(srv);
    struct netclient_tls *tls = nullptr;
    enum netclient_tls_failure why = netclient_tls_io;
    struct error err = {0};
    uint64_t start = platform_timer_ms();
    CHECK_EQ(netclient_tls_open(s, STR("localhost"), trust, 300, &tls, &why, &err), status_failed);
    EXPECT_EQ(why, netclient_tls_timed_out);
    EXPECT_LT(platform_timer_ms() - start, 5'000u);
    platform_stream_close(&s);
    server_stop(srv);
    netclient_tls_trust_free(trust);
}

TEST(a_read_waits_no_longer_than_it_is_given) {
    struct server *srv = server_start(mode_hushed, cert);
    struct netclient_tls_trust *trust = trust_of(STR(""));
    struct platform_stream s = dial(srv);
    struct netclient_tls *tls = nullptr;
    enum netclient_tls_failure why = netclient_tls_io;
    struct error err = {0};
    CHECK_EQ(netclient_tls_open(s, STR("localhost"), trust, 10'000, &tls, &why, &err), status_ok);
    char chunk[16];
    size_t n = 0;
    CHECK_EQ(netclient_tls_read(tls, chunk, sizeof chunk, 200, &n, &why, &err), status_failed);
    EXPECT_EQ(why, netclient_tls_timed_out);
    netclient_tls_free(tls);
    platform_stream_close(&s);
    server_stop(srv);
    netclient_tls_trust_free(trust);
}
