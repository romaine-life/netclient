// The TLS stream (ORD-392), against a local mbedTLS server: a certificate for another name is refused.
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

#include <stdatomic.h>
#include <stdio.h>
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

// What the server does with its one connection.
enum mode : uint8_t {
    mode_echo,   // the handshake, then one line back as it came, then close_notify
    mode_quiet,  // nothing at all: no handshake
    mode_hushed, // the handshake, then nothing
    mode_reset,  // the handshake and the client's first byte, two records in one, then closed over what else it sent
    mode_answer, // the handshake, then an HTTP request read to its blank line and answered 403, then close_notify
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
    struct buf held; // reset's: what it sends in one, while it is gathered
    bool holds;
    atomic_bool sent, close;
};

// The server's socket under mbedTLS: every wait at most ten seconds, so a test that fails never hangs.
static int server_send(void *ctx, const unsigned char *data, size_t len) {
    struct server *srv = ctx;
    if (srv->holds) {
        buf_put(&srv->held, (str){(const char *)data, len});
        return (int)len;
    }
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

// Whether what came is whole: echo's line to its end, answer's request to its blank line.
static bool server_heard(enum mode mode, const unsigned char *line, size_t len) {
    if (mode == mode_echo) {
        return len > 0 && line[len - 1] == '\n';
    }
    return len >= 4 && memcmp(&line[len - 4], "\r\n\r\n", 4) == 0;
}

static bool set_within(const atomic_bool *flag) {
    for (int i = 0; i < 2000 && !atomic_load(flag); i++) {
        platform_retry_pause_ms(5);
    }
    return atomic_load(flag);
}

// Says two things in one piece and closes with the client's bytes unread, so that the connection is reset.
static void server_reset(struct server *srv, mbedtls_ssl_context *ssl) {
    unsigned char first[1];
    int n = 0;
    do {
        n = mbedtls_ssl_read(ssl, first, sizeof first);
    } while (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE);
    buf_init(&srv->held, alloc_heap());
    srv->holds = true;
    (void)mbedtls_ssl_write(ssl, (const unsigned char *)"one", 3);
    (void)mbedtls_ssl_write(ssl, (const unsigned char *)"two", 3);
    srv->holds = false;
    str both = buf_str(&srv->held);
    (void)server_send(srv, (const unsigned char *)both.ptr, both.len);
    buf_drop(&srv->held);
    atomic_store(&srv->sent, true);
    (void)set_within(&srv->close);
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
        if (r == 0 && (srv->mode == mode_echo || srv->mode == mode_answer)) {
            unsigned char line[1024];
            size_t len = 0;
            while (len < sizeof line && !server_heard(srv->mode, line, len)) {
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
            str back = srv->mode == mode_echo ? (str){(const char *)line, len}
                                              : STR("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
            for (size_t at = 0; at < back.len;) {
                int w = mbedtls_ssl_write(&ssl, (const unsigned char *)&back.ptr[at], back.len - at);
                if (w <= 0) {
                    break;
                }
                at += (size_t)w;
            }
            (void)mbedtls_ssl_close_notify(&ssl);
        }
        if (r == 0 && srv->mode == mode_reset) {
            server_reset(srv, &ssl);
        } else {
            server_wait_end(srv);
        }
    }
    mbedtls_ssl_free(&ssl);
    platform_stream_close(&srv->stream);
}

static void must(const char *what, int r) {
    if (r != 0) {
        fault("tls server: %s failed (%d)", what, r);
    }
}

// A server in mode showing shown, signing with key_of's key (PEM each); roots stand in as the system's.
static struct server *server_start_as(enum mode mode, str roots, str shown, str key_of) {
    struct error err;
    if (netclient_crypto_start(&err) != status_ok) {
        fault("%s", err.text);
    }
    struct server *srv = ALLOC_ZEROED(alloc_heap(), struct server, 1);
    srv->mode = mode;
    mbedtls_x509_crt_init(&srv->cert);
    mbedtls_pk_init(&srv->key);
    mbedtls_ssl_config_init(&srv->config);
    // mbedTLS reads PEM with its terminating zero.
    struct buf z;
    buf_init(&z, alloc_heap());
    buf_put(&z, shown);
    buf_put_byte(&z, '\0');
    must("mbedtls_x509_crt_parse", mbedtls_x509_crt_parse(&srv->cert, (const unsigned char *)z.ptr, z.len));
    buf_clear(&z);
    buf_put(&z, key_of);
    buf_put_byte(&z, '\0');
    must("mbedtls_pk_parse_key", mbedtls_pk_parse_key(&srv->key, (const unsigned char *)z.ptr, z.len, nullptr, 0));
    buf_drop(&z);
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
    if (srv->thread != nullptr) {
        platform_thread_join(srv->thread);
    }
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

// A server in mode with the localhost certificate and its key.
static struct server *server_start(enum mode mode, str roots) {
    return server_start_as(mode, roots, cert, (str){key_pem, sizeof key_pem - 1});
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
