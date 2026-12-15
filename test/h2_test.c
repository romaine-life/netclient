// house: os
// HTTP/2 as Go's transport negotiates it (NETC-1): against a local TLS server, a request goes over
// HTTP/2 when the server picks h2 by ALPN and over HTTP/1.1 when it offers only that, carries Go's
// HTTP/2 User-Agent and its body, reuses its connection, and a LIST goes through as the method it
// is (the reason for HTTP/2: the gateway before OpenBao refuses LIST over HTTP/1.1, and the real
// OpenBao's LIST is the live proof). The Rust tests_h2.rs; its server is mbedTLS and nghttp2's.
#include "../src/netclient_internal.h"

#include <test_harness.h>

// mbedTLS's headers are read with the settings it is built with (the world's list): its threads
// as tls_threads.c hands them over.
#define MBEDTLS_THREADING_C
#define MBEDTLS_THREADING_ALT
#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <psa/crypto.h>
#undef MBEDTLS_THREADING_C
#undef MBEDTLS_THREADING_ALT
#include <nghttp2/nghttp2.h>

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
typedef SOCKET h2_socket;
typedef int h2_count; // what send and recv return
#define H2_NO_SOCKET INVALID_SOCKET
#define h2_close closesocket
#define H2_SHUT_BOTH SD_BOTH
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>
typedef int h2_socket;
typedef ssize_t h2_count; // what send and recv return
#define H2_NO_SOCKET (-1)
#define h2_close close
#define H2_SHUT_BOTH SHUT_RDWR
#endif

// The server's certificate, for localhost, self-signed, good from 2026 to 2126, and its key
// (EC P-256, PKCS #8). The client trusts it as its root.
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

// What the server saw of one request.
struct seen {
    const char *version;
    struct buf method, path, agent, encoding, length, body;
};

static void seen_init(struct seen *s) {
    s->version = "";
    buf_init(&s->method, alloc_heap());
    buf_init(&s->path, alloc_heap());
    buf_init(&s->agent, alloc_heap());
    buf_init(&s->encoding, alloc_heap());
    buf_init(&s->length, alloc_heap());
    buf_init(&s->body, alloc_heap());
}

static void seen_drop(struct seen *s) {
    buf_drop(&s->method);
    buf_drop(&s->path);
    buf_drop(&s->agent);
    buf_drop(&s->encoding);
    buf_drop(&s->length);
    buf_drop(&s->body);
}

// A header the server keeps, by its lowercase name.
static void seen_header(struct seen *s, str name, str value) {
    struct buf *to = str_eq(name, STR("user-agent"))        ? &s->agent
                     : str_eq(name, STR("accept-encoding")) ? &s->encoding
                     : str_eq(name, STR("content-length"))  ? &s->length
                                                            : nullptr;
    if (to != nullptr) {
        to->len = 0;
        buf_put(to, value);
    }
}

static constexpr size_t MAX_SEEN = 16;
static constexpr size_t MAX_CONNS = 8;

// One test's server: it answers each request with its method, and keeps what it saw and how many
// connections it took.
struct server {
    h2_socket listener;
    uint16_t port;
    mbedtls_ssl_config config;
    mbedtls_x509_crt cert;
    mbedtls_pk_context key;
    const char *const *alpn;
    struct platform_thread *acceptor;
    struct platform_mutex lock;
    bool stopping;
    struct seen seen[MAX_SEEN];
    size_t seen_count;
    size_t connections;
    struct conn *conns[MAX_CONNS];
};

struct conn {
    struct server *server;
    h2_socket s;
    struct platform_thread *thread;
    mbedtls_ssl_context ssl;
    // HTTP/1.1's reads, buffered.
    unsigned char in[4096];
    size_t in_at, in_len;
    // HTTP/2's streams, by id.
    struct {
        int32_t id;
        struct seen seen;
    } streams[MAX_SEEN];
    size_t stream_count;
};

static bool stopping(struct server *srv) {
    platform_mutex_lock(&srv->lock);
    bool s = srv->stopping;
    platform_mutex_unlock(&srv->lock);
    return s;
}

static void keep(struct server *srv, struct seen *s) {
    platform_mutex_lock(&srv->lock);
    if (srv->seen_count < MAX_SEEN) {
        srv->seen[srv->seen_count++] = *s;
    } else {
        seen_drop(s);
    }
    platform_mutex_unlock(&srv->lock);
}

// mbedTLS's reads and writes over the socket; a read looks every 50 ms whether the server stops.
static int bio_send(void *ctx, const unsigned char *buf, size_t len) {
    struct conn *c = ctx;
    h2_count n = send(c->s, (const char *)buf, (int)len, 0);
    return n < 0 ? MBEDTLS_ERR_SSL_INTERNAL_ERROR : (int)n;
}

static int bio_recv(void *ctx, unsigned char *buf, size_t len) {
    struct conn *c = ctx;
    for (;;) {
        fd_set readable;
        FD_ZERO(&readable);
        FD_SET(c->s, &readable);
        struct timeval wait = {.tv_sec = 0, .tv_usec = 50'000};
        int ready = select((int)c->s + 1, &readable, nullptr, nullptr, &wait);
        if (ready > 0) {
            break;
        }
        if (ready < 0 || stopping(c->server)) {
            return MBEDTLS_ERR_SSL_CONN_EOF;
        }
    }
    h2_count n = recv(c->s, (char *)buf, (int)len, 0);
    return n < 0 ? MBEDTLS_ERR_SSL_INTERNAL_ERROR : n == 0 ? MBEDTLS_ERR_SSL_CONN_EOF : (int)n;
}

static bool tls_write(struct conn *c, const unsigned char *p, size_t n) {
    for (size_t at = 0; at < n;) {
        int w = mbedtls_ssl_write(&c->ssl, &p[at], n - at);
        if (w == MBEDTLS_ERR_SSL_WANT_WRITE || w == MBEDTLS_ERR_SSL_WANT_READ) {
            continue;
        }
        if (w <= 0) {
            return false;
        }
        at += (size_t)w;
    }
    return true;
}

// --- HTTP/1.1 ---

static int tls_byte(struct conn *c) {
    while (c->in_at == c->in_len) {
        int n = mbedtls_ssl_read(&c->ssl, c->in, sizeof c->in);
        if (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE) {
            continue;
        }
        if (n <= 0) {
            return -1;
        }
        c->in_at = 0;
        c->in_len = (size_t)n;
    }
    return c->in[c->in_at++];
}

static bool tls_line(struct conn *c, struct buf *line) {
    line->len = 0;
    for (;;) {
        int b = tls_byte(c);
        if (b < 0) {
            return false;
        }
        if (b == '\n') {
            if (line->len > 0 && line->ptr[line->len - 1] == '\r') {
                line->len--;
            }
            return true;
        }
        buf_put_byte(line, (char)b);
    }
}

static void serve_http1(struct conn *c) {
    struct buf line;
    buf_init(&line, alloc_heap());
    while (tls_line(c, &line)) {
        struct seen s;
        seen_init(&s);
        s.version = "HTTP/1.1";
        str l = buf_str(&line);
        size_t sp = str_find(l, STR(" "));
        buf_put(&s.method, str_slice(l, 0, sp));
        str rest = sp < l.len ? str_slice(l, sp + 1, l.len - sp - 1) : STR("");
        str target = str_slice(rest, 0, str_find(rest, STR(" ")));
        buf_put(&s.path, str_slice(target, 0, str_find(target, STR("?"))));
        bool ok = tls_line(c, &line);
        while (ok && line.len > 0) {
            str h = buf_str(&line);
            size_t colon = str_find(h, STR(":"));
            struct buf name;
            buf_init(&name, alloc_heap());
            for (size_t i = 0; i < colon && i < h.len; i++) {
                char ch = h.ptr[i];
                buf_put_byte(&name, ch >= 'A' && ch <= 'Z' ? (char)(ch - 'A' + 'a') : ch);
            }
            str value = colon < h.len ? str_slice(h, colon + 1, h.len - colon - 1) : STR("");
            while (value.len > 0 && value.ptr[0] == ' ') {
                value = str_slice(value, 1, value.len - 1);
            }
            seen_header(&s, buf_str(&name), value);
            buf_drop(&name);
            ok = tls_line(c, &line);
        }
        size_t length = 0;
        for (size_t i = 0; i < s.length.len && s.length.ptr[i] >= '0' && s.length.ptr[i] <= '9'; i++) {
            length = length * 10 + (size_t)(s.length.ptr[i] - '0');
        }
        for (size_t i = 0; ok && i < length; i++) {
            int b = tls_byte(c);
            ok = b >= 0;
            if (ok) {
                buf_put_byte(&s.body, (char)b);
            }
        }
        if (!ok) {
            seen_drop(&s);
            break;
        }
        struct buf answer;
        buf_init(&answer, alloc_heap());
        buf_format(&answer, "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\n\r\n%.*s", s.method.len, NETCLIENT_S(buf_str(&s.method)));
        keep(c->server, &s);
        bool sent = tls_write(c, (const unsigned char *)answer.ptr, answer.len);
        buf_drop(&answer);
        if (!sent) {
            break;
        }
    }
    buf_drop(&line);
}

// --- HTTP/2 ---

static struct seen *stream_of(struct conn *c, int32_t id, bool make) {
    for (size_t i = 0; i < c->stream_count; i++) {
        if (c->streams[i].id == id) {
            return &c->streams[i].seen;
        }
    }
    if (!make || c->stream_count == MAX_SEEN) {
        return nullptr;
    }
    c->streams[c->stream_count].id = id;
    struct seen *s = &c->streams[c->stream_count++].seen;
    seen_init(s);
    s->version = "HTTP/2.0";
    return s;
}

static int on_begin_headers(nghttp2_session *session, const nghttp2_frame *frame, void *ctx) {
    (void)session;
    if (frame->hd.type == NGHTTP2_HEADERS && frame->headers.cat == NGHTTP2_HCAT_REQUEST) {
        (void)stream_of(ctx, frame->hd.stream_id, true);
    }
    return 0;
}

static int on_header(nghttp2_session *session, const nghttp2_frame *frame, const uint8_t *name, size_t namelen,
                     const uint8_t *value, size_t valuelen, uint8_t flags, void *ctx) {
    (void)session;
    (void)flags;
    struct seen *s = stream_of(ctx, frame->hd.stream_id, false);
    if (s == nullptr) {
        return 0;
    }
    str n = {(const char *)name, namelen}, v = {(const char *)value, valuelen};
    if (str_eq(n, STR(":method"))) {
        buf_put(&s->method, v);
    } else if (str_eq(n, STR(":path"))) {
        buf_put(&s->path, str_slice(v, 0, str_find(v, STR("?"))));
    } else {
        seen_header(s, n, v);
    }
    return 0;
}

static int on_data(nghttp2_session *session, uint8_t flags, int32_t stream_id, const uint8_t *data, size_t len,
                   void *ctx) {
    (void)session;
    (void)flags;
    struct seen *s = stream_of(ctx, stream_id, false);
    if (s != nullptr) {
        buf_put(&s->body, (str){(const char *)data, len});
    }
    return 0;
}

// The answer's body: the request's method, which the stream's seen holds until it is sent.
static nghttp2_ssize answer_body(nghttp2_session *session, int32_t stream_id, uint8_t *buf, size_t length,
                                 uint32_t *data_flags, nghttp2_data_source *source, void *ctx) {
    (void)session;
    (void)stream_id;
    (void)ctx;
    struct buf *method = source->ptr;
    size_t n = method->len < length ? method->len : length;
    memcpy(buf, method->ptr, n);
    *data_flags |= NGHTTP2_DATA_FLAG_EOF;
    return (nghttp2_ssize)n;
}

static int on_frame(nghttp2_session *session, const nghttp2_frame *frame, void *ctx) {
    struct conn *c = ctx;
    bool ends = (frame->hd.flags & NGHTTP2_FLAG_END_STREAM) != 0;
    if (!ends || (frame->hd.type != NGHTTP2_HEADERS && frame->hd.type != NGHTTP2_DATA)) {
        return 0;
    }
    struct seen *s = stream_of(c, frame->hd.stream_id, false);
    if (s == nullptr) {
        return 0;
    }
    // The server's record gets a copy; the stream keeps its method for the answer's body.
    struct seen kept;
    seen_init(&kept);
    kept.version = s->version;
    buf_put(&kept.method, buf_str(&s->method));
    buf_put(&kept.path, buf_str(&s->path));
    buf_put(&kept.agent, buf_str(&s->agent));
    buf_put(&kept.encoding, buf_str(&s->encoding));
    buf_put(&kept.length, buf_str(&s->length));
    buf_put(&kept.body, buf_str(&s->body));
    keep(c->server, &kept);
    char length[24];
    int ln = snprintf(length, sizeof length, "%zu", s->method.len);
    nghttp2_nv headers[] = {
        {(uint8_t *)":status", (uint8_t *)"200", 7, 3, NGHTTP2_NV_FLAG_NONE},
        {(uint8_t *)"content-length", (uint8_t *)length, 14, (size_t)ln, NGHTTP2_NV_FLAG_NONE},
    };
    nghttp2_data_provider2 body = {.source = {.ptr = &s->method}, .read_callback = answer_body};
    return nghttp2_submit_response2(session, frame->hd.stream_id, headers, 2, &body) == 0 ? 0
                                                                                           : NGHTTP2_ERR_CALLBACK_FAILURE;
}

// The server's nghttp2 sessions allocate from base's heap, in base's C library's shape, as curl's
// do (src/outside_memory.c).
static void *h2_malloc(size_t size, void *user) {
    (void)user;
    return alloc_c_malloc(alloc_heap(), size, ALLOC_SITE);
}

static void h2_free(void *ptr, void *user) {
    (void)user;
    alloc_c_free(alloc_heap(), ptr, ALLOC_SITE);
}

static void *h2_calloc(size_t count, size_t size, void *user) {
    (void)user;
    return alloc_c_calloc(alloc_heap(), count, size, ALLOC_SITE);
}

static void *h2_realloc(void *ptr, size_t size, void *user) {
    (void)user;
    return alloc_c_realloc(alloc_heap(), ptr, size, ALLOC_SITE);
}

static nghttp2_mem h2_mem = {nullptr, h2_malloc, h2_free, h2_calloc, h2_realloc};

static void serve_h2(struct conn *c) {
    nghttp2_session_callbacks *callbacks;
    if (nghttp2_session_callbacks_new(&callbacks) != 0) {
        return;
    }
    nghttp2_session_callbacks_set_on_begin_headers_callback(callbacks, on_begin_headers);
    nghttp2_session_callbacks_set_on_header_callback(callbacks, on_header);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(callbacks, on_data);
    nghttp2_session_callbacks_set_on_frame_recv_callback(callbacks, on_frame);
    nghttp2_session *session;
    if (nghttp2_session_server_new3(&session, callbacks, c, nullptr, &h2_mem) != 0) {
        nghttp2_session_callbacks_del(callbacks);
        return;
    }
    nghttp2_settings_entry settings[] = {{NGHTTP2_SETTINGS_MAX_CONCURRENT_STREAMS, 100}};
    (void)nghttp2_submit_settings(session, NGHTTP2_FLAG_NONE, settings, 1);
    unsigned char in[16384];
    for (;;) {
        const uint8_t *out;
        nghttp2_ssize n;
        bool sent = true;
        while (sent && (n = nghttp2_session_mem_send2(session, &out)) > 0) {
            sent = tls_write(c, out, (size_t)n);
        }
        if (!sent || (!nghttp2_session_want_read(session) && !nghttp2_session_want_write(session))) {
            break;
        }
        int r = mbedtls_ssl_read(&c->ssl, in, sizeof in);
        if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) {
            continue;
        }
        if (r <= 0 || nghttp2_session_mem_recv2(session, in, (size_t)r) < 0) {
            break;
        }
    }
    nghttp2_session_del(session);
    nghttp2_session_callbacks_del(callbacks);
}

static void conn_serve(void *arg) {
    struct conn *c = arg;
    mbedtls_ssl_init(&c->ssl);
    if (mbedtls_ssl_setup(&c->ssl, &c->server->config) == 0) {
        mbedtls_ssl_set_bio(&c->ssl, c, bio_send, bio_recv, nullptr);
        int r;
        do {
            r = mbedtls_ssl_handshake(&c->ssl);
        } while (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE);
        if (r == 0) {
            const char *alpn = mbedtls_ssl_get_alpn_protocol(&c->ssl);
            if (alpn != nullptr && strcmp(alpn, "h2") == 0) {
                serve_h2(c);
            } else {
                serve_http1(c);
            }
            (void)mbedtls_ssl_close_notify(&c->ssl);
        }
    }
    mbedtls_ssl_free(&c->ssl);
    for (size_t i = 0; i < c->stream_count; i++) {
        seen_drop(&c->streams[i].seen);
    }
}

static void accept_loop(void *arg) {
    struct server *srv = arg;
    for (;;) {
        h2_socket s = accept(srv->listener, nullptr, nullptr);
#ifdef _WIN32
        bool failed = s == INVALID_SOCKET;
#else
        bool failed = s < 0;
#endif
        if (failed || stopping(srv)) {
            if (!failed) {
                h2_close(s);
            }
            return;
        }
        platform_mutex_lock(&srv->lock);
        size_t at = srv->connections;
        bool room = at < MAX_CONNS;
        if (room) {
            srv->connections++;
        }
        platform_mutex_unlock(&srv->lock);
        if (!room) {
            h2_close(s);
            continue;
        }
        struct conn *c = ALLOC_ZEROED(alloc_heap(), struct conn, 1);
        c->server = srv;
        c->s = s;
        struct error err;
        if (platform_thread_start(conn_serve, c, 0, "h2-conn", &c->thread, &err) != status_ok) {
            h2_close(s);
            ALLOC_DROP(alloc_heap(), c, 1);
            continue;
        }
        platform_mutex_lock(&srv->lock);
        srv->conns[at] = c;
        platform_mutex_unlock(&srv->lock);
    }
}

static void tls_must(const char *what, int r) {
    if (r != 0) {
        fault("h2 server: %s failed (%d)", what, r);
    }
}

// A server offering alpn (nullptr ended), the client's trusted root set to its certificate.
static struct server *server_start(const char *const *alpn) {
#ifdef _WIN32
    WSADATA wsa;
    (void)WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    struct server *srv = ALLOC_ZEROED(alloc_heap(), struct server, 1);
    platform_mutex_init(&srv->lock);
    srv->alpn = alpn;
    netclient_outside_start(); // mbedTLS's memory from base before its first allocation
    tls_must("psa_crypto_init", (int)psa_crypto_init());
    mbedtls_x509_crt_init(&srv->cert);
    mbedtls_pk_init(&srv->key);
    mbedtls_ssl_config_init(&srv->config);
    tls_must("mbedtls_x509_crt_parse",
             mbedtls_x509_crt_parse(&srv->cert, (const unsigned char *)cert_pem, sizeof cert_pem));
    tls_must("mbedtls_pk_parse_key",
             mbedtls_pk_parse_key(&srv->key, (const unsigned char *)key_pem, sizeof key_pem, nullptr, 0));
    tls_must("mbedtls_ssl_config_defaults",
             mbedtls_ssl_config_defaults(&srv->config, MBEDTLS_SSL_IS_SERVER, MBEDTLS_SSL_TRANSPORT_STREAM,
                                         MBEDTLS_SSL_PRESET_DEFAULT));
    tls_must("mbedtls_ssl_conf_own_cert", mbedtls_ssl_conf_own_cert(&srv->config, &srv->cert, &srv->key));
    tls_must("mbedtls_ssl_conf_alpn_protocols", mbedtls_ssl_conf_alpn_protocols(&srv->config, alpn));
    netclient_test_roots((str){cert_pem, sizeof cert_pem - 1});

    srv->listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (srv->listener == H2_NO_SOCKET) {
        fault("h2 server: can't open a socket");
    }
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_port = 0};
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t size = sizeof at;
    if (bind(srv->listener, (struct sockaddr *)&at, sizeof at) != 0 ||
        getsockname(srv->listener, (struct sockaddr *)&at, &size) != 0 || listen(srv->listener, 16) != 0) {
        fault("h2 server: %s failed (%d)", "listen", 0);
    }
    srv->port = ntohs(at.sin_port);
    struct error err;
    if (platform_thread_start(accept_loop, srv, 0, "h2-accept", &srv->acceptor, &err) != status_ok) {
        fault("h2 server: %s failed (%d)", "platform_thread_start", 0);
    }
    return srv;
}

static void server_stop(struct server *srv) {
    platform_mutex_lock(&srv->lock);
    srv->stopping = true;
    platform_mutex_unlock(&srv->lock);
    shutdown(srv->listener, H2_SHUT_BOTH);
    h2_close(srv->listener);
    platform_thread_join(srv->acceptor);
    for (size_t i = 0; i < srv->connections; i++) {
        struct conn *c = srv->conns[i];
        if (c != nullptr) {
            platform_thread_join(c->thread);
            h2_close(c->s);
            ALLOC_DROP(alloc_heap(), c, 1);
        }
    }
    for (size_t i = 0; i < srv->seen_count; i++) {
        seen_drop(&srv->seen[i]);
    }
    mbedtls_ssl_config_free(&srv->config);
    mbedtls_pk_free(&srv->key);
    mbedtls_x509_crt_free(&srv->cert);
    netclient_test_roots(STR(""));
    platform_mutex_finish(&srv->lock);
    ALLOC_DROP(alloc_heap(), srv, 1);
#ifdef _WIN32
    WSACleanup();
#endif
}

// Whether a call came back ok, its error printed when not.
static bool said_ok(enum status s, const struct netclient_error *err) {
    if (s != status_ok) {
        str text = netclient_error_text(err);
        fprintf(stderr, "  error: %.*s\n", NETCLIENT_S(text));
    }
    return s == status_ok;
}

static struct netclient_client *client(void) {
    struct netclient_options o = {.no_retry = true};
    return netclient_client_new(&o);
}

// The answer's body to a request, which must answer 200; false when it failed.
static bool call(struct netclient_client *c, const char *method, struct buf *url, const char *body, struct buf *got) {
    struct netclient_request req = {.method = str_from(method), .url = buf_str(url)};
    if (body != nullptr) {
        req.has_body = true;
        req.body = str_from(body);
    }
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    if (!said_ok(netclient_send(c, &req, &r, &err), &err)) {
        return false;
    }
    bool ok = netclient_response_status(r) == 200 && said_ok(netclient_response_read_all(r, got, &err), &err);
    netclient_response_free(r);
    return ok;
}

static const char *const h2_and_http1[] = {"h2", "http/1.1", nullptr};
static const char *const http1_only[] = {"http/1.1", nullptr};

TEST(h2_when_the_server_picks_it) {
    struct netclient_client *c = client();
    struct server *s = server_start(h2_and_http1);
    struct buf url, got;
    buf_init(&url, alloc_heap());
    buf_init(&got, alloc_heap());

    buf_format(&url, "https://localhost:%u/v1/secret/metadata/home", s->port);
    CHECK(call(c, "LIST", &url, nullptr, &got));
    EXPECT_STR_EQ(buf_str(&got), STR("LIST"));
    url.len = got.len = 0;
    buf_format(&url, "https://localhost:%u/a?b=c", s->port);
    CHECK(call(c, "GET", &url, nullptr, &got));
    EXPECT_STR_EQ(buf_str(&got), STR("GET"));
    url.len = got.len = 0;
    buf_format(&url, "https://localhost:%u/p", s->port);
    CHECK(call(c, "POST", &url, "{\"k\":\"v\"}", &got));
    EXPECT_STR_EQ(buf_str(&got), STR("POST"));

    platform_mutex_lock(&s->lock);
    size_t seen = s->seen_count, connections = s->connections;
    platform_mutex_unlock(&s->lock);
    CHECK_EQ(seen, 3);
    for (size_t i = 0; i < seen; i++) {
        EXPECT_CSTR_EQ(s->seen[i].version, "HTTP/2.0");
        EXPECT_STR_EQ(buf_str(&s->seen[i].agent), STR("Go-http-client/2.0"));
        EXPECT_STR_EQ(buf_str(&s->seen[i].encoding), STR("gzip"));
    }
    EXPECT_STR_EQ(buf_str(&s->seen[0].path), STR("/v1/secret/metadata/home"));
    EXPECT_STR_EQ(buf_str(&s->seen[2].length), STR("9"));
    EXPECT_STR_EQ(buf_str(&s->seen[2].body), STR("{\"k\":\"v\"}"));
    // The connection is kept for the next call, as Go's transport keeps it.
    EXPECT_EQ(connections, 1);

    buf_drop(&url);
    buf_drop(&got);
    netclient_client_free(c);
    server_stop(s);
}

// A client given roots trusts them in place of the OS's, which don't hold the test's certificate.
TEST(roots_of_its_own_in_place_of_the_systems) {
    struct server *s = server_start(h2_and_http1);
    netclient_test_roots(STR("")); // the OS's, unless a client says otherwise
    struct netclient_options o = {.no_retry = true, .roots_pem = {cert_pem, sizeof cert_pem - 1}};
    struct netclient_client *own = netclient_client_new(&o);
    struct netclient_client *os = client();
    struct buf url, got;
    buf_init(&url, alloc_heap());
    buf_init(&got, alloc_heap());
    buf_format(&url, "https://localhost:%u/r", s->port);
    CHECK(call(own, "GET", &url, nullptr, &got));
    EXPECT_STR_EQ(buf_str(&got), STR("GET"));

    struct netclient_request req = {.url = buf_str(&url)};
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    CHECK(netclient_send(os, &req, &r, &err) == status_failed);
    EXPECT_CONTAINS(netclient_error_text(&err), "certificate");

    buf_drop(&url);
    buf_drop(&got);
    netclient_client_free(os);
    netclient_client_free(own);
    server_stop(s);
}

TEST(http1_when_the_server_offers_only_that) {
    struct netclient_client *c = client();
    struct server *s = server_start(http1_only);
    struct buf url, got;
    buf_init(&url, alloc_heap());
    buf_init(&got, alloc_heap());
    buf_format(&url, "https://localhost:%u/x", s->port);
    CHECK(call(c, "LIST", &url, nullptr, &got));
    EXPECT_STR_EQ(buf_str(&got), STR("LIST"));
    platform_mutex_lock(&s->lock);
    size_t seen = s->seen_count;
    platform_mutex_unlock(&s->lock);
    CHECK_EQ(seen, 1);
    EXPECT_CSTR_EQ(s->seen[0].version, "HTTP/1.1");
    EXPECT_STR_EQ(buf_str(&s->seen[0].agent), STR("Go-http-client/1.1"));
    buf_drop(&url);
    buf_drop(&got);
    netclient_client_free(c);
    server_stop(s);
}
