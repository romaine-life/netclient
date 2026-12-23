// A TLS stream over a TCP connection the caller dialed (ORD-392): mbedTLS's client on a
// platform_stream, the server's certificate checked against what the OS trusts plus the caller's
// own, for protocols that aren't HTTP (tuimail's IMAP, POP3 and SMTP, its sign-in's token requests).
// Its reads and writes go through platform's deadline calls, so every wait has the caller's limit.
//
// The server's end (tls_server.c) is the same stream once its handshake is done.
#define MBEDTLS_THREADING_C
#define MBEDTLS_THREADING_ALT
#include "tls_internal.h"
#undef MBEDTLS_THREADING_C
#undef MBEDTLS_THREADING_ALT

#include <mbedtls/pem.h>
#include <mbedtls/platform_util.h>
#include <string.h>

#include <platform/core.h>

struct netclient_tls_trust {
    mbedtls_ssl_config config;
    // The OS's roots and the caller's certificates, trusted as roots.
    mbedtls_x509_crt roots;
    // The caller's certificates alone, accepted as the server's own when presented byte for byte.
    mbedtls_x509_crt pinned;
    bool has_pinned;
    // What a server that asks for one is shown (netclient_tls_trust_identity).
    mbedtls_x509_crt own;
    mbedtls_pk_context own_key;
};

// --- Trust -----------------------------------------------------------------------------------------

// Whether pem holds a PEM certificate's start.
static bool tls_has_certificate(str pem) {
    static const char begin[] = "-----BEGIN CERTIFICATE-----";
    size_t n = sizeof begin - 1;
    for (size_t i = 0; i + n <= pem.len; i++) {
        if (memcmp(&pem.ptr[i], begin, n) == 0) {
            return true;
        }
    }
    return false;
}

// Parses the PEM certificates of pem into chain; mbedTLS wants the text with its terminating zero.
int netclient_tls_parse(mbedtls_x509_crt *chain, str pem) {
    struct buf z;
    buf_init(&z, alloc_heap());
    buf_put(&z, pem);
    buf_put_byte(&z, '\0');
    int r = mbedtls_x509_crt_parse(chain, (const unsigned char *)z.ptr, z.len);
    buf_drop(&z);
    return r;
}

int netclient_tls_parse_key(mbedtls_pk_context *key, str pem) {
    struct buf z;
    buf_init(&z, alloc_heap());
    buf_put(&z, pem);
    buf_put_byte(&z, '\0');
    int r = mbedtls_pk_parse_key(key, (const unsigned char *)z.ptr, z.len, nullptr, 0);
    // The key's bytes don't outlive their use here.
    mbedtls_platform_zeroize(z.ptr, z.len);
    buf_drop(&z);
    return r;
}

// The OS's roots (or a test's) added to chain. Certificates mbedTLS can't read are left out, as
// curl leaves them.
STATUS static enum status tls_system_roots(mbedtls_x509_crt *chain, struct error *err) {
    str test = {0};
    if (netclient_test_roots_get(&test)) {
        if (netclient_tls_parse(chain, test) < 0) {
            error_set(err, "cannot use the test's certificates");
            return status_failed;
        }
        return status_ok;
    }
    struct curl_blob blob = {0};
    const char *path = nullptr;
    struct error why;
    if (!netclient_os_roots(&blob, &path, &why)) {
        error_set(err, "cannot use the system's certificates: %s", why.text);
        return status_failed;
    }
    int r = 0;
    if (blob.data != nullptr) {
        r = mbedtls_x509_crt_parse(chain, blob.data, blob.len);
    } else if (path != nullptr) {
        r = mbedtls_x509_crt_parse_file(chain, path);
    }
    if (r < 0) {
        error_set(err, "cannot use the system's certificates: mbedTLS said -0x%04x", (unsigned)-r);
        return status_failed;
    }
    return status_ok;
}

enum status netclient_tls_trust_new(str extra_pem, struct netclient_tls_trust **out, struct error *err) {
    *out = nullptr;
    struct error ready;
    if (netclient_crypto_start(&ready) != status_ok) {
        error_set(err, "%s", ready.text);
        return status_failed;
    }
    struct netclient_tls_trust *t = ALLOC_ZEROED(alloc_heap(), struct netclient_tls_trust, 1);
    mbedtls_ssl_config_init(&t->config);
    mbedtls_x509_crt_init(&t->roots);
    mbedtls_x509_crt_init(&t->pinned);
    mbedtls_x509_crt_init(&t->own);
    mbedtls_pk_init(&t->own_key);
    enum status result = status_ok;
    if (extra_pem.len > 0) {
        if (!tls_has_certificate(extra_pem)) {
            error_set(err, "no certificate in it");
            result = status_failed;
        } else {
            int r = netclient_tls_parse(&t->pinned, extra_pem);
            // Every certificate in it must read, as rustls's PEM reader wants.
            if (r != 0) {
                error_set(err, "a certificate in it didn't read (mbedTLS said %s%x)", r < 0 ? "-0x" : "",
                          (unsigned)(r < 0 ? -r : r));
                result = status_failed;
            } else {
                t->has_pinned = true;
                if (netclient_tls_parse(&t->roots, extra_pem) != 0) {
                    error_set(err, "a certificate in it didn't read");
                    result = status_failed;
                }
            }
        }
    }
    if (result == status_ok) {
        result = tls_system_roots(&t->roots, err);
    }
    if (result == status_ok) {
        int r = mbedtls_ssl_config_defaults(&t->config, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                            MBEDTLS_SSL_PRESET_DEFAULT);
        if (r != 0) {
            error_set(err, "TLS's settings were refused: mbedTLS said -0x%04x", (unsigned)-r);
            result = status_failed;
        }
    }
    if (result == status_ok) {
        // TLS 1.2 and 1.3, as rustls's safe defaults; the certificate must check out.
        mbedtls_ssl_conf_min_tls_version(&t->config, MBEDTLS_SSL_VERSION_TLS1_2);
        mbedtls_ssl_conf_authmode(&t->config, MBEDTLS_SSL_VERIFY_REQUIRED);
        mbedtls_ssl_conf_ca_chain(&t->config, &t->roots, nullptr);
        *out = t;
    } else {
        netclient_tls_trust_free(t);
    }
    return result;
}

enum status netclient_tls_trust_only(str ca_pem, struct netclient_tls_trust **out, struct error *err) {
    *out = nullptr;
    struct error ready;
    if (netclient_crypto_start(&ready) != status_ok) {
        error_set(err, "%s", ready.text);
        return status_failed;
    }
    if (!tls_has_certificate(ca_pem)) {
        error_set(err, "no certificate in it");
        return status_failed;
    }
    struct netclient_tls_trust *t = ALLOC_ZEROED(alloc_heap(), struct netclient_tls_trust, 1);
    mbedtls_ssl_config_init(&t->config);
    mbedtls_x509_crt_init(&t->roots);
    mbedtls_x509_crt_init(&t->pinned);
    mbedtls_x509_crt_init(&t->own);
    mbedtls_pk_init(&t->own_key);
    // Nothing pinned: the chain and the name must check out against these roots, and no others.
    int r = netclient_tls_parse(&t->roots, ca_pem);
    if (r != 0) {
        error_set(err, "a certificate in it didn't read (mbedTLS said %s%x)", r < 0 ? "-0x" : "",
                  (unsigned)(r < 0 ? -r : r));
        netclient_tls_trust_free(t);
        return status_failed;
    }
    r = mbedtls_ssl_config_defaults(&t->config, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT);
    if (r != 0) {
        error_set(err, "TLS's settings were refused: mbedTLS said -0x%04x", (unsigned)-r);
        netclient_tls_trust_free(t);
        return status_failed;
    }
    mbedtls_ssl_conf_min_tls_version(&t->config, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_authmode(&t->config, MBEDTLS_SSL_VERIFY_REQUIRED);
    mbedtls_ssl_conf_ca_chain(&t->config, &t->roots, nullptr);
    *out = t;
    return status_ok;
}

void netclient_tls_trust_free(struct netclient_tls_trust *t) {
    if (t == nullptr) {
        return;
    }
    mbedtls_ssl_config_free(&t->config);
    mbedtls_x509_crt_free(&t->roots);
    mbedtls_x509_crt_free(&t->pinned);
    mbedtls_x509_crt_free(&t->own);
    mbedtls_pk_free(&t->own_key);
    ALLOC_DROP(alloc_heap(), t, 1);
}

enum status netclient_tls_trust_identity(struct netclient_tls_trust *t, str cert_pem, str key_pem, struct error *err) {
    if (netclient_tls_parse(&t->own, cert_pem) != 0) {
        error_set(err, "the client's certificate didn't read");
        return status_failed;
    }
    if (netclient_tls_parse_key(&t->own_key, key_pem) != 0) {
        error_set(err, "the client's key didn't read");
        return status_failed;
    }
    int r = mbedtls_ssl_conf_own_cert(&t->config, &t->own, &t->own_key);
    if (r != 0) {
        error_set(err, "the client's certificate was refused: mbedTLS said -0x%04x", (unsigned)-r);
        return status_failed;
    }
    return status_ok;
}

// Whether crt is, byte for byte, one of list's certificates.
static bool tls_one_of(const mbedtls_x509_crt *list, const mbedtls_x509_crt *crt) {
    for (const mbedtls_x509_crt *p = list; p != nullptr && p->raw.p != nullptr; p = p->next) {
        if (p->raw.len == crt->raw.len && memcmp(p->raw.p, crt->raw.p, crt->raw.len) == 0) {
            return true;
        }
    }
    return false;
}

// Whether crt is, byte for byte, one of the caller's own certificates.
static bool tls_pinned(const struct netclient_tls_trust *t, const mbedtls_x509_crt *crt) {
    return t->has_pinned && tls_one_of(&t->pinned, crt);
}

// mbedTLS asks this of each certificate of the chain, the server's own (depth 0) last. A pinned one
// is accepted whatever else is said of it (its name, its issuer), as the Rust's Pinned verifier
// accepts it; otherwise the flags of the whole chain stand. The handshake's signatures are checked
// against the certificate either way.
static int tls_verify(void *ctx, mbedtls_x509_crt *crt, int depth, uint32_t *flags) {
    struct netclient_tls *s = ctx;
    if (depth > 0) {
        s->above |= *flags;
        *flags = 0;
        return 0;
    }
    if (tls_pinned(s->trust, crt)) {
        *flags = 0;
    } else {
        *flags |= s->above;
    }
    s->above = 0;
    return 0;
}

// --- A client's pin (netclient_options' pinned_pem), for its calls over curl ------------------------

struct netclient_tls_pin {
    mbedtls_x509_crt crt;
};

struct netclient_tls_pin *netclient_tls_pin_new(str pem) {
    struct netclient_tls_pin *p = ALLOC_ZEROED(alloc_heap(), struct netclient_tls_pin, 1);
    mbedtls_x509_crt_init(&p->crt);
    if (!tls_has_certificate(pem) || netclient_tls_parse(&p->crt, pem) != 0) {
        netclient_tls_pin_free(p);
        return nullptr;
    }
    return p;
}

void netclient_tls_pin_free(struct netclient_tls_pin *p) {
    if (p == nullptr) {
        return;
    }
    mbedtls_x509_crt_free(&p->crt);
    ALLOC_DROP(alloc_heap(), p, 1);
}

// mbedTLS asks this of each certificate the server shows, its own (depth 0) last: its own is taken when it is the
// pinned one, whatever its name, issuer or dates, and refused as from nobody trusted otherwise. What is said of the
// certificates above it counts for nothing. The handshake's signature is checked with the key either way.
static int tls_pin_verify(void *ctx, mbedtls_x509_crt *crt, int depth, uint32_t *flags) {
    const struct netclient_tls_pin *p = ctx;
    if (depth > 0) {
        *flags = 0;
    } else if (tls_one_of(&p->crt, crt)) {
        *flags = 0;
    } else {
        *flags |= MBEDTLS_X509_BADCERT_NOT_TRUSTED;
    }
    return 0;
}

CURLcode netclient_tls_pin_setup(CURL *curl, void *ssl_ctx, void *userptr) {
    (void)curl;
    // In place of curl's own check, which would hold the name against the host.
    mbedtls_ssl_conf_verify(ssl_ctx, tls_pin_verify, userptr);
    return CURLE_OK;
}

// --- Pairing (netclient_options' pairing): the one exception to "never any certificate" --------------------------

// mbedTLS asks this of each certificate the server shows, its own (depth 0) last: its own is taken whatever is said
// of it, and kept for the caller to pin from then on. Nothing is said of those above it either. The handshake's
// signature is checked with its key all the same, so what is kept is the certificate of the end that holds its key.
static int tls_pair_verify(void *ctx, mbedtls_x509_crt *crt, int depth, uint32_t *flags) {
    struct netclient_transfer *t = ctx;
    *flags = 0;
    if (depth == 0) {
        buf_clear(&t->presented);
        buf_put(&t->presented, (str){(const char *)crt->raw.p, crt->raw.len});
    }
    return 0;
}

CURLcode netclient_tls_pair_setup(CURL *curl, void *ssl_ctx, void *userptr) {
    (void)curl;
    mbedtls_ssl_conf_verify(ssl_ctx, tls_pair_verify, userptr);
    return CURLE_OK;
}

bool netclient_tls_pem(struct buf *out, str der) {
    if (der.len == 0) {
        return false;
    }
    static const char begin[] = "-----BEGIN CERTIFICATE-----\n", end[] = "-----END CERTIFICATE-----\n";
    size_t need = 0;
    (void)mbedtls_pem_write_buffer(begin, end, (const unsigned char *)der.ptr, der.len, nullptr, 0, &need);
    buf_reserve(out, need);
    size_t wrote = 0;
    if (mbedtls_pem_write_buffer(begin, end, (const unsigned char *)der.ptr, der.len,
                                 (unsigned char *)&out->ptr[out->len], need, &wrote) != 0 ||
        wrote == 0) {
        fault("a certificate's PEM wasn't written");
    }
    out->len = netclient_plus(out->len, wrote - 1); // its count holds the terminating zero
    return true;
}

// --- The socket under mbedTLS ----------------------------------------------------------------------

// What's left of the operation's time: 0 when it has run out, UINT64_MAX with no limit.
static uint64_t tls_left(const struct netclient_tls *s) {
    if (s->deadline == 0) {
        return UINT64_MAX;
    }
    uint64_t now = platform_timer_ms();
    return now >= s->deadline ? 0 : s->deadline - now;
}

static void tls_io_failed(struct netclient_tls *s, enum platform_stream_failure why, const struct error *err) {
    s->io_failed = true;
    switch (why) {
    case platform_stream_timed_out:
        s->io_why = netclient_tls_timed_out;
        break;
    case platform_stream_dropped:
        s->io_why = netclient_tls_dropped;
        break;
    case platform_stream_other:
        s->io_why = netclient_tls_io;
        break;
    }
    s->io_err = *err;
}

// What is sent gets this long even when the operation's time has run out. A server waits for a client's handshake
// a little at a time, and one it refuses is told so by a send: cut off there, the handshake would be gone on with
// after it had failed, and the reason lost.
static constexpr uint64_t tls_send_least_ms = 1000;

static int tls_send(void *ctx, const unsigned char *data, size_t len) {
    struct netclient_tls *s = ctx;
    uint64_t left = tls_left(s);
    left = left < tls_send_least_ms ? tls_send_least_ms : left;
    size_t sent = 0;
    enum platform_stream_failure why = platform_stream_other;
    struct error e;
    if (platform_stream_write_within(s->stream, (str){(const char *)data, len}, left == UINT64_MAX ? 0 : left, &sent,
                                     &why, &e) != status_ok) {
        tls_io_failed(s, why, &e);
        s->broken = true; // part of a record may have gone
        return why == platform_stream_timed_out ? MBEDTLS_ERR_SSL_TIMEOUT : MBEDTLS_ERR_NET_SEND_FAILED;
    }
    return (int)len;
}

// A wait that runs out is told to mbedTLS as "nothing yet", which leaves the stream as it was: the same
// read or handshake may be asked again (a server waits for a quiet client a little at a time).
static int tls_recv(void *ctx, unsigned char *data, size_t len) {
    struct netclient_tls *s = ctx;
    if (s->ahead_at < s->ahead_end) {
        size_t n = s->ahead_end - s->ahead_at;
        n = n < len ? n : len;
        memcpy(data, &s->ahead[s->ahead_at], n);
        s->ahead_at += n;
        return (int)n;
    }
    uint64_t left = tls_left(s);
    if (left == 0) {
        struct error e;
        error_set(&e, "i/o timeout");
        tls_io_failed(s, platform_stream_timed_out, &e);
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    size_t got = 0;
    enum platform_stream_failure why = platform_stream_other;
    struct error e;
    const bool ahead = s->trust != nullptr;
    if (platform_stream_read_within(s->stream, ahead ? s->ahead : data, ahead ? sizeof s->ahead : len,
                                    left == UINT64_MAX ? 0 : left, &got, &why, &e) != status_ok) {
        tls_io_failed(s, why, &e);
        return why == platform_stream_timed_out ? MBEDTLS_ERR_SSL_WANT_READ : MBEDTLS_ERR_NET_RECV_FAILED;
    }
    if (got == 0) {
        return MBEDTLS_ERR_SSL_CONN_EOF;
    }
    if (!ahead) {
        return (int)got;
    }
    s->ahead_at = got < len ? got : len;
    s->ahead_end = got;
    memcpy(data, s->ahead, s->ahead_at);
    return (int)s->ahead_at;
}

void netclient_tls_attach(struct netclient_tls *s, struct platform_stream stream) {
    s->stream = stream;
    mbedtls_ssl_set_bio(&s->ssl, s, tls_send, tls_recv, nullptr);
}

void netclient_tls_begin(struct netclient_tls *s, uint64_t ms) {
    s->deadline = ms == 0 ? 0 : platform_timer_ms() + ms;
    if (s->deadline == 0 && ms != 0) {
        s->deadline = 1;
    }
    s->io_failed = false;
}

// Why mbedTLS's r ended the operation, in *why and err.
static void tls_failed(struct netclient_tls *s, int r, bool handshake, enum netclient_tls_failure *why,
                       struct error *err) {
    if (s->io_failed) {
        *why = s->io_why;
        *err = s->io_err;
        return;
    }
    if (r == MBEDTLS_ERR_SSL_CONN_EOF) {
        *why = netclient_tls_dropped;
        error_set(err, "the connection closed during the TLS handshake");
        return;
    }
    uint32_t flags = mbedtls_ssl_get_verify_result(&s->ssl);
    if (handshake && (r == MBEDTLS_ERR_X509_CERT_VERIFY_FAILED || r == MBEDTLS_ERR_SSL_BAD_CERTIFICATE) &&
        flags != 0 && flags != (uint32_t)-1) {
        *why = netclient_tls_certificate;
        struct buf words;
        buf_init(&words, alloc_heap());
        netclient_tls_verify_words(&words, (long)flags, str_from(mbedtls_ssl_get_hostname(&s->ssl)));
        error_set(err, "%.*s", NETCLIENT_S(buf_str(&words)));
        buf_drop(&words);
        return;
    }
    *why = netclient_tls_handshake;
    if (r == MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE) {
        error_set(err, "the server ended TLS with an alert");
    } else {
        error_set(err, "TLS failed: mbedTLS said -0x%04x", (unsigned)-r);
    }
}

// --- The stream -------------------------------------------------------------------------------------

enum status netclient_tls_open(struct platform_stream stream, str host, const struct netclient_tls_trust *trust,
                               uint64_t ms, struct netclient_tls **out, enum netclient_tls_failure *why,
                               struct error *err) {
    *out = nullptr;
    struct netclient_tls *s = ALLOC_ZEROED(alloc_heap(), struct netclient_tls, 1);
    s->trust = trust;
    mbedtls_ssl_init(&s->ssl);
    int r = mbedtls_ssl_setup(&s->ssl, &trust->config);
    if (r == 0) {
        struct buf name;
        buf_init(&name, alloc_heap());
        buf_put(&name, host);
        buf_put_byte(&name, '\0');
        r = mbedtls_ssl_set_hostname(&s->ssl, name.ptr);
        buf_drop(&name);
    }
    if (r != 0) {
        *why = netclient_tls_handshake;
        error_set(err, "TLS couldn't start: mbedTLS said -0x%04x", (unsigned)-r);
        netclient_tls_free(s);
        return status_failed;
    }
    mbedtls_ssl_set_verify(&s->ssl, tls_verify, s);
    netclient_tls_attach(s, stream);
    netclient_tls_begin(s, ms);
    do {
        r = mbedtls_ssl_handshake(&s->ssl);
    } while (!s->io_failed && (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE));
    if (r != 0) {
        tls_failed(s, r, true, why, err);
        netclient_tls_free(s);
        return status_failed;
    }
    s->open = true;
    *out = s;
    return status_ok;
}

enum status netclient_tls_read(struct netclient_tls *s, void *buffer, size_t cap, uint64_t ms, size_t *got,
                               enum netclient_tls_failure *why, struct error *err) {
    *got = 0;
    if (cap == 0) {
        return status_ok;
    }
    netclient_tls_begin(s, ms);
    for (;;) {
        int r = mbedtls_ssl_read(&s->ssl, buffer, cap);
        if (r > 0) {
            *got = (size_t)r;
            return status_ok;
        }
        // The end: the server's close_notify, or the connection closed without one, as some
        // servers do; what came is all there is either way.
        if (r == 0 || r == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY || r == MBEDTLS_ERR_SSL_CONN_EOF) {
            return status_ok;
        }
        // A TLS 1.3 session ticket, or a record with no data for the caller: read on.
        if (!s->io_failed && (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE ||
                              r == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET)) {
            continue;
        }
        s->broken = s->broken || !s->io_failed || s->io_why != netclient_tls_timed_out;
        tls_failed(s, r, false, why, err);
        return status_failed;
    }
}

enum status netclient_tls_write(struct netclient_tls *s, str bytes, uint64_t ms, enum netclient_tls_failure *why,
                                struct error *err) {
    netclient_tls_begin(s, ms);
    size_t at = 0;
    while (at < bytes.len) {
        int r = mbedtls_ssl_write(&s->ssl, (const unsigned char *)&bytes.ptr[at], bytes.len - at);
        if (!s->io_failed && (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE ||
                              r == MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET)) {
            continue;
        }
        if (r <= 0) {
            s->broken = true;
            tls_failed(s, r, false, why, err);
            return status_failed;
        }
        at = netclient_plus(at, (size_t)r);
    }
    return status_ok;
}

void netclient_tls_end(struct netclient_tls *s, uint64_t ms) {
    if (s->broken || !s->open) {
        return;
    }
    netclient_tls_begin(s, ms);
    (void)mbedtls_ssl_close_notify(&s->ssl);
    s->broken = true; // nothing is written after it
}

void netclient_tls_free(struct netclient_tls *s) {
    if (s == nullptr) {
        return;
    }
    mbedtls_ssl_free(&s->ssl);
    ALLOC_DROP(alloc_heap(), s, 1);
}
