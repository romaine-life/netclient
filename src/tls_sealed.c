// A stream sealed by TLS between two ends that know each other by keys of their own (netclient.h): mbedTLS
// 1.3 alone, under it two buffers in memory in place of the socket. So TLS's state is locked only while it
// works, never over a wait for the network: one thread can wait to read while others write, and two ends
// that both write never wait for each other.
#define MBEDTLS_THREADING_C
#define MBEDTLS_THREADING_ALT
#include "tls_internal.h"
#undef MBEDTLS_THREADING_C
#undef MBEDTLS_THREADING_ALT

#include <mbedtls/platform_util.h>
#include <string.h>

#include <platform/core.h>
#include <platform/thread.h>

struct netclient_sealed {
    struct platform_stream stream;
    struct platform_mutex sending; // one writer at a time, so that what TLS makes goes out in order
    struct platform_mutex lock;    // TLS's state, and in and out
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config config;
    mbedtls_x509_crt cert; // the listening end's, made for this one stream
    mbedtls_pk_context key;
    struct buf in; // come and not yet taken by TLS, from at on
    size_t at;
    struct buf out; // made by TLS and not yet sent
    uint8_t binding[NETCLIENT_SEALED_BINDING];
};

static int sealed_out(void *ctx, const unsigned char *data, size_t len) {
    struct netclient_sealed *s = ctx;
    buf_put(&s->out, (str){(const char *)data, len});
    return (int)len;
}

static int sealed_in(void *ctx, unsigned char *data, size_t len) {
    struct netclient_sealed *s = ctx;
    size_t n = s->in.len - s->at;
    if (n == 0) {
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    n = n < len ? n : len;
    memcpy(data, &s->in.ptr[s->at], n);
    s->at += n;
    if (s->at == s->in.len) {
        buf_clear(&s->in);
        s->at = 0;
    }
    return (int)n;
}

// What is left of an operation's time, given to platform's calls: false when there is none.
static bool sealed_left(uint64_t deadline, uint64_t *ms, enum platform_stream_failure *why, struct error *err) {
    uint64_t now = platform_timer_ms();
    if (now >= deadline) {
        *why = platform_stream_timed_out;
        error_set(err, "i/o timeout");
        return false;
    }
    *ms = deadline - now;
    return true;
}

// Sends what TLS has made. With sending held.
static bool sealed_flush(struct netclient_sealed *s, uint64_t deadline, enum platform_stream_failure *why,
                         struct error *err) {
    struct buf out;
    platform_mutex_lock(&s->lock);
    out = s->out;
    buf_init(&s->out, alloc_heap());
    platform_mutex_unlock(&s->lock);
    uint64_t ms = 0;
    size_t sent = 0;
    bool ok = out.len == 0 || (sealed_left(deadline, &ms, why, err) &&
                               platform_stream_write_within(s->stream, buf_str(&out), ms, &sent, why, err) == status_ok);
    buf_drop(&out);
    return ok;
}

// Waits for more from the network. *got 0 at its end.
static bool sealed_fill(struct netclient_sealed *s, uint64_t deadline, size_t *got, enum platform_stream_failure *why,
                        struct error *err) {
    char chunk[16'384];
    uint64_t ms = 0;
    if (!sealed_left(deadline, &ms, why, err) ||
        platform_stream_read_within(s->stream, chunk, sizeof chunk, ms, got, why, err) != status_ok) {
        return false;
    }
    platform_mutex_lock(&s->lock);
    buf_put(&s->in, (str){chunk, *got});
    platform_mutex_unlock(&s->lock);
    return true;
}

static void sealed_refused(int r, enum platform_stream_failure *why, struct error *err) {
    *why = platform_stream_other;
    error_set(err, "it didn't speak TLS 1.3 as it should: mbedTLS said -0x%04x", netclient_tls_code(r));
}

// TLS's settings. The listening end shows a certificate of a key made here and now, which says nothing of
// who it is, and the other end looks at none of it: the callers prove that over the binding.
STATUS static enum status sealed_setup(struct netclient_sealed *s, bool listening, struct error *err) {
    int r = mbedtls_ssl_config_defaults(&s->config, listening ? MBEDTLS_SSL_IS_SERVER : MBEDTLS_SSL_IS_CLIENT,
                                        MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    mbedtls_ssl_conf_min_tls_version(&s->config, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_max_tls_version(&s->config, MBEDTLS_SSL_VERSION_TLS1_3);
    mbedtls_ssl_conf_tls13_key_exchange_modes(&s->config, MBEDTLS_SSL_TLS1_3_KEY_EXCHANGE_MODE_EPHEMERAL);
    mbedtls_ssl_conf_authmode(&s->config, MBEDTLS_SSL_VERIFY_NONE);
    if (r == 0 && listening) {
        struct buf cert, key;
        buf_init(&cert, alloc_heap());
        buf_init(&key, alloc_heap());
        enum status made = netclient_tls_identity_new(STR("sealed"), &cert, &key, err);
        if (made == status_ok) {
            r = netclient_tls_parse(&s->cert, buf_str(&cert));
            r = r == 0 ? netclient_tls_parse_key(&s->key, buf_str(&key)) : r;
            r = r == 0 ? mbedtls_ssl_conf_own_cert(&s->config, &s->cert, &s->key) : r;
            mbedtls_platform_zeroize(key.ptr, key.len);
        }
        buf_drop(&key);
        buf_drop(&cert);
        if (made != status_ok) {
            return status_failed;
        }
    }
    if (r == 0) {
        r = mbedtls_ssl_setup(&s->ssl, &s->config);
    }
    if (r == 0 && !listening) {
        r = mbedtls_ssl_set_hostname(&s->ssl, nullptr); // it is asked for by no name
    }
    if (r != 0) {
        error_set(err, "TLS couldn't start: mbedTLS said -0x%04x", netclient_tls_code(r));
        return status_failed;
    }
    mbedtls_ssl_set_bio(&s->ssl, s, sealed_out, sealed_in, nullptr);
    return status_ok;
}

STATUS static enum status sealed_handshake(struct netclient_sealed *s, uint64_t deadline, struct error *err) {
    enum platform_stream_failure why = platform_stream_other;
    for (;;) {
        int r = mbedtls_ssl_handshake(&s->ssl);
        if (!sealed_flush(s, deadline, &why, err)) { // an alert too
            return status_failed;
        }
        if (r == 0) {
            break;
        }
        if (r != MBEDTLS_ERR_SSL_WANT_READ && r != MBEDTLS_ERR_SSL_WANT_WRITE) {
            sealed_refused(r, &why, err);
            return status_failed;
        }
        size_t got = 0;
        if (!sealed_fill(s, deadline, &got, &why, err)) {
            return status_failed;
        }
        if (got == 0) {
            error_set(err, "it closed the connection during the TLS handshake");
            return status_failed;
        }
    }
    static const char label[] = "EXPORTER-Channel-Binding"; // RFC 9266
    int r = mbedtls_ssl_export_keying_material(&s->ssl, s->binding, sizeof s->binding, label, sizeof label - 1, nullptr,
                                               0, 1);
    if (r != 0) {
        error_set(err, "TLS gave no binding: mbedTLS said -0x%04x", netclient_tls_code(r));
    }
    return r == 0 ? status_ok : status_failed;
}

enum status netclient_sealed_open(struct platform_stream stream, bool listening, uint64_t ms,
                                  struct netclient_sealed **out, struct error *err) {
    *out = nullptr;
    if (netclient_crypto_start(err) != status_ok) {
        return status_failed;
    }
    struct netclient_sealed *s = ALLOC_ZEROED(alloc_heap(), struct netclient_sealed, 1);
    s->stream = stream;
    platform_mutex_init(&s->sending);
    platform_mutex_init(&s->lock);
    mbedtls_ssl_init(&s->ssl);
    mbedtls_ssl_config_init(&s->config);
    mbedtls_x509_crt_init(&s->cert);
    mbedtls_pk_init(&s->key);
    buf_init(&s->in, alloc_heap());
    buf_init(&s->out, alloc_heap());
    if (sealed_setup(s, listening, err) != status_ok ||
        sealed_handshake(s, platform_timer_ms() + ms, err) != status_ok) {
        netclient_sealed_free(s);
        return status_failed;
    }
    *out = s;
    return status_ok;
}

void netclient_sealed_free(struct netclient_sealed *s) {
    if (s == nullptr) {
        return;
    }
    mbedtls_ssl_free(&s->ssl);
    mbedtls_ssl_config_free(&s->config);
    mbedtls_x509_crt_free(&s->cert);
    mbedtls_pk_free(&s->key);
    buf_drop(&s->in);
    buf_drop(&s->out);
    platform_mutex_finish(&s->lock);
    platform_mutex_finish(&s->sending);
    ALLOC_DROP(alloc_heap(), s, 1);
}

const uint8_t *netclient_sealed_binding(const struct netclient_sealed *s) {
    return s->binding;
}

enum status netclient_sealed_read(struct netclient_sealed *s, void *buffer, size_t cap, uint64_t ms, size_t *got,
                                  enum platform_stream_failure *why, struct error *err) {
    const uint64_t deadline = platform_timer_ms() + ms;
    for (;;) {
        *got = 0;
        platform_mutex_lock(&s->lock);
        int r = mbedtls_ssl_read(&s->ssl, buffer, cap);
        platform_mutex_unlock(&s->lock);
        if (r >= 0) {
            *got = (size_t)r;
            return status_ok;
        }
        if (r == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
            return status_ok;
        }
        if (r == MBEDTLS_ERR_SSL_WANT_READ) {
            size_t more = 0;
            if (!sealed_fill(s, deadline, &more, why, err)) {
                return status_failed;
            }
            if (more == 0) {
                return status_ok;
            }
        } else if (r != MBEDTLS_ERR_SSL_WANT_WRITE && r != MBEDTLS_ERR_SSL_RECEIVED_NEW_SESSION_TICKET) {
            sealed_refused(r, why, err);
            return status_failed;
        }
    }
}

enum status netclient_sealed_write(struct netclient_sealed *s, str bytes, uint64_t ms,
                                   enum platform_stream_failure *why, struct error *err) {
    const uint64_t deadline = platform_timer_ms() + ms;
    platform_mutex_lock(&s->sending);
    bool ok = true;
    for (size_t at = 0; ok && at < bytes.len;) {
        platform_mutex_lock(&s->lock);
        int r = mbedtls_ssl_write(&s->ssl, (const unsigned char *)&bytes.ptr[at], bytes.len - at);
        platform_mutex_unlock(&s->lock);
        if (r > 0) {
            at += (size_t)r;
            ok = sealed_flush(s, deadline, why, err);
        } else {
            sealed_refused(r, why, err); // memory never makes it wait
            ok = false;
        }
    }
    platform_mutex_unlock(&s->sending);
    return ok ? status_ok : status_failed;
}
