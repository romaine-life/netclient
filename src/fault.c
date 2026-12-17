// What went wrong with an attempt, in the words Go's net/http used for it, and whether it is a
// network failure that may pass (the Rust's fault.rs).
#include "netclient_internal.h"

#include <stdarg.h>
#include <stdckdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

str netclient_error_text(const struct netclient_error *e) {
    return error_text(&e->text);
}

str netclient_error_detail(const struct netclient_error *e) {
    str t = error_text(&e->text);
    return str_slice(t, e->detail_at <= t.len ? e->detail_at : t.len, t.len);
}

str netclient_error_last(const struct netclient_error *e) {
    str t = error_text(&e->text);
    return str_slice(t, e->last_at <= t.len ? e->last_at : t.len, t.len);
}

// Go's transient: whether the words of an "other" failure say the connection broke.
static bool other_transient(str text) {
    static const char *const passing[] = {
        "connection reset", "forcibly closed", "broken pipe", "TLS handshake timeout", "server closed idle connection",
        "use of closed network connection",
    };
    for (size_t i = 0; i < sizeof passing / sizeof passing[0]; i++) {
        if (str_find(text, str_from(passing[i])) < text.len) {
            return true;
        }
    }
    return false;
}

static void fault_flags(struct netclient_error *e) {
    switch (e->fault) {
    case netclient_fault_tls_timeout:
    case netclient_fault_header_timeout:
        e->timeout = true;
        e->transient = true;
        break;
    case netclient_fault_tls:
        e->timeout = false;
        e->transient = false;
        break;
    case netclient_fault_other:
        e->timeout = false;
        e->transient = other_transient(netclient_error_detail(e));
        break;
    case netclient_fault_dial:
    case netclient_fault_io:
    case netclient_fault_lookup:
    case netclient_fault_eof:
    case netclient_fault_unexpected_eof:
    case netclient_fault_stall:
        e->timeout = false;
        e->transient = true;
        break;
    case netclient_fault_ended:
    case netclient_fault_gave_up:
        // Set by their own makers.
        break;
    }
}

void netclient_fault(struct netclient_error *e, enum netclient_fault kind, const char *format, ...) {
    memset(e, 0, sizeof *e);
    va_list args;
    va_start(args, format);
    vsnprintf(e->text.text, sizeof e->text.text, format, args);
    va_end(args);
    e->fault = kind;
    fault_flags(e);
}

void netclient_fault_timeout(struct netclient_error *e, bool timeout) {
    e->timeout = timeout;
}

void netclient_set_ended(struct netclient_error *e, enum netclient_ended why) {
    str words = netclient_ended_text(why);
    netclient_fault(e, netclient_fault_ended, "%.*s", NETCLIENT_S(words));
    e->ended = why;
    // Go checks the caller's context before it asks: nothing retries past it.
    e->transient = false;
    e->timeout = why == netclient_ended_deadline;
}

void netclient_set_stall(struct netclient_error *e, str host, uint64_t idle_ms) {
    struct buf d;
    buf_init(&d, alloc_heap());
    netclient_duration(&d, idle_ms);
    netclient_fault(e, netclient_fault_stall, "no data from %.*s for %.*s", NETCLIENT_S(host), NETCLIENT_S(buf_str(&d)));
    buf_drop(&d);
    snprintf(e->host, sizeof e->host, "%.*s", NETCLIENT_S(host));
    e->ms = idle_ms;
}

static void gave_up_words(struct netclient_error *e, str host, uint64_t tried_ms, str last) {
    struct buf d;
    buf_init(&d, alloc_heap());
    netclient_godur(&d, netclient_godur_round(tried_ms * 1'000'000));
    error_set(&e->text, "gave up on %.*s after %.*s of retrying a slow or failing link: ", NETCLIENT_S(host), NETCLIENT_S(buf_str(&d)));
    buf_drop(&d);
    e->last_at = strlen(e->text.text);
    snprintf(&e->text.text[e->last_at], sizeof e->text.text - e->last_at, "%.*s", NETCLIENT_S(last));
    snprintf(e->host, sizeof e->host, "%.*s", NETCLIENT_S(host));
    e->ms = tried_ms;
    e->fault = netclient_fault_gave_up;
}

void netclient_set_gave_up(struct netclient_error *e, str host, uint64_t tried_ms, const struct netclient_error *last) {
    struct netclient_error before = *last;
    memset(e, 0, sizeof *e);
    gave_up_words(e, host, tried_ms, netclient_error_detail(&before));
    e->last_fault = before.fault;
    e->transient = before.transient;
    e->timeout = false;
}

void netclient_gave_up(struct netclient_error *e, str host, uint64_t tried_ms, str last) {
    // The words are copied first: last may be e's own.
    char copy[sizeof e->text.text];
    snprintf(copy, sizeof copy, "%.*s", NETCLIENT_S(last));
    memset(e, 0, sizeof *e);
    gave_up_words(e, host, tried_ms, str_from(copy));
    e->last_fault = netclient_fault_other;
    e->transient = other_transient(str_from(copy));
}

void netclient_fault_call(struct netclient_error *e, str op, str url) {
    char detail[sizeof e->text.text];
    snprintf(detail, sizeof detail, "%s", &e->text.text[e->detail_at]);
    struct buf quoted;
    buf_init(&quoted, alloc_heap());
    netclient_quote(&quoted, url);
    error_set(&e->text, "%.*s %.*s: ", NETCLIENT_S(op), NETCLIENT_S(buf_str(&quoted)));
    buf_drop(&quoted);
    size_t at = strlen(e->text.text);
    snprintf(&e->text.text[at], sizeof e->text.text - at, "%s", detail);
    if (e->fault == netclient_fault_gave_up) {
        e->last_at = e->last_at - e->detail_at + at;
    }
    e->detail_at = at;
}

void netclient_fault_short(struct buf *out, const struct netclient_error *e) {
    str d = netclient_error_detail(e);
    size_t start = out->len;
    bool space = false;
    for (size_t i = 0; i < d.len; i++) {
        char ch = d.ptr[i];
        bool white = ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\v' || ch == '\f';
        if (white) {
            space = out->len > start;
            continue;
        }
        if (space) {
            buf_put_byte(out, ' ');
            space = false;
        }
        buf_put_byte(out, ch);
    }
    if (out->len - start > 160) {
        size_t end = start + 157;
        // Back to a character's first byte.
        while (end > start && ((unsigned char)out->ptr[end] & 0xC0) == 0x80) {
            end--;
        }
        out->len = end;
        buf_put(out, STR("..."));
    }
}

// The length of the UTF-8 character at s[i], and its code point; 0 for a byte that starts none.
static size_t utf8_at(str s, size_t i, uint32_t *cp) {
    unsigned char b = (unsigned char)s.ptr[i];
    size_t n = b < 0x80 ? 1 : (b >> 5) == 6 ? 2 : (b >> 4) == 14 ? 3 : (b >> 3) == 30 ? 4 : 0;
    if (n == 0 || n > s.len - i) {
        return 0;
    }
    uint32_t v = n == 1 ? b : n == 2 ? b & 0x1Fu : n == 3 ? b & 0x0Fu : b & 0x07u;
    for (size_t k = 1; k < n; k++) {
        unsigned char c = (unsigned char)s.ptr[i + k];
        if ((c & 0xC0) != 0x80) {
            return 0;
        }
        v = (v << 6) | (c & 0x3Fu);
    }
    static const uint32_t least[] = {0, 0, 0x80, 0x800, 0x10000};
    if (v < least[n] || v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF)) {
        return 0;
    }
    *cp = v;
    return n;
}

void netclient_quote(struct buf *out, str s) {
    buf_put_byte(out, '"');
    for (size_t i = 0; i < s.len;) {
        uint32_t cp = 0;
        size_t n = utf8_at(s, i, &cp);
        if (n == 0) {
            buf_format(out, "\\x%02x", (unsigned)(unsigned char)s.ptr[i]);
            i++;
            continue;
        }
        switch (cp) {
        case '"':
            buf_put(out, STR("\\\""));
            break;
        case '\\':
            buf_put(out, STR("\\\\"));
            break;
        case '\a':
            buf_put(out, STR("\\a"));
            break;
        case '\b':
            buf_put(out, STR("\\b"));
            break;
        case '\f':
            buf_put(out, STR("\\f"));
            break;
        case '\n':
            buf_put(out, STR("\\n"));
            break;
        case '\r':
            buf_put(out, STR("\\r"));
            break;
        case '\t':
            buf_put(out, STR("\\t"));
            break;
        case '\v':
            buf_put(out, STR("\\v"));
            break;
        default:
            // Control characters as Go escapes them; everything else printable as it is.
            if (cp < 0x20 || cp == 0x7F) {
                buf_format(out, "\\x%02x", (unsigned)cp);
            } else if (cp >= 0x80 && cp < 0xA0) {
                buf_format(out, "\\u%04x", (unsigned)cp);
            } else {
                buf_put(out, str_slice(s, i, n));
            }
            break;
        }
        i += n;
    }
    buf_put_byte(out, '"');
}

// --- Sizes ---

size_t netclient_plus(size_t a, size_t b) {
    size_t r;
    if (ckd_add(&r, a, b)) {
        fault("netclient: %zu + %zu overflows", a, b);
    }
    return r;
}

size_t netclient_minus(size_t a, size_t b) {
    size_t r;
    if (ckd_sub(&r, a, b)) {
        fault("netclient: %zu - %zu is below zero", a, b);
    }
    return r;
}

size_t netclient_times(size_t a, size_t b) {
    size_t r;
    if (ckd_mul(&r, a, b)) {
        fault("netclient: %zu * %zu overflows", a, b);
    }
    return r;
}

// --- curl's failures in Go's words ---

// Go's "a.b.c.d:port" or "[v6]:port".
static void address(struct buf *out, const char *ip, long port) {
    if (strchr(ip, ':') != nullptr) {
        buf_format(out, "[%s]:%ld", ip, port);
    } else {
        buf_format(out, "%s:%ld", ip, port);
    }
}

// The address a dial meant: where curl connected, or else the URL's host and its port (a failed
// connect leaves curl's empty).
static void dialed(struct buf *out, CURLU *url, const char *ip, long port, str host) {
    if (ip != nullptr && ip[0] != '\0') {
        address(out, ip, port);
        return;
    }
    char *p = nullptr;
    long url_port = 0;
    if (curl_url_get(url, CURLUPART_PORT, &p, CURLU_DEFAULT_PORT) == CURLUE_OK && p != nullptr) {
        url_port = strtol(p, nullptr, 10);
    }
    curl_free(p);
    struct buf h;
    buf_init(&h, out->a);
    buf_put(&h, host);
    buf_put_byte(&h, '\0');
    address(out, h.ptr, url_port);
    buf_drop(&h);
}

// curl's failure as Go words it. in_body is a failure part-way through an answer.
void netclient_transfer_fault(struct netclient_transfer *t, CURLcode code, bool in_body, struct netclient_error *err) {
    struct allocator *a = t->a;
    struct buf host, words, ends;
    buf_init(&host, a);
    buf_init(&words, a);
    buf_init(&ends, a);
    netclient_url_host(&host, t->url);
    long os = 0;
    (void)curl_easy_getinfo(t->easy, CURLINFO_OS_ERRNO, &os);
    char *peer_ip = nullptr, *local_ip = nullptr;
    long peer_port = 0, local_port = 0;
    (void)curl_easy_getinfo(t->easy, CURLINFO_PRIMARY_IP, &peer_ip);
    (void)curl_easy_getinfo(t->easy, CURLINFO_PRIMARY_PORT, &peer_port);
    (void)curl_easy_getinfo(t->easy, CURLINFO_LOCAL_IP, &local_ip);
    (void)curl_easy_getinfo(t->easy, CURLINFO_LOCAL_PORT, &local_port);
    curl_off_t connect = 0;
    (void)curl_easy_getinfo(t->easy, CURLINFO_CONNECT_TIME_T, &connect);
    const char *said = t->errbuf[0] != '\0' ? t->errbuf : curl_easy_strerror(code);
    bool peer_known = peer_ip != nullptr && peer_ip[0] != '\0';
    // curl's codes are many and outside ours: the ones Go has words for, then curl's own.
    if (t->pipe_failed && code == CURLE_COULDNT_CONNECT) {
        // As Go's os error for a pipe that wouldn't open.
        netclient_fault(err, netclient_fault_dial, "open %s: %s", t->call->client->unix_socket.ptr, t->pipe_err.text);
    } else if (code == CURLE_COULDNT_RESOLVE_HOST) {
        bool none = netclient_os_no_such_name(buf_str(&host));
        netclient_fault(err, netclient_fault_lookup, "dial tcp: lookup %.*s: %s", NETCLIENT_S(buf_str(&host)),
                        none ? "no such host" : "no DNS server answers for it");
        err->transient = !none; // a name that doesn't exist is no failing link
    } else if (code == CURLE_COULDNT_CONNECT) {
        dialed(&ends, t->url, peer_ip, peer_port, buf_str(&host));
        netclient_os_reason(&words, os);
        netclient_fault(err, netclient_fault_dial, "dial tcp %.*s: %s: %.*s", NETCLIENT_S(buf_str(&ends)), netclient_connect_op,
                        NETCLIENT_S(buf_str(&words)));
        netclient_fault_timeout(err, netclient_os_timeout(os));
    } else if (code == CURLE_OPERATION_TIMEDOUT) {
        if (!peer_known) {
            netclient_fault(err, netclient_fault_dial, "dial tcp: lookup %.*s: i/o timeout", NETCLIENT_S(buf_str(&host)));
            netclient_fault_timeout(err, true);
        } else if (connect == 0) {
            dialed(&ends, t->url, peer_ip, peer_port, buf_str(&host));
            netclient_fault(err, netclient_fault_dial, "dial tcp %.*s: i/o timeout", NETCLIENT_S(buf_str(&ends)));
            netclient_fault_timeout(err, true);
        } else {
            netclient_fault(err, netclient_fault_tls_timeout, "net/http: TLS handshake timeout");
        }
    } else if (code == CURLE_PEER_FAILED_VERIFICATION) {
        long flags = 0;
        (void)curl_easy_getinfo(t->easy, CURLINFO_SSL_VERIFYRESULT, &flags);
        netclient_tls_verify_words(&words, flags, buf_str(&host));
        netclient_fault(err, netclient_fault_tls, "tls: failed to verify certificate: %.*s", NETCLIENT_S(buf_str(&words)));
    } else if (code == CURLE_SSL_CONNECT_ERROR) {
        netclient_fault(err, netclient_fault_tls, "tls: %s", said);
    } else if (code == CURLE_SSL_CACERT_BADFILE) {
        netclient_fault(err, netclient_fault_other, "cannot use the system's certificates: %s", said);
    } else if (code == CURLE_GOT_NOTHING || ((code == CURLE_RECV_ERROR || code == CURLE_SEND_ERROR) && os == 0)) {
        // The other end closed it.
        netclient_fault(err, in_body ? netclient_fault_unexpected_eof : netclient_fault_eof, in_body ? "unexpected EOF" : "EOF");
    } else if (code == CURLE_PARTIAL_FILE) {
        netclient_fault(err, netclient_fault_unexpected_eof, "unexpected EOF");
    } else if (code == CURLE_RECV_ERROR || code == CURLE_SEND_ERROR) {
        if (peer_known && local_ip != nullptr && local_ip[0] != '\0') {
            buf_put_byte(&ends, ' ');
            address(&ends, local_ip, local_port);
            buf_put(&ends, STR("->"));
            address(&ends, peer_ip, peer_port);
        }
        netclient_os_reason(&words, os);
        netclient_fault(err, netclient_fault_io, "%s tcp%.*s: %s: %.*s", code == CURLE_SEND_ERROR ? "write" : "read",
                        NETCLIENT_S(buf_str(&ends)), code == CURLE_SEND_ERROR ? netclient_write_op : netclient_read_op,
                        NETCLIENT_S(buf_str(&words)));
        netclient_fault_timeout(err, netclient_os_timeout(os));
    } else if (code == CURLE_WEIRD_SERVER_REPLY || code == CURLE_UNSUPPORTED_PROTOCOL) {
        netclient_fault(err, netclient_fault_other, "net/http: malformed HTTP response: %s", said);
    } else if (code == CURLE_HTTP2 || code == CURLE_HTTP2_STREAM) {
        netclient_fault(err, netclient_fault_other, "http2: %s", said);
    } else {
        netclient_fault(err, netclient_fault_other, "%s", said);
    }
    buf_drop(&host);
    buf_drop(&words);
    buf_drop(&ends);
}
