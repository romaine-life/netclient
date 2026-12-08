// house: counter
// One attempt of a request (the Rust's conn.rs): connecting within the dial limit (TLS included,
// as Go bounds its handshake by it too), waiting for the headers within the header limit, and the
// body as it arrives. Each attempt is a curl transfer driven on the calling thread by a multi
// handle of its own, so a cancel (and a test's clock) can wake its wait; the client's share keeps
// connections open between calls to the same host, as Go's transport keeps them.
//
// The request is written as Go's transport writes it: Go's User-Agent unless the caller set one
// (Go-http-client/2.0 over HTTP/2, chosen once the connection's ALPN is known), a Content-Length
// for a body (and a zero one for a POST, PUT or PATCH with none), gzip asked for unless the caller
// set an encoding or a range, and none of curl's own Accept, Expect or form Content-Type.
#include "netclient_internal.h"

// mbedTLS's headers are read with the settings it is built with (outside.pin): its threads as
// tls_threads.c hands them over.
#define MBEDTLS_THREADING_C
#define MBEDTLS_THREADING_ALT
#include <mbedtls/ssl.h>
#include <mbedtls/x509.h>
#undef MBEDTLS_THREADING_C
#undef MBEDTLS_THREADING_ALT

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

bool netclient_retry_status(uint16_t status) {
    return status >= 502 && status <= 504;
}

// The reason a standard status has, as Go's StatusText words it.
static const char *standard_reason(uint16_t code) {
    static const struct {
        uint16_t code;
        const char *text;
    } reasons[] = {
        {100, "Continue"},
        {101, "Switching Protocols"},
        {102, "Processing"},
        {103, "Early Hints"},
        {200, "OK"},
        {201, "Created"},
        {202, "Accepted"},
        {203, "Non-Authoritative Information"},
        {204, "No Content"},
        {205, "Reset Content"},
        {206, "Partial Content"},
        {207, "Multi-Status"},
        {208, "Already Reported"},
        {226, "IM Used"},
        {300, "Multiple Choices"},
        {301, "Moved Permanently"},
        {302, "Found"},
        {303, "See Other"},
        {304, "Not Modified"},
        {305, "Use Proxy"},
        {307, "Temporary Redirect"},
        {308, "Permanent Redirect"},
        {400, "Bad Request"},
        {401, "Unauthorized"},
        {402, "Payment Required"},
        {403, "Forbidden"},
        {404, "Not Found"},
        {405, "Method Not Allowed"},
        {406, "Not Acceptable"},
        {407, "Proxy Authentication Required"},
        {408, "Request Timeout"},
        {409, "Conflict"},
        {410, "Gone"},
        {411, "Length Required"},
        {412, "Precondition Failed"},
        {413, "Request Entity Too Large"},
        {414, "Request URI Too Long"},
        {415, "Unsupported Media Type"},
        {416, "Requested Range Not Satisfiable"},
        {417, "Expectation Failed"},
        {418, "I'm a teapot"},
        {421, "Misdirected Request"},
        {422, "Unprocessable Entity"},
        {423, "Locked"},
        {424, "Failed Dependency"},
        {425, "Too Early"},
        {426, "Upgrade Required"},
        {428, "Precondition Required"},
        {429, "Too Many Requests"},
        {431, "Request Header Fields Too Large"},
        {451, "Unavailable For Legal Reasons"},
        {500, "Internal Server Error"},
        {501, "Not Implemented"},
        {502, "Bad Gateway"},
        {503, "Service Unavailable"},
        {504, "Gateway Timeout"},
        {505, "HTTP Version Not Supported"},
        {506, "Variant Also Negotiates"},
        {507, "Insufficient Storage"},
        {508, "Loop Detected"},
        {510, "Not Extended"},
        {511, "Network Authentication Required"},
    };
    for (size_t i = 0; i < sizeof reasons / sizeof reasons[0]; i++) {
        if (reasons[i].code == code) {
            return reasons[i].text;
        }
    }
    return "";
}

void netclient_status_line(struct buf *out, uint16_t status, str reason) {
    if (reason.len > 0) {
        buf_format(out, "%u %.*s", (unsigned)status, NETCLIENT_S(reason));
    } else {
        buf_format(out, "%u %s", (unsigned)status, standard_reason(status));
    }
}

bool netclient_heads_get(const struct netclient_heads *h, str name, str *value) {
    str all = buf_str(&h->text);
    for (size_t i = 0; i < h->len; i++) {
        if (netclient_same_name(str_slice(all, h->items[i].name_at, h->items[i].name_len), name)) {
            *value = str_slice(all, h->items[i].value_at, h->items[i].value_len);
            return true;
        }
    }
    return false;
}

static void heads_add(struct netclient_heads *h, str name, str value) {
    if (h->len == h->cap) {
        size_t cap = h->cap == 0 ? 16 : h->cap * 2;
        h->items = NETCLIENT_GROW(h->text.a, h->items, h->cap, cap);
        h->cap = cap;
    }
    size_t at = h->text.len;
    buf_put(&h->text, name);
    buf_put(&h->text, value);
    h->items[h->len].name_at = at;
    h->items[h->len].name_len = name.len;
    h->items[h->len].value_at = at + name.len;
    h->items[h->len].value_len = value.len;
    h->len++;
}

static bool trimmed_byte(char ch) {
    return ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n';
}

static str trim(str s) {
    while (s.len > 0 && trimmed_byte(s.ptr[0])) {
        s = str_slice(s, 1, s.len - 1);
    }
    while (s.len > 0 && trimmed_byte(s.ptr[s.len - 1])) {
        s.len--;
    }
    return s;
}

// curl's header lines: a status line starts each block (a 1xx answer's, then the final one's), and
// an empty line ends it.
static size_t on_header(char *data, size_t size, size_t count, void *userdata) {
    struct netclient_transfer *t = userdata;
    str line = {data, size * count};
    if (str_starts_with(line, STR("HTTP/"))) {
        size_t sp = str_find(line, STR(" "));
        str rest = sp < line.len ? str_slice(line, sp + 1, line.len - sp - 1) : STR("");
        unsigned code = 0;
        size_t i = 0;
        while (i < rest.len && i < 3 && rest.ptr[i] >= '0' && rest.ptr[i] <= '9') {
            code = code * 10 + (unsigned)(rest.ptr[i] - '0');
            i++;
        }
        t->status = (uint16_t)code;
        buf_clear(&t->reason);
        buf_put(&t->reason, trim(str_slice(rest, i, rest.len - i)));
        buf_clear(&t->heads.text);
        t->heads.len = 0;
        t->heads_done = false;
        return line.len;
    }
    str content = trim(line);
    if (content.len == 0) {
        // The end of a block: a 1xx answer's headers are passed over, as Go's transport does.
        if (t->status >= 200 || t->status == 101) {
            t->heads_done = true;
        }
        return line.len;
    }
    size_t colon = str_find(content, STR(":"));
    if (colon < content.len) {
        heads_add(&t->heads, trim(str_slice(content, 0, colon)), trim(str_slice(content, colon + 1, content.len - colon - 1)));
    }
    return line.len;
}

static size_t on_body(char *data, size_t size, size_t count, void *userdata) {
    struct netclient_transfer *t = userdata;
    if (t->pending_at == t->pending.len) {
        buf_clear(&t->pending);
        t->pending_at = 0;
    }
    buf_put(&t->pending, (str){data, size * count});
    return size * count;
}

// The request goes out on a connection: from here some of it may reach the server. Go's
// User-Agent follows the protocol the connection's ALPN chose.
static int on_prerequest(void *clientp, char *conn_primary_ip, char *conn_local_ip, int conn_primary_port,
                         int conn_local_port) {
    (void)conn_primary_ip;
    (void)conn_local_ip;
    (void)conn_primary_port;
    (void)conn_local_port;
    struct netclient_transfer *t = clientp;
    t->sent = true;
    struct curl_tlssessioninfo *tls = nullptr;
    t->h2 = false;
    if (curl_easy_getinfo(t->easy, CURLINFO_TLS_SSL_PTR, &tls) == CURLE_OK && tls != nullptr &&
        tls->backend == CURLSSLBACKEND_MBEDTLS && tls->internals != nullptr) {
        const char *alpn = mbedtls_ssl_get_alpn_protocol(tls->internals);
        t->h2 = alpn != nullptr && strcmp(alpn, "h2") == 0;
    }
    if (!t->agent_set) {
        (void)curl_easy_setopt(t->easy, CURLOPT_USERAGENT, t->h2 ? "Go-http-client/2.0" : "Go-http-client/1.1");
    }
    return CURL_PREREQFUNC_OK;
}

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

// The certificate's refusal in Go's words, from mbedTLS's verify flags.
static void verify_words(struct buf *out, long flags, str host) {
    if ((flags & MBEDTLS_X509_BADCERT_NOT_TRUSTED) != 0) {
        buf_put(out, STR("x509: certificate signed by unknown authority"));
    } else if ((flags & (MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCERT_FUTURE)) != 0) {
        // Windows' verifier gives Go no detail, so its text ends at the colon.
#ifdef _WIN32
        buf_put(out, STR("x509: certificate has expired or is not yet valid: "));
#else
        buf_put(out, STR("x509: certificate has expired or is not yet valid"));
#endif
    } else if ((flags & MBEDTLS_X509_BADCERT_CN_MISMATCH) != 0) {
        buf_format(out, "x509: certificate is not valid for %.*s", NETCLIENT_S(host));
    } else {
        buf_format(out, "x509: certificate refused (mbedTLS flags 0x%lx)", flags);
    }
}

// curl's failure as Go words it. in_body is a failure part-way through an answer.
static void transfer_fault(struct netclient_transfer *t, CURLcode code, bool in_body, struct netclient_error *err) {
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
    if (code == CURLE_COULDNT_RESOLVE_HOST) {
        netclient_fault(err, netclient_fault_lookup, "dial tcp: lookup %.*s: no such host", NETCLIENT_S(buf_str(&host)));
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
        verify_words(&words, flags, buf_str(&host));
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

void netclient_transfer_free(struct netclient_transfer *t) {
    if (t == nullptr) {
        return;
    }
    if (t->watched) {
        if (t->call->cancel != nullptr) {
            netclient_cancel_watch(t->call->cancel, t->multi, false);
        }
        struct netclient_clock *clock = t->call->client->clock;
        if (clock->fake) {
            clock->watch(clock, t->multi, false);
        }
    }
    if (t->multi != nullptr && t->easy != nullptr) {
        curl_multi_remove_handle(t->multi, t->easy);
    }
    if (t->easy != nullptr) {
        curl_easy_cleanup(t->easy);
    }
    if (t->multi != nullptr) {
        curl_multi_cleanup(t->multi);
    }
    curl_slist_free_all(t->list);
    if (t->url != nullptr) {
        curl_url_cleanup(t->url);
    }
    buf_drop(&t->reason);
    buf_drop(&t->heads.text);
    ALLOC_DROP(t->a, t->heads.items, t->heads.cap);
    buf_drop(&t->pending);
    ALLOC_DROP(t->a, t, 1);
}

// Ends the transfer where it is: its connection is closed, as Go's is with the answer it couldn't
// finish, and later reads find its end.
static void transfer_abort(struct netclient_transfer *t) {
    if (!t->done) {
        curl_multi_remove_handle(t->multi, t->easy);
        t->done = true;
        t->result = CURLE_OK;
    }
    t->pending_at = t->pending.len;
}

static struct curl_slist *list_add(struct curl_slist *list, struct allocator *a, str name, str value) {
    struct buf line;
    buf_init(&line, a);
    // "Name;" sends a header with an empty value; "Name:" would take curl's own away.
    buf_format(&line, value.len == 0 ? "%.*s;" : "%.*s: %.*s", NETCLIENT_S(name), NETCLIENT_S(value));
    buf_put_byte(&line, '\0');
    struct curl_slist *next = curl_slist_append(list, line.ptr);
    buf_drop(&line);
    if (next == nullptr) {
        fault("curl_slist_append: out of memory");
    }
    return next;
}

static struct curl_slist *list_raw(struct curl_slist *list, const char *line) {
    struct curl_slist *next = curl_slist_append(list, line);
    if (next == nullptr) {
        fault("curl_slist_append: out of memory");
    }
    return next;
}

// Test roots in place of the system's (tests_h2): set before the test's calls.
static struct buf test_roots;
static bool test_roots_set;

void netclient_test_roots(str pem) {
    if (test_roots_set) {
        buf_drop(&test_roots);
        test_roots_set = false;
    }
    if (pem.len > 0) {
        buf_init(&test_roots, alloc_heap());
        buf_put(&test_roots, pem);
        buf_put_byte(&test_roots, '\0');
        test_roots_set = true;
    }
}

// The transfer's settings, as Go's transport sends the request.
STATUS static enum status transfer_setup(struct netclient_transfer *t, const struct netclient_prepared *req, struct netclient_error *err) {
    struct netclient_client *c = t->call->client;
    CURL *e = t->easy;
    str method = buf_str(&req->method);
    // The first setting curl refused, by name.
    const char *refused = nullptr;
    CURLcode refused_why = CURLE_OK;
#define SET(option, value)                                                                                         \
    do {                                                                                                           \
        if (refused == nullptr) {                                                                                  \
            CURLcode set_ = curl_easy_setopt(e, option, value);                                                    \
            if (set_ != CURLE_OK) {                                                                                \
                refused = #option;                                                                                 \
                refused_why = set_;                                                                                \
            }                                                                                                      \
        }                                                                                                          \
    } while (0)
    SET(CURLOPT_CURLU, t->url);
    SET(CURLOPT_SHARE, c->share);
    SET(CURLOPT_NOSIGNAL, 1L);
    // No proxy: curl is built without one, as the Rust read none from the environment.
    SET(CURLOPT_CONNECTTIMEOUT_MS, (long)c->dial_ms);
    SET(CURLOPT_HTTP_VERSION, (long)CURL_HTTP_VERSION_2TLS);
    // Go's dialer starts the other address family 300 ms after the first.
    SET(CURLOPT_HAPPY_EYEBALLS_TIMEOUT_MS, 300L);
    // Keep-alive probes every 30 s, as Go's dialer sets them.
    SET(CURLOPT_TCP_KEEPALIVE, 1L);
    SET(CURLOPT_TCP_KEEPIDLE, 30L);
    SET(CURLOPT_TCP_KEEPINTVL, 30L);
    SET(CURLOPT_FOLLOWLOCATION, 0L);
    // gzip is unpacked by the body, only when it was asked for.
    SET(CURLOPT_HTTP_CONTENT_DECODING, 0L);
    SET(CURLOPT_ERRORBUFFER, t->errbuf);
    SET(CURLOPT_HEADERFUNCTION, on_header);
    SET(CURLOPT_HEADERDATA, t);
    SET(CURLOPT_WRITEFUNCTION, on_body);
    SET(CURLOPT_WRITEDATA, t);
    SET(CURLOPT_PREREQFUNCTION, on_prerequest);
    SET(CURLOPT_PREREQDATA, t);
#ifdef _WIN32
    SET(CURLOPT_OPENSOCKETFUNCTION, netclient_os_open_socket);
#endif
    // The certificates: a test's, or what the OS trusts.
    if (test_roots_set) {
        struct curl_blob blob = {.data = test_roots.ptr, .len = test_roots.len, .flags = CURL_BLOB_COPY};
        SET(CURLOPT_CAINFO_BLOB, &blob);
    } else {
        struct curl_blob blob = {.data = nullptr, .len = 0, .flags = CURL_BLOB_NOCOPY};
        const char *path = nullptr;
        struct error why;
        if (!netclient_os_roots(&blob, &path, &why)) {
            netclient_fault(err, netclient_fault_other, "cannot use the system's certificates: %s", why.text);
            return status_failed;
        }
        if (blob.data != nullptr) {
            SET(CURLOPT_CAINFO_BLOB, &blob);
        } else if (path != nullptr) {
            SET(CURLOPT_CAINFO, path);
        }
    }

    // The method and its body.
    bool body_method = str_eq(method, STR("POST")) || str_eq(method, STR("PUT")) || str_eq(method, STR("PATCH"));
    bool post_fields = req->has_body || body_method;
    if (str_eq(method, STR("HEAD"))) {
        SET(CURLOPT_NOBODY, 1L);
    } else if ((method.len == 0 || str_eq(method, STR("GET"))) && !post_fields) {
        SET(CURLOPT_HTTPGET, 1L);
    } else {
        if (post_fields) {
            SET(CURLOPT_POSTFIELDSIZE_LARGE, (curl_off_t)req->body.len);
            SET(CURLOPT_POSTFIELDS, req->body.len > 0 ? req->body.ptr : "");
        }
        if (!str_eq(method, STR("POST"))) {
            struct buf m;
            buf_init(&m, t->a);
            buf_put(&m, method.len == 0 ? STR("GET") : method);
            buf_put_byte(&m, '\0');
            // CURLOPT_CUSTOMREQUEST copies the string.
            SET(CURLOPT_CUSTOMREQUEST, m.ptr);
            buf_drop(&m);
        }
    }

    // The headers: the caller's (Host and Content-Length are the transport's), then Go's own.
    for (size_t i = 0; i < req->header_count; i++) {
        struct netclient_header h = netclient_prepared_at(req, i);
        if (netclient_same_name(h.name, STR("Host")) || netclient_same_name(h.name, STR("Content-Length"))) {
            continue;
        }
        // As Go writes it: spaces and tabs at either end trimmed (textproto.TrimString).
        t->list = list_add(t->list, t->a, h.name, trim(h.value));
    }
    t->agent_set = netclient_prepared_has(req, STR("User-Agent"));
    if (!t->agent_set) {
        SET(CURLOPT_USERAGENT, "Go-http-client/1.1");
    }
    if (!netclient_prepared_has(req, STR("Accept"))) {
        t->list = list_raw(t->list, "Accept:");
    }
    t->list = list_raw(t->list, "Expect:");
    if (post_fields && !netclient_prepared_has(req, STR("Content-Type"))) {
        t->list = list_raw(t->list, "Content-Type:");
    }
    t->gzip_asked = !netclient_prepared_has(req, STR("Accept-Encoding")) && !netclient_prepared_has(req, STR("Range")) &&
                    !str_eq(method, STR("HEAD"));
    if (t->gzip_asked) {
        t->list = list_raw(t->list, "Accept-Encoding: gzip");
    }
    SET(CURLOPT_HTTPHEADER, t->list);
#undef SET
    if (refused != nullptr) {
        netclient_fault(err, netclient_fault_other, "net/http: invalid request: curl refused %s: %s", refused,
                        curl_easy_strerror(refused_why));
        return status_failed;
    }
    return status_ok;
}

// The result a finished transfer's message carries: curl's CURLMsg is a tagged union (msg the tag,
// data the union) with no accessor of its own, so this is it: it checks the tag, then reads the
// union's bytes as the member the tag names.
static CURLcode done_result(const CURLMsg *m) {
    if (m->msg != CURLMSG_DONE) {
        fault("netclient: a curl message that isn't a transfer's end read as one");
    }
    CURLcode result;
    static_assert(sizeof result <= sizeof m->data);
    memcpy(&result, &m->data, sizeof result);
    return result;
}

// Runs what curl can do now, and notes the transfer's end.
static void transfer_step(struct netclient_transfer *t) {
    int running = 0;
    (void)curl_multi_perform(t->multi, &running);
    int left = 0;
    CURLMsg *msg;
    while ((msg = curl_multi_info_read(t->multi, &left)) != nullptr) {
        if (msg->msg == CURLMSG_DONE && msg->easy_handle == t->easy) {
            t->done = true;
            t->result = done_result(msg);
        }
    }
}

// Waits for curl's sockets or timers, a wake from the cancel or the clock, or ms (UINT64_MAX: no
// bound of ours).
static void transfer_wait(struct netclient_transfer *t, uint64_t ms) {
    uint64_t now = netclient_now_ms();
    if (t->call->cancel != nullptr) {
        uint64_t deadline = netclient_cancel_deadline(t->call->cancel);
        if (deadline != UINT64_MAX) {
            uint64_t until = deadline > now ? deadline - now : 0;
            ms = until < ms ? until : ms;
        }
    }
    int timeout = ms > (uint64_t)INT_MAX ? INT_MAX : (int)ms;
    (void)curl_multi_poll(t->multi, nullptr, 0, timeout, nullptr);
}

STATUS enum status netclient_attempt(struct netclient_call *call, const struct netclient_prepared *req,
                                     struct netclient_transfer **out, bool *sent, struct netclient_error *err) {
    struct netclient_client *c = call->client;
    *out = nullptr;
    *sent = false;
    // A dial fault a test queued, met instead of connecting.
    platform_mutex_lock(&c->faults_lock);
    if (c->dial_fault_count > 0) {
        *err = c->dial_faults[0];
        memmove(c->dial_faults, &c->dial_faults[1], (c->dial_fault_count - 1) * sizeof c->dial_faults[0]);
        c->dial_fault_count--;
        platform_mutex_unlock(&c->faults_lock);
        return status_failed;
    }
    platform_mutex_unlock(&c->faults_lock);
    if (call->cancel != nullptr) {
        enum netclient_ended why = netclient_cancel_ended(call->cancel);
        if (why != netclient_ended_not) {
            netclient_set_ended(err, why);
            return status_failed;
        }
    }
    struct netclient_transfer *t = ALLOC_ZEROED(c->a, struct netclient_transfer, 1);
    t->a = c->a;
    t->call = call;
    buf_init(&t->reason, c->a);
    buf_init(&t->heads.text, c->a);
    buf_init(&t->pending, c->a);
    t->url = curl_url_dup(req->url);
    t->easy = curl_easy_init();
    t->multi = curl_multi_init();
    if (t->url == nullptr || t->easy == nullptr || t->multi == nullptr) {
        fault("curl: out of memory");
    }
    if (transfer_setup(t, req, err) != status_ok) {
        netclient_transfer_free(t);
        return status_failed;
    }
    if (curl_multi_add_handle(t->multi, t->easy) != CURLM_OK) {
        fault("curl_multi_add_handle failed");
    }
    if (call->cancel != nullptr) {
        netclient_cancel_watch(call->cancel, t->multi, true);
    }
    if (c->clock->fake) {
        c->clock->watch(c->clock, t->multi, true);
    }
    t->watched = true;
    uint64_t header_deadline = 0;
    for (;;) {
        if (call->cancel != nullptr) {
            enum netclient_ended why = netclient_cancel_ended(call->cancel);
            if (why != netclient_ended_not) {
                *sent = t->sent;
                netclient_set_ended(err, why);
                netclient_transfer_free(t);
                return status_failed;
            }
        }
        transfer_step(t);
        if (t->heads_done) {
            *sent = true;
            *out = t;
            return status_ok;
        }
        if (t->done) {
            *sent = t->sent;
            transfer_fault(t, t->result == CURLE_OK ? CURLE_GOT_NOTHING : t->result, false, err);
            netclient_transfer_free(t);
            return status_failed;
        }
        uint64_t now = netclient_now_ms();
        if (t->sent && header_deadline == 0) {
            header_deadline = now + c->headers_ms;
        }
        if (header_deadline != 0 && now >= header_deadline) {
            *sent = true;
            netclient_fault(err, netclient_fault_header_timeout, "net/http: timeout awaiting response headers");
            netclient_transfer_free(t);
            return status_failed;
        }
        transfer_wait(t, header_deadline != 0 ? header_deadline - now : UINT64_MAX);
    }
}

STATUS enum status netclient_transfer_read(struct netclient_transfer *t, char *buf, size_t cap, size_t *got,
                                           const uint64_t *deadline, struct netclient_error *err) {
    struct netclient_call *call = t->call;
    struct netclient_clock *clock = call->client->clock;
    *got = 0;
    if (cap == 0) {
        return status_ok;
    }
    for (;;) {
        if (t->pending_at < t->pending.len) {
            size_t n = t->pending.len - t->pending_at;
            n = n < cap ? n : cap;
            memcpy(buf, &t->pending.ptr[t->pending_at], n);
            t->pending_at += n;
            *got = n;
            return status_ok;
        }
        if (deadline != nullptr && *deadline != 0 && clock->now(clock) >= *deadline) {
            transfer_abort(t);
            netclient_set_stall(err, buf_str(&call->host), call->idle_ms);
            return status_failed;
        }
        if (t->done) {
            if (t->result == CURLE_OK) {
                return status_ok;
            }
            CURLcode result = t->result;
            transfer_abort(t);
            transfer_fault(t, result, true, err);
            return status_failed;
        }
        if (call->cancel != nullptr) {
            enum netclient_ended why = netclient_cancel_ended(call->cancel);
            if (why != netclient_ended_not) {
                // The caller's cancel ended the read: the connection goes, as Go's does.
                transfer_abort(t);
                netclient_set_ended(err, why);
                return status_failed;
            }
        }
        transfer_step(t);
        if (t->pending_at < t->pending.len || t->done) {
            continue;
        }
        uint64_t wait = UINT64_MAX;
        if (deadline != nullptr && *deadline != 0 && !clock->fake) {
            uint64_t now = clock->now(clock);
            wait = *deadline > now ? *deadline - now : 0;
        }
        transfer_wait(t, wait);
    }
}
