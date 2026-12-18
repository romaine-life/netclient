// house: counter
// The client (the Rust's lib.rs): sending a request, retrying what is safe to retry, and following
// redirects as Go's client does.
#include "netclient_internal.h"

#include <decl_doors.h>

#include <stdlib.h>

#include <platform/tty.h>
#include <string.h>

void netclient_log(struct netclient_client *c, str line) {
    if (c->log != nullptr) {
        c->log(c->log_ctx, line);
        return;
    }
    // No logger: the line on stderr, through platform, which writes it to the stream the command's
    // starter handed the thread, or the process's own (kb c-world-shell-children-and-move).
    struct buf text;
    buf_init(&text, alloc_heap());
    buf_put(&text, line);
    buf_put_byte(&text, '\n');
    struct error ignored;
    (void)platform_stderr_write(buf_str(&text), &ignored);
    buf_drop(&text);
}

static void share_lock(CURL *handle, curl_lock_data data, curl_lock_access access, void *userptr) {
    (void)handle;
    (void)access;
    struct netclient_client *c = userptr;
    platform_mutex_lock(&c->locks[data]);
}

static void share_unlock(CURL *handle, curl_lock_data data, void *userptr) {
    (void)handle;
    struct netclient_client *c = userptr;
    platform_mutex_unlock(&c->locks[data]);
}

static CURLSH *share_new(struct netclient_client *c) {
    CURLSH *share = curl_share_init();
    if (share == nullptr || curl_share_setopt(share, CURLSHOPT_LOCKFUNC, share_lock) != CURLSHE_OK ||
        curl_share_setopt(share, CURLSHOPT_UNLOCKFUNC, share_unlock) != CURLSHE_OK ||
        curl_share_setopt(share, CURLSHOPT_USERDATA, c) != CURLSHE_OK ||
        curl_share_setopt(share, CURLSHOPT_SHARE, CURL_LOCK_DATA_CONNECT) != CURLSHE_OK ||
        curl_share_setopt(share, CURLSHOPT_SHARE, CURL_LOCK_DATA_DNS) != CURLSHE_OK ||
        curl_share_setopt(share, CURLSHOPT_SHARE, CURL_LOCK_DATA_SSL_SESSION) != CURLSHE_OK) {
        fault("curl_share: can't share connections");
    }
    return share;
}

#ifdef _WIN32
// A named pipe's path (\\.\pipe\...), in any case, as Windows reads it.
static bool client_is_pipe(str path) {
    static const char prefix[] = "\\\\.\\pipe\\";
    size_t len = sizeof prefix - 1;
    if (path.len <= len) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        char c = path.ptr[i];
        if ((c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c) != prefix[i]) {
            return false;
        }
    }
    return true;
}
#endif

static uint64_t client_default(uint64_t v, uint64_t otherwise) {
    return v == 0 ? otherwise : v;
}

struct netclient_client *netclient_client_timed(const struct netclient_options *o, struct netclient_clock *clock,
                                                uint64_t (*jitter)(void *ctx, uint64_t pause_ms), void *jitter_ctx) {
    netclient_outside_start();
    struct netclient_options none = {0};
    if (o == nullptr) {
        o = &none;
    }
    struct allocator *a = alloc_heap();
    struct netclient_client *c = ALLOC_ZEROED(a, struct netclient_client, 1);
    c->a = a;
    c->dial_ms = client_default(o->dial_ms, netclient_default_dial_ms);
    c->headers_ms = client_default(o->headers_ms, netclient_default_headers_ms);
    c->idle_ms = client_default(o->idle_ms, netclient_default_idle_ms);
    c->give_up_ms = client_default(o->give_up_ms, netclient_default_give_up_ms);
    c->first_pause_ms = client_default(o->first_pause_ms, netclient_default_first_pause_ms);
    c->max_pause_ms = client_default(o->max_pause_ms, netclient_default_max_pause_ms);
    c->log = o->log;
    c->log_ctx = o->log_ctx;
    c->no_retry = o->no_retry;
    c->redirects = o->redirects;
    if (o->roots_pem.len > 0) {
        buf_init(&c->roots, a);
        buf_put(&c->roots, o->roots_pem);
        buf_put_byte(&c->roots, '\0');
        c->has_roots = true;
    }
    if (o->unix_socket.len > 0) {
        buf_init(&c->unix_socket, a);
        buf_put(&c->unix_socket, o->unix_socket);
        buf_put_byte(&c->unix_socket, '\0');
        c->has_unix_socket = true;
#ifdef _WIN32
        c->local_pipe = client_is_pipe(o->unix_socket);
        if (c->local_pipe) {
            // Any host and port, to 127.0.0.1 at the URL's port: no name looked up.
            c->connect_to = curl_slist_append(nullptr, "::127.0.0.1:");
        }
#endif
    }
    c->clock = clock != nullptr ? clock : netclient_real_clock();
    c->jitter = jitter;
    c->jitter_ctx = jitter_ctx;
    for (size_t i = 0; i < sizeof c->locks / sizeof c->locks[0]; i++) {
        platform_mutex_init(&c->locks[i]);
    }
    platform_mutex_init(&c->faults_lock);
    platform_mutex_init(&c->curl_lock);
    c->share = share_new(c);
    return c;
}

struct netclient_client *netclient_client_new(const struct netclient_options *o) {
    return netclient_client_timed(o, nullptr, nullptr, nullptr);
}

void netclient_client_free(struct netclient_client *c) {
    if (c == nullptr) {
        return;
    }
    curl_share_cleanup(c->share);
    for (size_t i = 0; i < sizeof c->locks / sizeof c->locks[0]; i++) {
        platform_mutex_finish(&c->locks[i]);
    }
    platform_mutex_finish(&c->faults_lock);
    platform_mutex_finish(&c->curl_lock);
    if (c->has_roots) {
        buf_drop(&c->roots);
    }
    if (c->has_unix_socket) {
        buf_drop(&c->unix_socket);
    }
    curl_slist_free_all(c->connect_to);
    ALLOC_DROP(c->a, c->dial_faults, c->dial_fault_cap);
    ALLOC_DROP(c->a, c, 1);
}

#ifdef TEST_BUILD
static struct netclient_client *shared_client;

// A test build gives the shared client back at exit, before curl's own cleanup (registered
// earlier, so run later) and base's leak report.
static void shared_end(void) {
    netclient_client_free(shared_client);
}
#endif

struct netclient_client *netclient_shared(void) {
    static struct platform_mutex lock = PLATFORM_MUTEX_INIT;
    static struct netclient_client *shared;
    platform_mutex_lock(&lock);
    if (shared == nullptr) {
        shared = netclient_client_new(nullptr);
#ifdef TEST_BUILD
        shared_client = shared;
        (void)atexit(shared_end); // a free at exit, nothing more
#endif
    }
    platform_mutex_unlock(&lock);
    return shared;
}

void netclient_close_idle_connections(struct netclient_client *c) {
    // A share's connections go when it stops sharing them; curl refuses while a call is using it,
    // and then they stay.
    if (curl_share_setopt(c->share, CURLSHOPT_UNSHARE, CURL_LOCK_DATA_CONNECT) == CURLSHE_OK) {
        (void)curl_share_setopt(c->share, CURLSHOPT_SHARE, CURL_LOCK_DATA_CONNECT);
    }
}

void netclient_push_dial_fault(struct netclient_client *c, const struct netclient_error *fault) {
    platform_mutex_lock(&c->faults_lock);
    if (c->dial_fault_count == c->dial_fault_cap) {
        size_t cap = c->dial_fault_cap == 0 ? 4 : netclient_times(c->dial_fault_cap, 2);
        c->dial_faults = NETCLIENT_GROW(c->a, c->dial_faults, c->dial_fault_cap, cap);
        c->dial_fault_cap = cap;
    }
    c->dial_faults[c->dial_fault_count++] = *fault;
    platform_mutex_unlock(&c->faults_lock);
}

// --- One request's retry state ----------------------------------------------------------------------

static uint64_t call_now(void *ctx) {
    struct netclient_call *call = ctx;
    return call->client->clock->now(call->client->clock);
}

static uint64_t call_jitter(void *ctx, uint64_t pause_ms) {
    struct netclient_call *call = ctx;
    return call->client->jitter(call->client->jitter_ctx, pause_ms);
}

enum netclient_ended netclient_call_ended(struct netclient_call *call) {
    return call->cancel != nullptr ? netclient_cancel_ended(call->cancel) : netclient_ended_not;
}

bool netclient_call_next(struct netclient_call *call, uint64_t *pause_ms, struct netclient_error *err) {
    struct netclient_next next = netclient_backoff_next(&call->backoff);
    if (!next.ok) {
        netclient_fault(err, netclient_fault_gave_up, "gave up");
        err->ms = next.tried_ms;
        return false;
    }
    *pause_ms = next.pause_ms;
    return true;
}

static thread_local const struct netclient_waits *thread_waits;

const struct netclient_waits *netclient_thread_waits(const struct netclient_waits *w) {
    const struct netclient_waits *before = thread_waits;
    thread_waits = w;
    return before;
}

bool netclient_call_waits(const struct netclient_call *call, str why) {
    return thread_waits == nullptr || thread_waits->waits(thread_waits->ctx, buf_str(&call->host), why);
}

enum netclient_ended netclient_call_pause(const struct netclient_call *call, uint64_t pause_ms) {
    struct netclient_clock *clock = call->client->clock;
    enum netclient_ended ended = clock->sleep(clock, pause_ms, call->cancel);
    if (thread_waits != nullptr && thread_waits->over != nullptr) {
        thread_waits->over(thread_waits->ctx);
    }
    return ended;
}

void netclient_call_free(struct netclient_call *call) {
    if (call == nullptr) {
        return;
    }
    netclient_prepared_drop(&call->req);
    buf_drop(&call->host);
    netclient_cancel_unref(call->cancel);
    ALLOC_DROP(call->client->a, call, 1);
}

struct netclient_call *netclient_call_new(struct netclient_client *c, struct netclient_prepared *req, enum netclient_replay replay,
                                          uint64_t idle_ms, struct netclient_cancel *cancel) {
    struct netclient_call *call = ALLOC_ZEROED(c->a, struct netclient_call, 1);
    call->client = c;
    call->req = *req;
    buf_init(&call->host, c->a);
    netclient_url_authority(&call->host, call->req.url);
    call->replay = replay;
    call->idle_ms = client_default(idle_ms, c->idle_ms);
    call->cancel = cancel != nullptr ? netclient_cancel_ref(cancel) : nullptr;
    call->backoff = (struct netclient_backoff){
        .give_up_ms = c->give_up_ms,
        .first_pause_ms = c->first_pause_ms,
        .max_pause_ms = c->max_pause_ms,
        .now = call_now,
        .jitter = c->jitter != nullptr ? call_jitter : nullptr,
        .ctx = call,
    };
    return call;
}

// Whether sending it again is safe: by its method, or as the caller marked it.
static bool call_replayable(const struct netclient_call *call) {
    str m = buf_str(&call->req.method);
    switch (call->replay) {
    case netclient_replay_idempotent:
        return true;
    case netclient_replay_never:
        return false;
    case netclient_replay_by_method:
        break;
    }
    return m.len == 0 || str_eq(m, STR("GET")) || str_eq(m, STR("HEAD")) || str_eq(m, STR("OPTIONS")) ||
           str_eq(m, STR("TRACE")) || str_eq(m, STR("PUT")) || str_eq(m, STR("DELETE"));
}

// Whether a failure may be retried: transient, and safe to send again.
static bool call_allowed(const struct netclient_call *call, bool sent, const struct netclient_error *fault) {
    if (fault != nullptr && !fault->transient) {
        return false;
    }
    return !sent || call_replayable(call);
}

// One hop: Go's transport RoundTrip, retrying what is safe to retry. Takes req.
STATUS static enum status round_trip(struct netclient_client *c, struct netclient_prepared *req,
                                     const struct netclient_request *asked, struct netclient_response **out,
                                     struct netclient_error *err) {
    struct netclient_call *call = netclient_call_new(c, req, asked->replay, asked->idle_ms, asked->cancel);
    for (;;) {
        struct netclient_transfer *answer = nullptr;
        bool sent = false;
        struct netclient_error fault;
        bool failed = netclient_attempt(call, &call->req, &answer, &sent, &fault) != status_ok;
        if (!failed && !netclient_retry_status(answer->status)) {
            call->backoff.failing = false;
            *out = netclient_respond(call, answer);
            return status_ok;
        }
        if (c->no_retry || netclient_call_ended(call) != netclient_ended_not || !call_allowed(call, sent, failed ? &fault : nullptr)) {
            if (!failed) {
                *out = netclient_respond(call, answer);
                return status_ok;
            }
            *err = fault;
            netclient_call_free(call);
            return status_failed;
        }
        struct buf why;
        buf_init(&why, c->a);
        if (failed) {
            netclient_fault_short(&why, &fault);
        } else {
            netclient_status_line(&why, answer->status, buf_str(&answer->reason));
        }
        uint64_t pause = 0;
        struct netclient_error gave_up;
        if (!netclient_call_next(call, &pause, &gave_up)) {
            if (!failed) {
                // A status is the server's answer: the caller reads it as it would have.
                struct buf line;
                buf_init(&line, c->a);
                buf_format(&line, "slow link to %.*s: %.*s, giving up after ", NETCLIENT_S(buf_str(&call->host)), NETCLIENT_S(buf_str(&why)));
                netclient_godur(&line, netclient_godur_round(gave_up.ms * 1'000'000));
                netclient_log(c, buf_str(&line));
                buf_drop(&line);
                buf_drop(&why);
                *out = netclient_respond(call, answer);
                return status_ok;
            }
            netclient_set_gave_up(err, buf_str(&call->host), gave_up.ms, &fault);
            buf_drop(&why);
            netclient_call_free(call);
            return status_failed;
        }
        if (!netclient_call_waits(call, buf_str(&why))) {
            buf_drop(&why);
            if (!failed) {
                *out = netclient_respond(call, answer);
                return status_ok;
            }
            *err = fault;
            netclient_call_free(call);
            return status_failed;
        }
        if (!failed) {
            // Drained past the watch, so a gateway's error page doesn't count as progress.
            netclient_drain_raw(call, answer, 65'536);
        }
        struct buf line;
        buf_init(&line, c->a);
        netclient_retry_line(&line, buf_str(&call->host), buf_str(&why), call->backoff.attempt, pause);
        netclient_log(c, buf_str(&line));
        buf_drop(&line);
        buf_drop(&why);
        enum netclient_ended ended = netclient_call_pause(call, pause);
        if (ended != netclient_ended_not) {
            netclient_set_ended(err, ended);
            netclient_call_free(call);
            return status_failed;
        }
    }
}

// --- Sending, and Go's redirects -----------------------------------------------------------------------

bool netclient_socket_within(const struct netclient_client *c, str within, struct netclient_error *err) {
    if (within.len == 0 || !c->has_unix_socket) {
        return true;
    }
    str path = str_from(c->unix_socket.ptr); // NUL-terminated
    if (decl_door_names_socket(within, path)) {
        return true;
    }
    netclient_fault(err, netclient_fault_other, "the door reaches %.*s, not the socket %.*s", NETCLIENT_S(within),
                    NETCLIENT_S(path));
    return false;
}

// Go's urlErrorOp: the method with only its first letter capital.
static void op_name(struct buf *out, str method) {
    if (method.len == 0) {
        method = STR("GET");
    }
    for (size_t i = 0; i < method.len; i++) {
        char ch = method.ptr[i];
        if (i == 0 && ch >= 'a' && ch <= 'z') {
            ch = (char)(ch - 'a' + 'A');
        } else if (i > 0 && ch >= 'A' && ch <= 'Z') {
            ch = (char)(ch - 'A' + 'a');
        }
        buf_put_byte(out, ch);
    }
}

// A header name's byte as Go's httpguts allows it: a token character.
static bool token_byte(unsigned char b) {
    str others = STR("!#$%&'*+-.^_`|~");
    return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') ||
           str_find(others, (str){(const char *)&b, 1}) < others.len;
}

// Go's textproto.CanonicalMIMEHeaderKey: each word's first letter upper case and the rest lower,
// or the name as it is when it holds a byte no header name may.
static void canonical_key(struct buf *out, str name) {
    for (size_t i = 0; i < name.len; i++) {
        if (!token_byte((unsigned char)name.ptr[i])) {
            buf_put(out, name);
            return;
        }
    }
    bool upper = true;
    for (size_t i = 0; i < name.len; i++) {
        char ch = name.ptr[i];
        if (upper && ch >= 'a' && ch <= 'z') {
            ch = (char)(ch - 'a' + 'A');
        } else if (!upper && ch >= 'A' && ch <= 'Z') {
            ch = (char)(ch - 'A' + 'a');
        }
        buf_put_byte(out, ch);
        upper = ch == '-';
    }
}

// Go's validateHeaders: why the transport refuses these headers, in its words, if it does. A value
// may hold any byte but a control character other than a tab.
static bool invalid_header(const struct netclient_request *req, struct netclient_error *err) {
    for (size_t i = 0; i < req->header_count; i++) {
        str name = req->headers[i].name, value = req->headers[i].value;
        bool bad_name = name.len == 0;
        for (size_t k = 0; k < name.len && !bad_name; k++) {
            bad_name = !token_byte((unsigned char)name.ptr[k]);
        }
        bool bad_value = false;
        for (size_t k = 0; k < value.len && !bad_value; k++) {
            unsigned char b = (unsigned char)value.ptr[k];
            bad_value = (b < 0x20 && b != '\t') || b == 0x7F;
        }
        if (!bad_name && !bad_value) {
            continue;
        }
        struct buf key, quoted;
        buf_init(&key, alloc_heap());
        buf_init(&quoted, alloc_heap());
        canonical_key(&key, name);
        netclient_quote(&quoted, buf_str(&key));
        netclient_fault(err, netclient_fault_other, "net/http: invalid header field %s %.*s", bad_name ? "name" : "value for",
                        NETCLIENT_S(buf_str(&quoted)));
        buf_drop(&key);
        buf_drop(&quoted);
        return true;
    }
    return false;
}

// The headers Go keeps from a redirect to another domain.
static bool sensitive(str name) {
    static const char *const names[] = {"Authorization", "Www-Authenticate", "Cookie", "Cookie2", "Proxy-Authorization",
                                        "Proxy-Authenticate"};
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        if (netclient_same_name(name, str_from(names[i]))) {
            return true;
        }
    }
    return false;
}

// The headers about a body, which Go drops with the body when a redirect turns a POST into a GET.
static bool body_header(str name) {
    static const char *const names[] = {"Content-Encoding", "Content-Language", "Content-Location", "Content-Type"};
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) {
        if (netclient_same_name(name, str_from(names[i]))) {
            return true;
        }
    }
    return false;
}

// Go's isDomainOrSubdomain.
static bool domain_or_subdomain(str sub, str parent) {
    if (str_eq(sub, parent)) {
        return true;
    }
    // An IPv6 address, or one with a zone, is never a subdomain.
    if (str_find(sub, STR(":")) < sub.len || str_find(sub, STR("%")) < sub.len) {
        return false;
    }
    return sub.len > parent.len && str_ends_with(sub, parent) && sub.ptr[netclient_minus(netclient_minus(sub.len, parent.len), 1)] == '.';
}

// Go's refererForURL: the last URL without its user, unless that would send an https address to
// an http one.
static bool referer(struct buf *out, CURLU *last, CURLU *next) {
    struct buf a, b;
    buf_init(&a, alloc_heap());
    buf_init(&b, alloc_heap());
    (void)netclient_url_part(&a, last, CURLUPART_SCHEME);
    (void)netclient_url_part(&b, next, CURLUPART_SCHEME);
    bool downgrade = str_eq(buf_str(&a), STR("https")) && str_eq(buf_str(&b), STR("http"));
    buf_drop(&a);
    buf_drop(&b);
    if (downgrade) {
        return false;
    }
    CURLU *r = curl_url_dup(last);
    (void)curl_url_set(r, CURLUPART_USER, nullptr, 0);
    (void)curl_url_set(r, CURLUPART_PASSWORD, nullptr, 0);
    (void)curl_url_set(r, CURLUPART_FRAGMENT, nullptr, 0);
    bool ok = netclient_url_part(out, r, CURLUPART_URL);
    curl_url_cleanup(r);
    return ok;
}

// A redirect's answer is read a little, so a small one leaves its connection for reuse.
static void drain(struct netclient_response *r) {
    char sink[2048];
    size_t total = 0, got = 0;
    struct netclient_error ignored;
    while (total < sizeof sink && netclient_response_read(r, sink, netclient_minus(sizeof sink, total), &got, &ignored) == status_ok && got > 0) {
        total = netclient_plus(total, got);
    }
    netclient_response_free(r);
}

// A str as curl wants it: zero-terminated, in a buffer of its own.
static const char *zero_ended(struct buf *b, str s) {
    buf_clear(b);
    buf_put(b, s);
    buf_put_byte(b, '\0');
    return b->ptr;
}

STATUS enum status netclient_send(struct netclient_client *c, const struct netclient_request *req,
                                  struct netclient_response **out, struct netclient_error *err) {
    struct allocator *a = c->a;
    *out = nullptr;
    struct buf op, shown, scratch;
    buf_init(&op, a);
    buf_init(&shown, a);
    buf_init(&scratch, a);
    op_name(&op, req->method);
    buf_put(&shown, req->url);
    enum status result = status_failed;
    CURLU *url = nullptr, *initial = nullptr;
    struct netclient_prepared headers;
    netclient_prepared_init(&headers, a);

    // Go reads "http:///x" as no host at all.
    size_t sep = str_find(req->url, STR("://"));
    str authority = sep < req->url.len ? str_slice(req->url, netclient_plus(sep, 3), SIZE_MAX) : STR("x");
    if (authority.len == 0 || authority.ptr[0] == '/') {
        netclient_fault(err, netclient_fault_other, "http: no Host in request URL");
        goto fail;
    }
    // Go's transport refuses a header it can't send before it connects.
    if (invalid_header(req, err) || !netclient_socket_within(c, req->within, err)) {
        goto fail;
    }
    url = curl_url();
    CURLUcode parsed = curl_url_set(url, CURLUPART_URL, zero_ended(&scratch, req->url), CURLU_NON_SUPPORT_SCHEME);
    if (parsed != CURLUE_OK) {
        struct buf quoted;
        buf_init(&quoted, a);
        netclient_quote(&quoted, req->url);
        netclient_fault(err, netclient_fault_other, "parse %.*s: %s", NETCLIENT_S(buf_str(&quoted)), curl_url_strerror(parsed));
        buf_drop(&quoted);
        goto fail;
    }
    initial = curl_url_dup(url);
    struct buf method;
    buf_init(&method, a);
    buf_put(&method, req->method);
    bool has_body = req->has_body;
    for (size_t i = 0; i < req->header_count; i++) {
        netclient_prepared_add(&headers, req->headers[i].name, req->headers[i].value);
    }
    size_t via = 0;
    bool strip_sensitive = false;
    // Once a hop drops the body, Go never sends it, or the headers about it, again.
    bool keep_body = true;
    for (;;) {
        // The scheme, as Go's transport checks it before it dials.
        buf_clear(&scratch);
        (void)netclient_url_part(&scratch, url, CURLUPART_SCHEME);
        if (!str_eq(buf_str(&scratch), STR("http")) && !str_eq(buf_str(&scratch), STR("https"))) {
            struct buf quoted;
            buf_init(&quoted, a);
            netclient_quote(&quoted, buf_str(&scratch));
            netclient_fault(err, netclient_fault_other, "unsupported protocol scheme %.*s", NETCLIENT_S(buf_str(&quoted)));
            buf_drop(&quoted);
            buf_drop(&method);
            goto fail;
        }
        struct netclient_prepared prepared;
        netclient_prepared_init(&prepared, a);
        buf_put(&prepared.method, buf_str(&method));
        prepared.url = curl_url_dup(url);
        for (size_t i = 0; i < headers.header_count; i++) {
            struct netclient_header h = netclient_prepared_at(&headers, i);
            netclient_prepared_add(&prepared, h.name, h.value);
        }
        prepared.has_body = has_body;
        if (has_body) {
            buf_put(&prepared.body, req->body);
        }
        struct netclient_response *response = nullptr;
        if (round_trip(c, &prepared, req, &response, err) != status_ok) {
            buf_drop(&method);
            goto fail;
        }
        via++;
        uint16_t status = netclient_response_status(response);
        str m = buf_str(&method);
        bool include_body;
        struct buf next_method;
        buf_init(&next_method, a);
        if (status >= 301 && status <= 303) {
            buf_put(&next_method, str_eq(m, STR("GET")) || str_eq(m, STR("HEAD")) ? m : STR("GET"));
            include_body = false;
        } else if (status == 307 || status == 308) {
            buf_put(&next_method, m);
            include_body = true;
        } else {
            buf_drop(&next_method);
            buf_drop(&method);
            *out = response;
            result = status_ok;
            goto done;
        }
        keep_body = keep_body && include_body;
        str location;
        if (!netclient_response_header(response, STR("Location"), &location)) {
            buf_drop(&next_method);
            buf_drop(&method);
            *out = response;
            result = status_ok;
            goto done;
        }
        struct buf where;
        buf_init(&where, a);
        buf_put(&where, location);
        CURLU *next = curl_url_dup(url);
        CURLUcode joined = curl_url_set(next, CURLUPART_URL, zero_ended(&scratch, buf_str(&where)), CURLU_NON_SUPPORT_SCHEME);
        if (joined != CURLUE_OK) {
            struct buf quoted;
            buf_init(&quoted, a);
            netclient_quote(&quoted, buf_str(&where));
            netclient_fault(err, netclient_fault_other, "failed to parse Location header %.*s: %s", NETCLIENT_S(buf_str(&quoted)),
                            curl_url_strerror(joined));
            buf_drop(&quoted);
            curl_url_cleanup(next);
            netclient_response_free(response);
            buf_drop(&where);
            buf_drop(&next_method);
            buf_drop(&method);
            goto fail;
        }
        if (c->redirects == netclient_redirects_never) {
            curl_url_cleanup(next);
            buf_drop(&where);
            buf_drop(&next_method);
            buf_drop(&method);
            *out = response;
            result = status_ok;
            goto done;
        }
        // A door's call goes only where the door says: a redirect elsewhere is refused, not followed.
        str rest;
        buf_clear(&scratch);
        (void)netclient_url_part(&scratch, next, CURLUPART_URL);
        if (req->within.len > 0 && !decl_door_fits(req->within, buf_str(&scratch), &rest)) {
            drain(response);
            curl_url_cleanup(next);
            netclient_fault(err, netclient_fault_other, "redirect to %.*s refused: the door reaches %.*s",
                            NETCLIENT_S(buf_str(&scratch)), NETCLIENT_S(req->within));
            buf_drop(&where);
            buf_drop(&next_method);
            buf_drop(&method);
            goto fail;
        }
        if (via >= 10) {
            drain(response);
            curl_url_cleanup(next);
            netclient_fault(err, netclient_fault_other, "stopped after 10 redirects");
            buf_clear(&shown);
            buf_put(&shown, buf_str(&where));
            buf_drop(&where);
            buf_drop(&next_method);
            buf_drop(&method);
            goto fail;
        }
        buf_drop(&where);
        // The original headers: a credential only to the same host or one under it, and none about
        // a body the redirect drops.
        struct buf from_auth, to_auth, from_host, to_host;
        buf_init(&from_auth, a);
        buf_init(&to_auth, a);
        buf_init(&from_host, a);
        buf_init(&to_host, a);
        netclient_url_authority(&from_auth, initial);
        netclient_url_authority(&to_auth, next);
        netclient_url_host(&from_host, initial);
        netclient_url_host(&to_host, next);
        if (!strip_sensitive && !str_eq(buf_str(&from_auth), buf_str(&to_auth)) &&
            !domain_or_subdomain(buf_str(&to_host), buf_str(&from_host))) {
            strip_sensitive = true;
        }
        buf_drop(&from_auth);
        buf_drop(&to_auth);
        buf_drop(&from_host);
        buf_drop(&to_host);
        netclient_prepared_drop(&headers);
        netclient_prepared_init(&headers, a);
        bool has_referer = false;
        for (size_t i = 0; i < req->header_count; i++) {
            str name = req->headers[i].name;
            if ((strip_sensitive && sensitive(name)) || (!keep_body && body_header(name))) {
                continue;
            }
            has_referer = has_referer || netclient_same_name(name, STR("Referer"));
            netclient_prepared_add(&headers, name, req->headers[i].value);
        }
        struct buf ref;
        buf_init(&ref, a);
        if (!has_referer && referer(&ref, url, next)) {
            netclient_prepared_add(&headers, STR("Referer"), buf_str(&ref));
        }
        buf_drop(&ref);
        if (!keep_body) {
            has_body = false;
        }
        drain(response);
        buf_clear(&method);
        buf_put(&method, buf_str(&next_method));
        buf_drop(&next_method);
        curl_url_cleanup(url);
        url = next;
        buf_clear(&shown);
        (void)netclient_url_part(&shown, url, CURLUPART_URL);
    }

fail:
    netclient_fault_call(err, buf_str(&op), buf_str(&shown));
done:
    netclient_prepared_drop(&headers);
    if (url != nullptr) {
        curl_url_cleanup(url);
    }
    if (initial != nullptr) {
        curl_url_cleanup(initial);
    }
    buf_drop(&op);
    buf_drop(&shown);
    buf_drop(&scratch);
    return result;
}

STATUS enum status netclient_get(struct netclient_client *c, str url, struct netclient_response **out,
                                 struct netclient_error *err) {
    struct netclient_request req = {.method = STR("GET"), .url = url};
    return netclient_send(c, &req, out, err);
}

STATUS enum status netclient_post(struct netclient_client *c, str url, str content_type, str body,
                                  struct netclient_response **out, struct netclient_error *err) {
    struct netclient_header h = {STR("Content-Type"), content_type};
    struct netclient_request req = {
        .method = STR("POST"), .url = url, .headers = &h, .header_count = 1, .has_body = true, .body = body};
    return netclient_send(c, &req, out, err);
}
