// house: counter
// A WebSocket client on curl's (netclient.h, WebSockets): the upgrade is one attempt of the client's
// own, its connection kept by curl's connect-only mode (CURLOPT_CONNECT_ONLY 2), and its messages
// curl's frames, gathered whole. A wait for a message is curl_multi_poll on the connection's socket,
// which the request's cancel wakes as it wakes any transfer's.
#include "netclient_internal.h"

#include <limits.h>
#include <stdatomic.h>
#include <string.h>

struct netclient_ws {
    struct allocator *a;
    struct netclient_call *call;
    struct netclient_transfer *t;
    bool upgraded;
    struct buf status_line;
    // A message part-way: its kind once its first frame came, and its payload so far.
    enum netclient_ws_kind partial_kind;
    struct buf partial;
    struct buf ping; // a ping's payload, until it is whole
    size_t max_message; // 0: no limit
    // netclient_ws_wake was called: the next wait in netclient_ws_recv ends at once.
    atomic_bool woken;
};

uint16_t netclient_ws_status(const struct netclient_ws *ws) {
    return ws->t->status;
}

str netclient_ws_status_line(const struct netclient_ws *ws) {
    return buf_str(&ws->status_line);
}

bool netclient_ws_presented(const struct netclient_ws *ws, struct buf *pem) {
    return netclient_tls_pem(pem, buf_str(&ws->t->presented));
}

bool netclient_ws_header(const struct netclient_ws *ws, str name, str *value) {
    return netclient_heads_get(&ws->t->heads, name, value);
}

void netclient_ws_free(struct netclient_ws *ws) {
    if (ws == nullptr) {
        return;
    }
    netclient_transfer_free(ws->t);
    netclient_call_free(ws->call);
    buf_drop(&ws->status_line);
    buf_drop(&ws->partial);
    buf_drop(&ws->ping);
    ALLOC_DROP(ws->a, ws, 1);
}

// The URL as curl reads it, or Go's words for one it can't.
STATUS static enum status ws_url(struct allocator *a, str url, CURLU **out, struct netclient_error *err) {
    struct buf z;
    buf_init(&z, a);
    buf_put(&z, url);
    buf_put_byte(&z, '\0');
    CURLU *u = curl_url();
    if (u == nullptr) {
        fault("curl: out of memory");
    }
    CURLUcode parsed = curl_url_set(u, CURLUPART_URL, z.ptr, CURLU_NON_SUPPORT_SCHEME);
    buf_drop(&z);
    if (parsed != CURLUE_OK) {
        struct buf quoted;
        buf_init(&quoted, a);
        gotext_quote(url, &quoted);
        netclient_fault(err, netclient_fault_other, "parse %.*s: %s", NETCLIENT_S(buf_str(&quoted)), curl_url_strerror(parsed));
        buf_drop(&quoted);
        curl_url_cleanup(u);
        return status_failed;
    }
    struct buf scheme;
    buf_init(&scheme, a);
    (void)netclient_url_part(&scheme, u, CURLUPART_SCHEME);
    if (!str_eq(buf_str(&scheme), STR("ws")) && !str_eq(buf_str(&scheme), STR("wss"))) {
        struct buf quoted;
        buf_init(&quoted, a);
        gotext_quote(buf_str(&scheme), &quoted);
        netclient_fault(err, netclient_fault_other, "unsupported protocol scheme %.*s", NETCLIENT_S(buf_str(&quoted)));
        buf_drop(&quoted);
        buf_drop(&scheme);
        curl_url_cleanup(u);
        return status_failed;
    }
    buf_drop(&scheme);
    *out = u;
    return status_ok;
}

// Steps the upgrade until curl has finished it: the connection is then the WebSocket's, or, when the
// server refused it, closed. Bounded by the client's header limit.
STATUS static enum status ws_finish(struct netclient_ws *ws, struct netclient_error *err) {
    struct netclient_transfer *t = ws->t;
    uint64_t deadline = netclient_plus(netclient_now_ms(), ws->call->client->headers_ms);
    while (!t->done) {
        enum netclient_ended why = netclient_call_ended(ws->call);
        if (why != netclient_ended_not) {
            netclient_set_ended(err, why);
            return status_failed;
        }
        netclient_transfer_step(t);
        if (t->done) {
            break;
        }
        uint64_t now = netclient_now_ms();
        if (now >= deadline) {
            netclient_fault(err, netclient_fault_header_timeout, "net/http: timeout awaiting response headers");
            return status_failed;
        }
        netclient_transfer_wait(t, deadline - now);
    }
    if (t->status == 101 && t->result != CURLE_OK) {
        netclient_transfer_fault(t, t->result, false, err);
        return status_failed;
    }
    ws->upgraded = t->status == 101;
    return status_ok;
}

STATUS enum status netclient_ws_open(struct netclient_client *c, const struct netclient_ws_request *req,
                                     struct netclient_ws **out, struct netclient_error *err) {
    struct allocator *a = c->a;
    *out = nullptr;
    CURLU *url = nullptr;
    if (!netclient_socket_within(c, req->within, err) || ws_url(a, req->url, &url, err) != status_ok) {
        netclient_fault_call(err, STR("Get"), req->url);
        return status_failed;
    }
    struct netclient_prepared prepared;
    netclient_prepared_init(&prepared, a);
    buf_put(&prepared.method, STR("GET"));
    prepared.url = url;
    prepared.ws = true;
    for (size_t i = 0; i < req->header_count; i++) {
        netclient_prepared_add(&prepared, req->headers[i].name, req->headers[i].value);
    }
    struct netclient_ws *ws = ALLOC_ZEROED(a, struct netclient_ws, 1);
    ws->a = a;
    ws->max_message = req->max_message;
    atomic_init(&ws->woken, false);
    ws->call = netclient_call_new(c, &prepared, netclient_replay_never, 0, req->cancel);
    buf_init(&ws->status_line, a);
    buf_init(&ws->partial, a);
    buf_init(&ws->ping, a);
    for (;;) {
        bool sent = false;
        struct netclient_error failure;
        if (netclient_attempt(ws->call, &ws->call->req, &ws->t, &sent, &failure) == status_ok) {
            break;
        }
        // Only an upgrade that never reached a connection is tried again, as a POST is.
        if (c->no_retry || sent || !failure.transient || netclient_call_ended(ws->call) != netclient_ended_not) {
            *err = failure;
            netclient_fault_call(err, STR("Get"), req->url);
            netclient_ws_free(ws);
            return status_failed;
        }
        uint64_t pause = 0;
        struct netclient_error gave_up;
        if (!netclient_call_next(ws->call, &pause, &gave_up)) {
            netclient_set_gave_up(err, buf_str(&ws->call->host), gave_up.ms, &failure);
            netclient_fault_call(err, STR("Get"), req->url);
            netclient_ws_free(ws);
            return status_failed;
        }
        struct buf why, line;
        buf_init(&why, a);
        buf_init(&line, a);
        netclient_fault_short(&why, &failure);
        if (!netclient_call_waits(ws->call, buf_str(&why))) {
            buf_drop(&why);
            buf_drop(&line);
            *err = failure;
            netclient_fault_call(err, STR("Get"), req->url);
            netclient_ws_free(ws);
            return status_failed;
        }
        netclient_retry_line(&line, buf_str(&ws->call->host), buf_str(&why), ws->call->backoff.attempt, pause);
        netclient_log(c, buf_str(&line));
        buf_drop(&why);
        buf_drop(&line);
        enum netclient_ended ended = netclient_call_pause(ws->call, pause);
        if (ended != netclient_ended_not) {
            netclient_set_ended(err, ended);
            netclient_fault_call(err, STR("Get"), req->url);
            netclient_ws_free(ws);
            return status_failed;
        }
    }
    if (ws_finish(ws, err) != status_ok) {
        netclient_fault_call(err, STR("Get"), req->url);
        netclient_ws_free(ws);
        return status_failed;
    }
    netclient_status_line(&ws->status_line, ws->t->status, buf_str(&ws->t->reason));
    *out = ws;
    return status_ok;
}

// The connection's socket, which a wait polls.
static curl_socket_t ws_socket(struct netclient_ws *ws) {
    curl_socket_t s = CURL_SOCKET_BAD;
    if (curl_easy_getinfo(ws->t->easy, CURLINFO_ACTIVESOCKET, &s) != CURLE_OK) {
        return CURL_SOCKET_BAD;
    }
    return s;
}

// Waits up to ms for the socket to be ready for events (CURL_WAIT_POLLIN or POLLOUT), or for the
// cancel's wake.
static void ws_wait(struct netclient_ws *ws, short events, uint64_t ms) {
    struct curl_waitfd fd = {.fd = ws_socket(ws), .events = events};
    uint64_t now = netclient_now_ms();
    if (ws->call->cancel != nullptr) {
        uint64_t deadline = netclient_cancel_deadline(ws->call->cancel);
        if (deadline != UINT64_MAX) {
            uint64_t until = deadline > now ? deadline - now : 0;
            ms = until < ms ? until : ms;
        }
    }
    int timeout = ms > (uint64_t)INT_MAX ? INT_MAX : (int)ms;
    (void)curl_multi_poll(ws->t->multi, fd.fd == CURL_SOCKET_BAD ? nullptr : &fd, fd.fd == CURL_SOCKET_BAD ? 0 : 1,
                          timeout, nullptr);
}

// A failure on the connection, in Go's words, or the cancel's when it ended.
static void ws_failed(struct netclient_ws *ws, CURLcode result, struct netclient_error *err) {
    enum netclient_ended why = netclient_call_ended(ws->call);
    if (why != netclient_ended_not) {
        netclient_set_ended(err, why);
        return;
    }
    netclient_transfer_fault(ws->t, result, true, err);
}

STATUS static enum status ws_not_open(struct netclient_ws *ws, struct netclient_error *err) {
    if (ws->upgraded) {
        return status_ok;
    }
    struct buf line;
    buf_init(&line, ws->a);
    netclient_status_line(&line, ws->t->status, buf_str(&ws->t->reason));
    netclient_fault(err, netclient_fault_other, "websocket: bad handshake: %.*s", NETCLIENT_S(buf_str(&line)));
    buf_drop(&line);
    return status_failed;
}

STATUS enum status netclient_ws_send(struct netclient_ws *ws, enum netclient_ws_kind kind, str data,
                                     struct netclient_error *err) {
    if (ws_not_open(ws, err) != status_ok) {
        return status_failed;
    }
    unsigned flags = 0;
    switch (kind) {
    case netclient_ws_text:
        flags = CURLWS_TEXT;
        break;
    case netclient_ws_binary:
        flags = CURLWS_BINARY;
        break;
    case netclient_ws_close:
        flags = CURLWS_CLOSE;
        break;
    case netclient_ws_ping:
        flags = CURLWS_PING;
        break;
    case netclient_ws_pong:
        flags = CURLWS_PONG;
        break;
    case netclient_ws_none:
    case netclient_ws_end:
        fault("netclient_ws_send: a message of kind %d can't be sent", (int)kind);
    }
    struct platform_mutex *curl_lock = &ws->call->client->curl_lock;
    size_t at = 0;
    for (;;) {
        enum netclient_ended why = netclient_call_ended(ws->call);
        if (why != netclient_ended_not) {
            netclient_set_ended(err, why);
            return status_failed;
        }
        size_t sent = 0;
        platform_mutex_lock(curl_lock);
        // After CURLE_AGAIN curl wants the same payload again, less what it said it sent.
        CURLcode r = curl_ws_send(ws->t->easy, str_slice(data, at, netclient_minus(data.len, at)).ptr,
                                    netclient_minus(data.len, at), &sent, 0, flags);
        platform_mutex_unlock(curl_lock);
        at = netclient_plus(at, sent);
        if (r == CURLE_OK && at == data.len) {
            return status_ok;
        }
        if (r != CURLE_OK && r != CURLE_AGAIN) {
            ws_failed(ws, r, err);
            return status_failed;
        }
        ws_wait(ws, CURL_WAIT_POLLOUT, UINT64_MAX);
    }
}

static bool ws_has(int flags, int bit) {
    return ((unsigned)flags & (unsigned)bit) != 0U;
}

static enum netclient_ws_kind ws_kind(int flags) {
    if (ws_has(flags, CURLWS_TEXT)) {
        return netclient_ws_text;
    }
    if (ws_has(flags, CURLWS_BINARY)) {
        return netclient_ws_binary;
    }
    if (ws_has(flags, CURLWS_CLOSE)) {
        return netclient_ws_close;
    }
    if (ws_has(flags, CURLWS_PING)) {
        return netclient_ws_ping;
    }
    if (ws_has(flags, CURLWS_PONG)) {
        return netclient_ws_pong;
    }
    // A continuation frame: the message's kind came with its first.
    return netclient_ws_none;
}

// Whether a message would pass max: held bytes of it so far, n more now, and left more of this frame.
static bool ws_over(size_t held, size_t n, curl_off_t left, size_t max) {
    size_t total = netclient_plus(held, n);
    return total > max || (left > 0 && (uint64_t)left > netclient_minus(max, total));
}

STATUS enum status netclient_ws_recv(struct netclient_ws *ws, uint64_t ms, enum netclient_ws_kind *kind,
                                     struct buf *out, struct netclient_error *err) {
    *kind = netclient_ws_none;
    if (ws_not_open(ws, err) != status_ok) {
        return status_failed;
    }
    struct platform_mutex *curl_lock = &ws->call->client->curl_lock;
    uint64_t deadline = ms == UINT64_MAX ? UINT64_MAX : netclient_plus(netclient_now_ms(), ms);
    char chunk[16384];
    for (;;) {
        enum netclient_ended why = netclient_call_ended(ws->call);
        if (why != netclient_ended_not) {
            netclient_set_ended(err, why);
            return status_failed;
        }
        size_t n = 0;
        const struct curl_ws_frame *meta = nullptr;
        platform_mutex_lock(curl_lock);
        CURLcode r = curl_ws_recv(ws->t->easy, chunk, sizeof chunk, &n, &meta);
        platform_mutex_unlock(curl_lock);
        if (r == CURLE_OK && meta != nullptr && ws_has(meta->flags, CURLWS_PING)) {
            // It may come between a message's frames, so it is kept apart from the message.
            buf_put(&ws->ping, (str){chunk, n});
            if (meta->bytesleft == 0) {
                const enum status answered = netclient_ws_send(ws, netclient_ws_pong, buf_str(&ws->ping), err);
                buf_clear(&ws->ping);
                if (answered != status_ok) {
                    return status_failed;
                }
            }
            continue;
        }
        if (r == CURLE_OK && meta != nullptr) {
            if (ws->partial_kind == netclient_ws_none) {
                ws->partial_kind = ws_kind(meta->flags);
            }
            if (ws->max_message != 0 && ws_over(ws->partial.len, n, meta->bytesleft, ws->max_message)) {
                netclient_fault(err, netclient_fault_other, "websocket: read limit exceeded");
                return status_failed;
            }
            buf_put(&ws->partial, (str){chunk, n});
            if (meta->bytesleft == 0 && !ws_has(meta->flags, CURLWS_CONT)) {
                *kind = ws->partial_kind;
                buf_put(out, buf_str(&ws->partial));
                buf_clear(&ws->partial);
                ws->partial_kind = netclient_ws_none;
                return status_ok;
            }
            continue;
        }
        if (r == CURLE_GOT_NOTHING) {
            *kind = netclient_ws_end;
            return status_ok;
        }
        if (r != CURLE_OK && r != CURLE_AGAIN) {
            ws_failed(ws, r, err);
            return status_failed;
        }
        if (atomic_exchange(&ws->woken, false)) {
            return status_ok;
        }
        uint64_t now = netclient_now_ms();
        if (now >= deadline) {
            return status_ok;
        }
        ws_wait(ws, CURL_WAIT_POLLIN, deadline - now);
    }
}

void netclient_ws_wake(struct netclient_ws *ws) {
    atomic_store(&ws->woken, true);
    (void)curl_multi_wakeup(ws->t->multi);
}
