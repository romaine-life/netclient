// A cancel ends a wait for a server's answer, on a small scripted server.
#include "helpers.h"
#include "server.h"

#include <platform/core.h>
#include <zlib.h>

#include <string.h>

// A handler's state: a gate it waits on, and what a test hands it.
struct script {
    struct gate gate;
    const char *to;
    str data;
};

static void script_init(struct script *s) {
    *s = (struct script){0};
    gate_init(&s->gate);
}

static str body_of(struct netclient_response *r, struct buf *out) {
    struct netclient_error err;
    if (netclient_response_read_all(r, out, &err) != status_ok) {
        buf_put(out, STR("<read failed: "));
        buf_put(out, netclient_error_text(&err));
        buf_put(out, STR(">"));
    }
    return buf_str(out);
}

// --- A connection is kept for the next call to the same host once a body was read through.

static void ok(void *ctx, size_t hit, const struct seen *req, struct conn *c) {
    (void)ctx;
    (void)hit;
    (void)req;
    server_answer(c, "200 OK", nullptr, 0, STR("ok"));
}

// --- One client on many threads at once, its connections passing between them (ORD-224): curl
// 8.23 counts a pooled connection's peer without a lock, so a transfer's cleanup on one thread and
// the connection's reuse on another raced (TSan, forgejo-api#20) until the client took them in turn.

struct many_gets {
    struct netclient_client *c;
    const char *url;
    size_t failed;
};

static void many_gets(void *arg) {
    struct many_gets *g = arg;
    for (int i = 0; i < 25; i++) {
        struct netclient_response *r = nullptr;
        struct netclient_error err;
        if (netclient_get(g->c, str_from(g->url), &r, &err) != status_ok) {
            g->failed++;
            continue;
        }
        struct buf body;
        buf_init(&body, alloc_heap());
        if (!str_eq(body_of(r, &body), STR("ok"))) {
            g->failed++;
        }
        buf_drop(&body);
        netclient_response_free(r);
    }
}

// The client's lock covers curl's work, not the waits: calls on one client still wait for their
// answers at the same time, so a server that answers none of eight until it has them all answers all.

// --- Cancels: a cancel from another thread ends a call where it is, in Go's words.

static void hold(void *ctx, size_t hit, const struct seen *req, struct conn *c) {
    (void)hit;
    (void)req;
    (void)c;
    struct script *s = ctx;
    (void)gate_take(&s->gate);
}

static void cancel_later(void *arg) {
    netclient_pause_ms(50);
    netclient_cancel_cancel(arg);
}

TEST(cancel_ends_a_wait_for_headers) {
    struct script s;
    script_init(&s);
    struct server *srv = server_start(hold, &s);
    struct netclient_cancel *cancel = netclient_cancel_new();
    struct platform_thread *t = nullptr;
    struct error terr;
    CHECK(platform_thread_start(cancel_later, cancel, 0, "cancel", &t, &terr) == status_ok);
    struct netclient_client *c = netclient_client_new(nullptr);
    struct netclient_request req = {.method = STR("GET"), .url = str_from(srv->url), .cancel = cancel};
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    EXPECT(netclient_send(c, &req, &r, &err) == status_failed);
    struct buf want;
    buf_init(&want, alloc_heap());
    buf_format(&want, "Get \"%s\": context canceled", srv->url);
    EXPECT_STR_EQ(netclient_error_text(&err), buf_str(&want));
    EXPECT(!err.timeout);
    platform_thread_join(t);
    buf_drop(&want);
    netclient_cancel_unref(cancel);
    gate_open(&s.gate);
    server_stop(srv);
    netclient_client_free(c);
    gate_finish(&s.gate);
}
