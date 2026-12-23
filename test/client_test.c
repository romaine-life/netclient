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

// --- One client on many threads at once, its connections passing between them (ORD-224): curl
// 8.23 counts a pooled connection's peer without a lock, so a transfer's cleanup on one thread and
// the connection's reuse on another raced (TSan, forgejo-api#20) until the client took them in turn.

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
