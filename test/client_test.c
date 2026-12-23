// A cancel ends a wait for a server's answer, on a small scripted server.
#include "../src/netclient_internal.h"
#include "server.h"

#include <platform/core.h>

#include <string.h>

#include <test_harness.h>

// A handler's state: a gate it waits on.
struct script {
    struct gate gate;
};

static void script_init(struct script *s) {
    *s = (struct script){0};
    gate_init(&s->gate);
}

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
