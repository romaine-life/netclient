// At night (nightly), as it takes some two seconds of waiting: a big body on a slow line arrives, on a small scripted server.
#include "../src/netclient_internal.h"
#include "server.h"

#include <test_harness.h>

// --- A body that takes longer to send than the wait for the headers, and moves all the while

static void taken(void *ctx, size_t hit, const struct seen *req, struct conn *c) {
    (void)ctx, (void)hit, (void)req;
    static const char ok[] = "HTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n";
    (void)send(c->s, ok, sizeof ok - 1, 0);
}

// ix's nightly copies go to Azure in files of 64 MiB: cut after a minute, one never got there on a line slower than 9 Mbit/s.
TEST(a_big_body_on_a_slow_line_arrives) {
    enum : size_t { BODY = (size_t)24 << 20 };
    struct server *srv = server_start(taken, nullptr);
    srv->slow_ms = 80; // some two seconds for all of it
    struct netclient_client *c = netclient_client_new(&(struct netclient_options){.headers_ms = 1000, .no_retry = true});
    char *body = ALLOC_ZEROED(alloc_heap(), char, BODY);
    struct netclient_request req = {.method = STR("PUT"), .url = str_from(srv->url), .has_body = true, .body = {body, BODY}};
    struct netclient_response *r = nullptr;
    struct netclient_error err = {};
    const bool sent = netclient_send(c, &req, &r, &err) == status_ok;
    EXPECT_STR_EQ(sent ? STR("") : netclient_error_text(&err), STR(""));
    EXPECT(sent && netclient_response_status(r) == 201);
    netclient_response_free(r);
    server_stop(srv);
    netclient_client_free(c);
    ALLOC_DROP(alloc_heap(), body, BODY);
}
