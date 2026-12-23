// The Go package's tests, carried over one for one on a small scripted server and a clock the test
// moves, and the parts of Go's client the client keeps (redirects, gzip, the error's wording): the
// Rust tests.rs in C.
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

// --- A body that stops arriving fails once Idle passes with nothing, naming the host.

static void twenty_then_hold(void *ctx, size_t hit, const struct seen *req, struct conn *c) {
    (void)hit;
    (void)req;
    struct script *s = ctx;
    server_send(c, STR("HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\n0123456789"));
    (void)gate_take(&s->gate);
}

TEST(stalled_body_fails_after_idle) {
    struct script s;
    script_init(&s);
    struct server *srv = server_start(twenty_then_hold, &s);
    struct fake_clock clock;
    fake_init(&clock);
    struct logged log;
    logged_init(&log);
    struct netclient_client *c = test_client(&clock, &log);
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    CHECK(said_ok(netclient_get(c, str_from(srv->url), &r, &err), &err));
    char first[10];
    CHECK(read_exact(r, first, sizeof first));
    fake_advance(&clock, IDLE_MS - 1'000);
    fake_advance(&clock, 1'000);
    char more[10];
    size_t got = 0;
    EXPECT(netclient_response_read(r, more, sizeof more, &got, &err) == status_failed);
    EXPECT_EQ(err.fault, netclient_fault_stall);
    CHECK_CONTAINS(netclient_error_text(&err), srv->addr);
    netclient_response_free(r);
    gate_open(&s.gate);
    server_stop(srv);
    netclient_client_free(c);
    logged_finish(&log);
    fake_finish(&clock);
    gate_finish(&s.gate);
}

// --- A body that keeps moving succeeds however long it takes in all.

static void five_chunks(void *ctx, size_t hit, const struct seen *req, struct conn *c) {
    (void)hit;
    (void)req;
    struct script *s = ctx;
    server_send(c, STR("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"));
    for (int i = 0; i < 5; i++) {
        if (!gate_take(&s->gate)) {
            return;
        }
        server_send(c, STR("5\r\nchunk\r\n"));
    }
    server_send(c, STR("0\r\n\r\n"));
}

TEST(slow_moving_body_succeeds) {
    struct script s;
    script_init(&s);
    struct server *srv = server_start(five_chunks, &s);
    struct fake_clock clock;
    fake_init(&clock);
    struct logged log;
    logged_init(&log);
    struct netclient_client *c = test_client(&clock, &log);
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    CHECK(said_ok(netclient_get(c, str_from(srv->url), &r, &err), &err));
    struct buf got;
    buf_init(&got, alloc_heap());
    for (int i = 0; i < 5; i++) {
        gate_give(&s.gate);
        char chunk[5];
        EXPECT(read_exact(r, chunk, sizeof chunk));
        buf_put(&got, (str){chunk, sizeof chunk});
        fake_advance(&clock, IDLE_MS - 1'000); // five of these are far past Idle in all
    }
    struct buf rest;
    buf_init(&rest, alloc_heap());
    EXPECT(netclient_response_read_all(r, &rest, &err) == status_ok);
    EXPECT_STR_EQ(buf_str(&got), STR("chunkchunkchunkchunkchunk"));
    EXPECT_EQ(rest.len, 0);
    buf_drop(&got);
    buf_drop(&rest);
    netclient_response_free(r);
    gate_open(&s.gate);
    server_stop(srv);
    netclient_client_free(c);
    logged_finish(&log);
    fake_finish(&clock);
    gate_finish(&s.gate);
}

// --- A gateway's 503 is retried, with a line that says the link is slow.

static void busy_then_ok(void *ctx, size_t hit, const struct seen *req, struct conn *c) {
    (void)ctx;
    (void)req;
    if (hit == 1) {
        server_answer(c, "503 Service Unavailable", nullptr, 0, STR("busy\n"));
    } else {
        server_answer(c, "200 OK", nullptr, 0, STR("ok"));
    }
}

TEST(retries_503) {
    struct server *srv = server_start(busy_then_ok, nullptr);
    struct fake_clock clock;
    fake_init(&clock);
    struct logged log;
    logged_init(&log);
    struct netclient_client *c = test_client(&clock, &log);
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    CHECK(said_ok(netclient_get(c, str_from(srv->url), &r, &err), &err));
    EXPECT_EQ(netclient_response_status(r), 200);
    struct buf body;
    buf_init(&body, alloc_heap());
    EXPECT_STR_EQ(body_of(r, &body), STR("ok"));
    EXPECT_EQ(server_hits(srv), 2);
    struct buf want;
    buf_init(&want, alloc_heap());
    buf_format(&want, "slow link to %s: 503 Service Unavailable, retrying (1) in 1s", srv->addr);
    EXPECT_STR_EQ(buf_str(&log.lines), buf_str(&want));
    buf_drop(&body);
    buf_drop(&want);
    netclient_response_free(r);
    server_stop(srv);
    netclient_client_free(c);
    logged_finish(&log);
    fake_finish(&clock);
}

// --- A POST that reached the server is never sent again, even when its answer is lost.

static void drop_it(void *ctx, size_t hit, const struct seen *req, struct conn *c) {
    (void)ctx;
    (void)hit;
    (void)req;
    server_drop(c);
}

TEST(post_not_resent_once_sent) {
    struct server *srv = server_start(drop_it, nullptr);
    struct fake_clock clock;
    fake_init(&clock);
    struct logged log;
    logged_init(&log);
    struct netclient_client *c = test_client(&clock, &log);
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    EXPECT(netclient_post(c, str_from(srv->url), STR("text/plain"), STR("once"), &r, &err) == status_failed);
    EXPECT_EQ(server_hits(srv), 1);
    EXPECT_EQ(log.lines.len, 0);
    server_stop(srv);
    netclient_client_free(c);
    logged_finish(&log);
    fake_finish(&clock);
}

// --- A POST marked Idempotent is sent again after a dropped connection.

static void drop_then_echo(void *ctx, size_t hit, const struct seen *req, struct conn *c) {
    (void)ctx;
    if (hit == 1) {
        server_drop(c);
    } else {
        server_answer(c, "200 OK", nullptr, 0, buf_str(&req->body));
    }
}

TEST(idempotent_post_resent) {
    struct server *srv = server_start(drop_then_echo, nullptr);
    struct fake_clock clock;
    fake_init(&clock);
    struct logged log;
    logged_init(&log);
    struct netclient_client *c = test_client(&clock, &log);
    struct netclient_header type = {STR("Content-Type"), STR("text/plain")};
    struct netclient_request req = {.method = STR("POST"),
                                    .url = str_from(srv->url),
                                    .headers = &type,
                                    .header_count = 1,
                                    .has_body = true,
                                    .body = STR("again"),
                                    .replay = netclient_replay_idempotent};
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    CHECK(said_ok(netclient_send(c, &req, &r, &err), &err));
    struct buf body;
    buf_init(&body, alloc_heap());
    EXPECT_STR_EQ(body_of(r, &body), STR("again"));
    EXPECT_EQ(server_hits(srv), 2);
    EXPECT_CONTAINS(buf_str(&log.lines), "retrying (1)");
    buf_drop(&body);
    netclient_response_free(r);
    server_stop(srv);
    netclient_client_free(c);
    logged_finish(&log);
    fake_finish(&clock);
}

// --- A POST that failed to connect is sent once it can, since none of it went out.

static void echo(void *ctx, size_t hit, const struct seen *req, struct conn *c) {
    (void)ctx;
    (void)hit;
    server_answer(c, "200 OK", nullptr, 0, buf_str(&req->body));
}

TEST(post_retried_after_dial_failure) {
    struct server *srv = server_start(echo, nullptr);
    struct fake_clock clock;
    fake_init(&clock);
    struct logged log;
    logged_init(&log);
    struct netclient_client *c = test_client(&clock, &log);
    struct netclient_error dial;
    netclient_fault(&dial, netclient_fault_dial, "dial tcp 127.0.0.1:1: connection timed out");
    netclient_push_dial_fault(c, &dial);
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    CHECK(said_ok(netclient_post(c, str_from(srv->url), STR("text/plain"), STR("body"), &r, &err), &err));
    struct buf body;
    buf_init(&body, alloc_heap());
    EXPECT_STR_EQ(body_of(r, &body), STR("body"));
    EXPECT_EQ(server_hits(srv), 1);
    EXPECT_CONTAINS(buf_str(&log.lines), "connection timed out, retrying (1) in 1s");
    buf_drop(&body);
    netclient_response_free(r);
    server_stop(srv);
    netclient_client_free(c);
    logged_finish(&log);
    fake_finish(&clock);
}

// --- A body that breaks part-way resumes with a Range request, not from the start.

static void forty_then_ranges(void *ctx, size_t hit, const struct seen *req, struct conn *c) {
    (void)hit;
    struct script *s = ctx;
    str range = seen_header(req, "Range");
    if (range.len == 0) {
        server_send(c, STR("HTTP/1.1 200 OK\r\nETag: \"v1\"\r\nAccept-Ranges: bytes\r\nContent-Length: 100\r\n\r\n"));
        server_send(c, str_slice(s->data, 0, 40));
        server_drop(c);
        return;
    }
    size_t start = 0;
    for (size_t i = 6; i < range.len && range.ptr[i] >= '0' && range.ptr[i] <= '9'; i++) {
        start = start * 10 + (size_t)(range.ptr[i] - '0');
    }
    char content_range[64];
    snprintf(content_range, sizeof content_range, "bytes %zu-99/100", start);
    struct netclient_header headers[] = {{STR("ETag"), STR("\"v1\"")}, {STR("Content-Range"), str_from(content_range)}};
    server_answer(c, "206 Partial Content", headers, 2, str_slice(s->data, start, 100 - start));
}

TEST(range_resume) {
    struct buf data;
    buf_init(&data, alloc_heap());
    for (int i = 0; i < 10; i++) {
        buf_put(&data, STR("abcdefghij"));
    }
    struct script s;
    script_init(&s);
    s.data = buf_str(&data);
    struct server *srv = server_start(forty_then_ranges, &s);
    struct fake_clock clock;
    fake_init(&clock);
    struct logged log;
    logged_init(&log);
    struct netclient_client *c = test_client(&clock, &log);
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    CHECK(said_ok(netclient_get(c, str_from(srv->url), &r, &err), &err));
    struct buf got;
    buf_init(&got, alloc_heap());
    EXPECT_STR_EQ(body_of(r, &got), buf_str(&data));
    struct buf ranges;
    buf_init(&ranges, alloc_heap());
    for (size_t i = 0; i < server_hits(srv); i++) {
        struct seen seen = server_seen(srv, i);
        str range = seen_header(&seen, "Range"), if_range = seen_header(&seen, "If-Range");
        buf_format(&ranges, "%s%.*s|%.*s", i == 0 ? "" : ",", NETCLIENT_S(range), NETCLIENT_S(if_range));
    }
    EXPECT_STR_EQ(buf_str(&ranges), STR("|,bytes=40-|\"v1\""));
    EXPECT_CONTAINS(buf_str(&log.lines), "resuming at byte 40 (1)");
    buf_drop(&got);
    buf_drop(&ranges);
    netclient_response_free(r);
    server_stop(srv);
    netclient_client_free(c);
    logged_finish(&log);
    fake_finish(&clock);
    gate_finish(&s.gate);
    buf_drop(&data);
}

// --- A host that never answers is given up on after GiveUp, the error naming it and how long it
// was tried.

TEST(gives_up_after_budget) {
    struct fake_clock clock;
    fake_init(&clock);
    struct logged log;
    logged_init(&log);
    struct netclient_client *c = test_client(&clock, &log);
    for (int i = 0; i < 100; i++) {
        struct netclient_error dial;
        netclient_fault(&dial, netclient_fault_dial, "dial tcp 10.0.0.1:81: no route to host");
        netclient_push_dial_fault(c, &dial);
    }
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    CHECK(netclient_get(c, STR("http://home.example:81/x"), &r, &err) == status_failed);
    EXPECT_EQ(err.fault, netclient_fault_gave_up);
    EXPECT_CONTAINS(netclient_error_text(&err), "gave up on home.example:81 after 10m");
    EXPECT_GE(clock.slept_count, 20);
    EXPECT_EQ(clock.slept[0], 1'000);
    EXPECT_EQ(clock.slept[5], netclient_default_max_pause_ms);
    netclient_client_free(c);
    logged_finish(&log);
    fake_finish(&clock);
}

// --- A 503 still there at the end is the caller's to read, after a giving-up line.

static void bad_gateway(void *ctx, size_t hit, const struct seen *req, struct conn *c) {
    (void)ctx;
    (void)hit;
    (void)req;
    server_answer(c, "502 Bad Gateway", nullptr, 0, STR("down\n"));
}

TEST(gives_up_on_503_with_the_answer) {
    struct server *srv = server_start(bad_gateway, nullptr);
    struct fake_clock clock;
    fake_init(&clock);
    struct logged log;
    logged_init(&log);
    struct netclient_client *c = test_client_with(&clock, &log, (struct netclient_options){.give_up_ms = 5'000});
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    CHECK(said_ok(netclient_get(c, str_from(srv->url), &r, &err), &err));
    EXPECT_EQ(netclient_response_status(r), 502);
    EXPECT_CONTAINS(buf_str(&log.lines), "giving up after 5s");
    netclient_response_free(r);
    server_stop(srv);
    netclient_client_free(c);
    logged_finish(&log);
    fake_finish(&clock);
}

// --- A NoReplay PUT is not sent again once it went out.

static void always_busy(void *ctx, size_t hit, const struct seen *req, struct conn *c) {
    (void)ctx;
    (void)hit;
    (void)req;
    server_answer(c, "503 Service Unavailable", nullptr, 0, STR("busy\n"));
}

TEST(no_replay_put) {
    struct server *srv = server_start(always_busy, nullptr);
    struct fake_clock clock;
    fake_init(&clock);
    struct logged log;
    logged_init(&log);
    struct netclient_client *c = test_client(&clock, &log);
    struct netclient_request req = {
        .method = STR("PUT"), .url = str_from(srv->url), .has_body = true, .body = STR("v2"), .replay = netclient_replay_never};
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    CHECK(said_ok(netclient_send(c, &req, &r, &err), &err));
    EXPECT_EQ(netclient_response_status(r), 503);
    EXPECT_EQ(server_hits(srv), 1);
    netclient_response_free(r);
    server_stop(srv);
    netclient_client_free(c);
    logged_finish(&log);
    fake_finish(&clock);
}

// --- Go's client follows a redirect, turning a POST into a GET on 302 and keeping a credential only
// for the same host.

static void other_host(void *ctx, size_t hit, const struct seen *req, struct conn *c) {
    (void)ctx;
    (void)hit;
    struct buf out;
    buf_init(&out, alloc_heap());
    str auth = seen_header(req, "Authorization");
    buf_format(&out, "%.*s %.*s auth=%.*s", NETCLIENT_S(buf_str(&req->method)), NETCLIENT_S(buf_str(&req->target)), NETCLIENT_S(auth));
    server_answer(c, "200 OK", nullptr, 0, buf_str(&out));
    buf_drop(&out);
}

static void redirecting(void *ctx, size_t hit, const struct seen *req, struct conn *c) {
    (void)hit;
    struct script *s = ctx;
    str target = buf_str(&req->target);
    if (str_eq(target, STR("/same"))) {
        struct buf out;
        buf_init(&out, alloc_heap());
        str auth = seen_header(req, "Authorization"), ref = seen_header(req, "Referer");
        buf_format(&out, "%.*s auth=%.*s ref=%.*s", NETCLIENT_S(buf_str(&req->method)), NETCLIENT_S(auth), NETCLIENT_S(ref));
        server_answer(c, "200 OK", nullptr, 0, buf_str(&out));
        buf_drop(&out);
    } else if (str_eq(target, STR("/away"))) {
        struct netclient_header to = {STR("Location"), str_from(s->to)};
        server_answer(c, "302 Found", &to, 1, STR(""));
    } else {
        struct netclient_header to = {STR("Location"), STR("/same")};
        server_answer(c, "302 Found", &to, 1, STR(""));
    }
}

TEST(redirects_as_gos_client) {
    struct server *other = server_start(other_host, nullptr);
    char to[96];
    snprintf(to, sizeof to, "http://localhost:%u/there", (unsigned)other->port);
    struct script s;
    script_init(&s);
    s.to = to;
    struct server *srv = server_start(redirecting, &s);
    struct fake_clock clock;
    fake_init(&clock);
    struct logged log;
    logged_init(&log);
    struct netclient_client *c = test_client(&clock, &log);
    char url[128];
    snprintf(url, sizeof url, "http://%s/start", srv->addr);
    struct netclient_header post_headers[] = {{STR("Content-Type"), STR("text/plain")}, {STR("Authorization"), STR("secret")}};
    struct netclient_request post = {
        .method = STR("POST"), .url = str_from(url), .headers = post_headers, .header_count = 2, .has_body = true, .body = STR("x")};
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    CHECK(said_ok(netclient_send(c, &post, &r, &err), &err));
    struct buf body, want;
    buf_init(&body, alloc_heap());
    buf_init(&want, alloc_heap());
    buf_format(&want, "GET auth=secret ref=http://%s/start", srv->addr);
    EXPECT_STR_EQ(body_of(r, &body), buf_str(&want));
    netclient_response_free(r);

    snprintf(url, sizeof url, "http://%s/away", srv->addr);
    struct netclient_header auth = {STR("Authorization"), STR("secret")};
    struct netclient_request away = {.method = STR("GET"), .url = str_from(url), .headers = &auth, .header_count = 1};
    CHECK(said_ok(netclient_send(c, &away, &r, &err), &err));
    buf_clear(&body);
    EXPECT_STR_EQ(body_of(r, &body), STR("GET /there auth="));
    netclient_response_free(r);

    // Never: the redirect is the answer.
    struct netclient_client *never = test_client_with(&clock, &log, (struct netclient_options){.redirects = netclient_redirects_never});
    CHECK(said_ok(netclient_get(never, str_from(url), &r, &err), &err));
    EXPECT_EQ(netclient_response_status(r), 302);
    netclient_response_free(r);
    buf_drop(&body);
    buf_drop(&want);
    server_stop(srv);
    server_stop(other);
    netclient_client_free(c);
    netclient_client_free(never);
    logged_finish(&log);
    fake_finish(&clock);
    gate_finish(&s.gate);
}

static void endless(void *ctx, size_t hit, const struct seen *req, struct conn *c) {
    (void)ctx;
    (void)req;
    char where[32];
    snprintf(where, sizeof where, "/%zu", hit);
    struct netclient_header to = {STR("Location"), str_from(where)};
    server_answer(c, "302 Found", &to, 1, STR(""));
}

TEST(ten_redirects_are_the_limit) {
    struct server *srv = server_start(endless, nullptr);
    struct fake_clock clock;
    fake_init(&clock);
    struct logged log;
    logged_init(&log);
    struct netclient_client *c = test_client(&clock, &log);
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    CHECK(netclient_get(c, str_from(srv->url), &r, &err) == status_failed);
    EXPECT_STR_EQ(netclient_error_text(&err), STR("Get \"/10\": stopped after 10 redirects"));
    EXPECT_EQ(server_hits(srv), 10);
    server_stop(srv);
    netclient_client_free(c);
    logged_finish(&log);
    fake_finish(&clock);
}

// --- Gzip is asked for and unpacked, its headers gone, unless the caller set an encoding.

static void maybe_gzip(void *ctx, size_t hit, const struct seen *req, struct conn *c) {
    (void)ctx;
    (void)hit;
    str asked = seen_header(req, "Accept-Encoding");
    if (!str_eq(asked, STR("gzip"))) {
        server_answer(c, "200 OK", nullptr, 0, asked);
        return;
    }
    // A gzip member with one stored (unpacked) deflate block: only inflate is built in.
    const char text[] = "unpacked";
    const size_t len = sizeof text - 1;
    unsigned char packed[64] = {0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff, 1, (unsigned char)len, 0,
                                (unsigned char)~len, 0xff};
    size_t n = 15;
    memcpy(&packed[n], text, len);
    n += len;
    uLong crc = crc32(crc32(0, nullptr, 0), (const Bytef *)text, (uInt)len);
    for (int i = 0; i < 4; i++) {
        packed[n++] = (unsigned char)(crc >> (8 * i));
    }
    for (int i = 0; i < 4; i++) {
        packed[n++] = (unsigned char)(len >> (8 * i));
    }
    struct netclient_header encoding = {STR("Content-Encoding"), STR("gzip")};
    server_answer(c, "200 OK", &encoding, 1, (str){(const char *)packed, n});
}

TEST(gzip_is_asked_for_and_unpacked) {
    struct server *srv = server_start(maybe_gzip, nullptr);
    struct fake_clock clock;
    fake_init(&clock);
    struct logged log;
    logged_init(&log);
    struct netclient_client *c = test_client(&clock, &log);
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    CHECK(said_ok(netclient_get(c, str_from(srv->url), &r, &err), &err));
    EXPECT(netclient_response_uncompressed(r));
    str value;
    EXPECT(!netclient_response_header(r, STR("Content-Encoding"), &value));
    uint64_t length = 0;
    EXPECT(!netclient_response_content_length(r, &length));
    struct buf body;
    buf_init(&body, alloc_heap());
    EXPECT_STR_EQ(body_of(r, &body), STR("unpacked"));
    netclient_response_free(r);
    struct netclient_header mine = {STR("Accept-Encoding"), STR("identity")};
    struct netclient_request req = {.method = STR("GET"), .url = str_from(srv->url), .headers = &mine, .header_count = 1};
    CHECK(said_ok(netclient_send(c, &req, &r, &err), &err));
    buf_clear(&body);
    EXPECT_STR_EQ(body_of(r, &body), STR("identity"));
    netclient_response_free(r);
    buf_drop(&body);
    server_stop(srv);
    netclient_client_free(c);
    logged_finish(&log);
    fake_finish(&clock);
}

// --- A failure reads as Go's *url.Error does, and a refused connection isn't a timeout.

TEST(errors_read_as_gos) {
    uint16_t port = server_closed_port();
    struct netclient_client *c = netclient_client_new(&(struct netclient_options){.no_retry = true});
    char url[64];
    snprintf(url, sizeof url, "http://127.0.0.1:%u/x", (unsigned)port);
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    CHECK(netclient_post(c, str_from(url), STR("text/plain"), STR("b"), &r, &err) == status_failed);
    struct buf want;
    buf_init(&want, alloc_heap());
    buf_format(&want, "Post \"%s\": dial tcp 127.0.0.1:%u: %s: ", url, (unsigned)port, netclient_connect_op);
    EXPECT(str_starts_with(netclient_error_text(&err), buf_str(&want)));
    EXPECT(!err.timeout);
    EXPECT(str_starts_with(netclient_error_detail(&err), STR("dial tcp ")));
    if (!str_starts_with(netclient_error_text(&err), buf_str(&want))) {
        FAIL("got %.*s", NETCLIENT_S(netclient_error_text(&err)));
    }
    buf_drop(&want);
    netclient_client_free(c);
}

// --- A connection is kept for the next call to the same host once a body was read through.

static void ok(void *ctx, size_t hit, const struct seen *req, struct conn *c) {
    (void)ctx;
    (void)hit;
    (void)req;
    server_answer(c, "200 OK", nullptr, 0, STR("ok"));
}

TEST(connections_are_reused) {
    struct server *srv = server_start(ok, nullptr);
    struct fake_clock clock;
    fake_init(&clock);
    struct logged log;
    logged_init(&log);
    struct netclient_client *c = test_client(&clock, &log);
    for (int i = 0; i < 3; i++) {
        struct netclient_response *r = nullptr;
        struct netclient_error err;
        CHECK(said_ok(netclient_get(c, str_from(srv->url), &r, &err), &err));
        struct buf body;
        buf_init(&body, alloc_heap());
        EXPECT_STR_EQ(body_of(r, &body), STR("ok"));
        buf_drop(&body);
        netclient_response_free(r);
    }
    EXPECT_EQ(server_hits(srv), 3);
    EXPECT_EQ(server_conns(srv), 1);
    server_stop(srv);
    netclient_client_free(c);
    logged_finish(&log);
    fake_finish(&clock);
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

TEST(one_client_serves_many_threads) {
    struct server *srv = server_start(ok, nullptr);
    struct netclient_client *c = netclient_client_new(&(struct netclient_options){.no_retry = true});
    enum : size_t { threads = 8 };
    struct many_gets gets[threads];
    struct platform_thread *t[threads];
    for (size_t i = 0; i < threads; i++) {
        gets[i] = (struct many_gets){.c = c, .url = srv->url};
        struct error terr;
        CHECK(platform_thread_start(many_gets, &gets[i], 0, "gets", &t[i], &terr) == status_ok);
    }
    for (size_t i = 0; i < threads; i++) {
        platform_thread_join(t[i]);
        EXPECT_EQ(gets[i].failed, 0U);
    }
    EXPECT_EQ(server_hits(srv), threads * 25);
    // The connections passed between the threads rather than one each per call.
    EXPECT(server_conns(srv) < threads * 25);
    server_stop(srv);
    netclient_client_free(c);
}

// The client's lock covers curl's work, not the waits: calls on one client still wait for their
// answers at the same time, so a server that answers none of eight until it has them all answers all.

enum : size_t { GETS_AT_ONCE = 8 };

struct all_in {
    struct platform_mutex lock;
    struct platform_cond comes;
    size_t in;
};

static void ok_once_all_are_in(void *ctx, size_t hit, const struct seen *req, struct conn *c) {
    (void)hit;
    (void)req;
    struct all_in *a = ctx;
    platform_mutex_lock(&a->lock);
    a->in++;
    platform_cond_broadcast(&a->comes);
    for (bool in_time = true; a->in < GETS_AT_ONCE && in_time;) {
        in_time = platform_cond_wait_ms(&a->comes, &a->lock, 60'000);
    }
    bool all = a->in >= GETS_AT_ONCE;
    platform_mutex_unlock(&a->lock);
    server_answer(c, "200 OK", nullptr, 0, all ? STR("ok") : STR("alone"));
}

static void one_get(void *arg) {
    struct many_gets *g = arg;
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    if (netclient_get(g->c, str_from(g->url), &r, &err) != status_ok) {
        g->failed++;
        return;
    }
    struct buf body;
    buf_init(&body, alloc_heap());
    if (!str_eq(body_of(r, &body), STR("ok"))) {
        g->failed++;
    }
    buf_drop(&body);
    netclient_response_free(r);
}

TEST(calls_on_one_client_wait_at_the_same_time) {
    struct all_in all = {0};
    platform_mutex_init(&all.lock);
    platform_cond_init(&all.comes);
    struct server *srv = server_start(ok_once_all_are_in, &all);
    struct netclient_client *c = netclient_client_new(&(struct netclient_options){.no_retry = true});
    enum : size_t { threads = GETS_AT_ONCE };
    struct many_gets gets[threads];
    struct platform_thread *t[threads];
    for (size_t i = 0; i < threads; i++) {
        gets[i] = (struct many_gets){.c = c, .url = srv->url};
        struct error terr;
        CHECK(platform_thread_start(one_get, &gets[i], 0, "get", &t[i], &terr) == status_ok);
    }
    for (size_t i = 0; i < threads; i++) {
        platform_thread_join(t[i]);
        EXPECT_EQ(gets[i].failed, 0U);
    }
    server_stop(srv);
    platform_cond_finish(&all.comes);
    platform_mutex_finish(&all.lock);
    netclient_client_free(c);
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

// A cancel's stop ends ix/retry's wait beside it at once: its own cancel, its parent's, and one asked after the end.
static bool never(void *context) {
    (void)context;
    return false;
}

TEST(a_cancel_s_stop_ends_a_wait_beside_it) {
    struct netclient_cancel *parent = netclient_cancel_new();
    struct netclient_cancel *child = netclient_cancel_child(parent);
    struct retry_stop *stop = netclient_cancel_stop(child);
    EXPECT(stop == netclient_cancel_stop(child)); // one, the cancel's
    EXPECT(!retry_stopped(stop));
    struct platform_thread *t = nullptr;
    struct error terr;
    CHECK(platform_thread_start(cancel_later, parent, 0, "cancel", &t, &terr) == status_ok);
    struct retry_ready *r = retry_ready_new();
    struct error err = {0};
    uint64_t start = platform_timer_ms();
    EXPECT(retry_ready_wait(r, STR("x"), 60000, stop, never, nullptr, &err) == status_failed);
    EXPECT(platform_timer_ms() - start < 30000);
    EXPECT(retry_stopped(stop));
    EXPECT(netclient_cancel_ended(child) == netclient_ended_canceled);
    platform_thread_join(t);
    // asked once it has ended: stopped already
    struct netclient_cancel *ended = netclient_cancel_new();
    netclient_cancel_cancel(ended);
    EXPECT(retry_stopped(netclient_cancel_stop(ended)));
    retry_ready_free(r);
    netclient_cancel_unref(ended);
    netclient_cancel_unref(child);
    netclient_cancel_unref(parent);
}

// A request whose cancel has already ended sends nothing.
TEST(cancelled_before_sending_sends_nothing) {
    struct server *srv = server_start(ok, nullptr);
    struct netclient_cancel *cancel = netclient_cancel_new();
    netclient_cancel_cancel(cancel);
    struct netclient_client *c = netclient_client_new(nullptr);
    struct netclient_header type = {STR("Content-Type"), STR("text/plain")};
    struct netclient_request req = {.method = STR("POST"),
                                    .url = str_from(srv->url),
                                    .headers = &type,
                                    .header_count = 1,
                                    .has_body = true,
                                    .body = STR("x"),
                                    .cancel = cancel};
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    EXPECT(netclient_send(c, &req, &r, &err) == status_failed);
    EXPECT_STR_EQ(netclient_error_detail(&err), STR("context canceled"));
    EXPECT_EQ(server_hits(srv), 0);
    netclient_cancel_unref(cancel);
    server_stop(srv);
    netclient_client_free(c);
}

// A deadline ends a call as a timeout.
TEST(a_deadline_is_a_timeout) {
    struct script s;
    script_init(&s);
    struct server *srv = server_start(hold, &s);
    struct netclient_cancel *cancel = netclient_cancel_with_timeout(50);
    struct netclient_client *c = netclient_client_new(nullptr);
    struct netclient_request req = {.method = STR("GET"), .url = str_from(srv->url), .cancel = cancel};
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    EXPECT(netclient_send(c, &req, &r, &err) == status_failed);
    EXPECT_STR_EQ(netclient_error_detail(&err), STR("context deadline exceeded"));
    EXPECT(err.timeout);
    netclient_cancel_unref(cancel);
    gate_open(&s.gate);
    server_stop(srv);
    netclient_client_free(c);
    gate_finish(&s.gate);
}

// A cancel ends a body part-way, after the bytes already read, and ends a read in progress.
TEST(cancel_ends_a_body_read) {
    struct script s;
    script_init(&s);
    struct server *srv = server_start(twenty_then_hold, &s);
    struct netclient_cancel *cancel = netclient_cancel_new();
    struct netclient_client *c = netclient_client_new(nullptr);
    struct netclient_request req = {.method = STR("GET"), .url = str_from(srv->url), .cancel = cancel};
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    CHECK(said_ok(netclient_send(c, &req, &r, &err), &err));
    char first[10];
    EXPECT(read_exact(r, first, sizeof first));
    struct platform_thread *t = nullptr;
    struct error terr;
    CHECK(platform_thread_start(cancel_later, cancel, 0, "cancel", &t, &terr) == status_ok);
    char more[10];
    size_t got = 0;
    EXPECT(netclient_response_read(r, more, sizeof more, &got, &err) == status_failed);
    EXPECT_STR_EQ(netclient_error_text(&err), STR("context canceled"));
    EXPECT(err.fault != netclient_fault_stall && err.fault != netclient_fault_gave_up);
    platform_thread_join(t);
    netclient_response_free(r);
    netclient_cancel_unref(cancel);
    gate_open(&s.gate);
    server_stop(srv);
    netclient_client_free(c);
    gate_finish(&s.gate);
}

// The retry line logged, then the request cancelled: the cancel lands as the pause begins, with
// no timer to race the first request (world batch 30, ORD-1144).
struct cancel_on_log {
    struct logged log;
    struct netclient_cancel *cancel;
};

static void cancel_on_log_line(void *ctx, str line) {
    struct cancel_on_log *l = ctx;
    logged_line(&l->log, line);
    netclient_cancel_cancel(l->cancel);
}

// A cancel ends a retry's pause, which Go's context ends at once.
TEST(cancel_ends_a_retry_pause) {
    struct server *srv = server_start(always_busy, nullptr);
    struct cancel_on_log log;
    logged_init(&log.log);
    log.cancel = netclient_cancel_new();
    struct netclient_cancel *cancel = log.cancel;
    struct netclient_options o = {.first_pause_ms = 60'000, .log = cancel_on_log_line, .log_ctx = &log};
    struct netclient_client *c = netclient_client_timed(&o, nullptr, no_jitter, nullptr);
    struct netclient_request req = {.method = STR("GET"), .url = str_from(srv->url), .cancel = cancel};
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    EXPECT(netclient_send(c, &req, &r, &err) == status_failed);
    EXPECT_STR_EQ(netclient_error_detail(&err), STR("context canceled"));
    struct buf want;
    buf_init(&want, alloc_heap());
    buf_format(&want, "slow link to %s: 503 Service Unavailable, retrying (1) in 1m0s", srv->addr);
    EXPECT_STR_EQ(buf_str(&log.log.lines), buf_str(&want));
    EXPECT_EQ(server_hits(srv), 1);
    buf_drop(&want);
    netclient_cancel_unref(cancel);
    server_stop(srv);
    netclient_client_free(c);
    logged_finish(&log.log);
}

// --- A request's idle limit takes the client's place, for its body alone.

TEST(a_requests_idle_limit_replaces_the_clients) {
    struct script s;
    script_init(&s);
    struct server *srv = server_start(twenty_then_hold, &s);
    struct fake_clock clock;
    fake_init(&clock);
    struct logged log;
    logged_init(&log);
    struct netclient_client *c = test_client(&clock, &log);
    struct netclient_request req = {.method = STR("GET"), .url = str_from(srv->url), .idle_ms = 300'000};
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    CHECK(said_ok(netclient_send(c, &req, &r, &err), &err));
    char first[10];
    EXPECT(read_exact(r, first, sizeof first));
    // Past the client's 60 s, still within the request's 5 minutes.
    fake_advance(&clock, IDLE_MS + 1'000);
    fake_advance(&clock, 300'000 - IDLE_MS);
    char more[10];
    size_t got = 0;
    EXPECT(netclient_response_read(r, more, sizeof more, &got, &err) == status_failed);
    struct buf want;
    buf_init(&want, alloc_heap());
    buf_format(&want, "no data from %s for 5m0s", srv->addr);
    EXPECT_STR_EQ(netclient_error_text(&err), buf_str(&want));
    buf_drop(&want);
    netclient_response_free(r);
    gate_open(&s.gate);
    server_stop(srv);
    netclient_client_free(c);
    logged_finish(&log);
    fake_finish(&clock);
    gate_finish(&s.gate);
}

// --- A client given a Unix socket sends every request there, as Docker's API is read on the NAS
// (homesvc, ORD-390); the URL's host is only its Host header.

TEST(a_unix_socket_in_place_of_the_host) {
    struct buf path;
    buf_init(&path, alloc_heap());
    struct buf dir;
    buf_init(&dir, alloc_heap());
    platform_temp_dir(&dir);
    char name[64];
    snprintf(name, sizeof name, "netclient-%lld.sock", (long long)platform_unix_ns());
    platform_path_join(&path, buf_str(&dir), str_from(name));
    buf_drop(&dir);
    buf_put_byte(&path, 0);
    struct server *srv = server_start_unix(ok, nullptr, path.ptr);
    str socket = {path.ptr, path.len - 1};
    struct netclient_client *c = netclient_client_new(&(struct netclient_options){.no_retry = true, .unix_socket = socket});
    for (int i = 0; i < 2; i++) {
        struct netclient_response *r = nullptr;
        struct netclient_error err;
        CHECK(said_ok(netclient_get(c, STR("http://localhost/v1.41/containers/json?all=1"), &r, &err), &err));
        struct buf body;
        buf_init(&body, alloc_heap());
        EXPECT_STR_EQ(body_of(r, &body), STR("ok"));
        buf_drop(&body);
        netclient_response_free(r);
    }
    EXPECT_EQ(server_hits(srv), 2);
    EXPECT_EQ(server_conns(srv), 1);
    struct seen first = server_seen(srv, 0);
    EXPECT_STR_EQ(buf_str(&first.target), STR("/v1.41/containers/json?all=1"));
    EXPECT_STR_EQ(seen_header(&first, "Host"), STR("localhost"));
    server_stop(srv);
    netclient_client_free(c);

    // Once nothing listens there, the call fails as a dial does.
    struct error gone;
    CHECK(platform_file_remove(socket, &gone) == status_ok);
    c = netclient_client_new(&(struct netclient_options){.no_retry = true, .unix_socket = socket});
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    EXPECT(netclient_get(c, STR("http://localhost/_ping"), &r, &err) == status_failed);
    EXPECT(!err.timeout);
    netclient_client_free(c);
    buf_drop(&path);
}
