// The WebSocket client (src/ws.c) against a server of the test's own on 127.0.0.1: the upgrade with
// its subprotocol, whole messages each way (one in two frames, one past 64 KiB), the server's close,
// a refused upgrade, a wait that times out, a wait the cancel ends, a wait a wake ends, a message
// past the limit, and a connection that ends without a close. Every read the server makes is
// bounded, so a client that never sends fails the test rather than hanging it.
#include "netclient.h"

#include <test_harness.h>
#include <psa/crypto.h>
#include <stdio.h>
#include <string.h>

#include "platform/core.h"
#include "platform/ipc.h"
#include "platform/thread.h"

// --- The server -------------------------------------------------------------------------------------

enum script {
    script_echo,    // echoes a message, sends one in two frames and a big one, then closes
    script_refuse,  // answers the upgrade 403
    script_quiet,   // takes the upgrade, then waits for the test's word and drops the connection
};

struct server {
    struct platform_tcp_listener l;
    uint16_t port;
    enum script script;
    struct platform_thread *thread;
    struct platform_queue *go; // script_quiet's word to drop
    struct buf request;        // the upgrade request as it came
    bool ok;                   // the script ran to its end
    char why[256];
};

static bool read_exact(struct platform_stream s, uint8_t *b, size_t n) {
    size_t at = 0;
    while (at < n) {
        size_t got = 0;
        enum platform_stream_failure why;
        struct error err;
        if (platform_stream_read_within(s, &b[at], n - at, 5000, &got, &why, &err) != status_ok || got == 0) {
            return false;
        }
        at += got;
    }
    return true;
}

// One frame from the client, which masks every frame: its opcode and payload.
static bool read_frame(struct platform_stream s, uint8_t *opcode, bool *fin, struct buf *payload) {
    uint8_t h[2];
    if (!read_exact(s, h, 2)) {
        return false;
    }
    *fin = (h[0] & 0x80) != 0;
    *opcode = h[0] & 0x0F;
    if ((h[1] & 0x80) == 0) {
        return false; // a client's frame is always masked
    }
    uint64_t len = h[1] & 0x7F;
    if (len == 126) {
        uint8_t e[2];
        if (!read_exact(s, e, 2)) {
            return false;
        }
        len = ((uint64_t)e[0] << 8) | e[1];
    } else if (len == 127) {
        uint8_t e[8];
        if (!read_exact(s, e, 8)) {
            return false;
        }
        len = 0;
        for (int i = 0; i < 8; i++) {
            len = (len << 8) | e[i];
        }
    }
    uint8_t mask[4];
    if (!read_exact(s, mask, 4) || len > 1'000'000) {
        return false;
    }
    uint8_t *data = ALLOC(alloc_heap(), uint8_t, len + 1);
    bool read = read_exact(s, data, len);
    for (uint64_t i = 0; i < len; i++) {
        data[i] ^= mask[i % 4];
    }
    if (read) {
        buf_put(payload, (str){(const char *)data, len});
    }
    ALLOC_DROP(alloc_heap(), data, len + 1);
    return read;
}

// A server's frame, unmasked.
static bool write_frame(struct platform_stream s, uint8_t first, str payload) {
    struct buf f = {0};
    buf_init(&f, alloc_heap());
    buf_put_byte(&f, (char)first);
    if (payload.len < 126) {
        buf_put_byte(&f, (char)payload.len);
    } else if (payload.len < 65536) {
        buf_put_byte(&f, 126);
        buf_put_byte(&f, (char)(payload.len >> 8));
        buf_put_byte(&f, (char)(payload.len & 0xFF));
    } else {
        buf_put_byte(&f, 127);
        for (int i = 7; i >= 0; i--) {
            buf_put_byte(&f, (char)((uint64_t)payload.len >> (8 * i)));
        }
    }
    buf_put(&f, payload);
    struct error err;
    bool ok = platform_stream_write_all(s, buf_str(&f), &err) == status_ok;
    buf_drop(&f);
    return ok;
}

static void base64(struct buf *out, const uint8_t *b, size_t n) {
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t i = 0; i < n; i += 3) {
        uint32_t v = (uint32_t)b[i] << 16;
        if (i + 1 < n) {
            v |= (uint32_t)b[i + 1] << 8;
        }
        if (i + 2 < n) {
            v |= b[i + 2];
        }
        for (size_t j = 0; j < 4; j++) {
            buf_put_byte(out, i + j <= n ? alphabet[(v >> (18 - 6 * j)) & 63] : '=');
        }
    }
}

// The value of a request header, its name in any case.
static str header_of(str request, str name) {
    size_t at = 0;
    while (at < request.len) {
        size_t end = at;
        while (end < request.len && request.ptr[end] != '\r') {
            end++;
        }
        str line = str_slice(request, at, end - at);
        if (line.len > name.len + 1 && line.ptr[name.len] == ':') {
            bool same = true;
            for (size_t i = 0; i < name.len; i++) {
                char x = line.ptr[i], y = name.ptr[i];
                if ((x | 0x20) != (y | 0x20)) {
                    same = false;
                }
            }
            if (same) {
                str v = str_slice(line, name.len + 1, SIZE_MAX);
                while (v.len > 0 && v.ptr[0] == ' ') {
                    v = str_slice(v, 1, SIZE_MAX);
                }
                return v;
            }
        }
        at = end + 2;
    }
    return STR("");
}

static bool server_fail(struct server *sv, const char *why) {
    snprintf(sv->why, sizeof sv->why, "%s", why);
    return false;
}

static bool serve_upgrade(struct server *sv, struct platform_stream c) {
    // The request, to its blank line.
    while (str_find(buf_str(&sv->request), STR("\r\n\r\n")) >= sv->request.len) {
        uint8_t b;
        if (!read_exact(c, &b, 1)) {
            return server_fail(sv, "the upgrade request never ended");
        }
        buf_put_byte(&sv->request, (char)b);
    }
    struct error err;
    if (sv->script == script_refuse) {
        str no = STR("HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}");
        return platform_stream_write_all(c, no, &err) == status_ok || server_fail(sv, "writing the refusal");
    }
    struct buf key = {0};
    buf_init(&key, alloc_heap());
    buf_put(&key, header_of(buf_str(&sv->request), STR("Sec-WebSocket-Key")));
    buf_put(&key, STR("258EAFA5-E914-47DA-95CA-C5AB0DC85B11"));
    uint8_t digest[20];
    size_t len = 0;
    psa_status_t hashed = psa_hash_compute(PSA_ALG_SHA_1, (const uint8_t *)key.ptr, key.len, digest, sizeof digest, &len);
    buf_drop(&key);
    if (hashed != PSA_SUCCESS) {
        return server_fail(sv, "hashing the key");
    }
    struct buf answer = {0};
    buf_init(&answer, alloc_heap());
    buf_put(&answer, STR("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "));
    base64(&answer, digest, sizeof digest);
    buf_put(&answer, STR("\r\nSec-WebSocket-Protocol: v5.channel.k8s.io\r\n\r\n"));
    bool wrote = platform_stream_write_all(c, buf_str(&answer), &err) == status_ok;
    buf_drop(&answer);
    return wrote || server_fail(sv, "writing the upgrade");
}

static bool serve_echo(struct server *sv, struct platform_stream c) {
    uint8_t opcode = 0;
    bool fin = false;
    struct buf got = {0};
    buf_init(&got, alloc_heap());
    bool ok = read_frame(c, &opcode, &fin, &got) && opcode == 2 && fin;
    if (!ok) {
        buf_drop(&got);
        return server_fail(sv, "no binary message from the client");
    }
    // Echoed with its first byte made 1, as an exec's stdout.
    if (got.len > 0) {
        got.ptr[0] = 1;
    }
    ok = write_frame(c, 0x82, buf_str(&got));
    buf_drop(&got);
    // A message in two frames: "ab" then "cd".
    ok = ok && write_frame(c, 0x02, STR("ab")) && write_frame(c, 0x80, STR("cd"));
    // One past 64 KiB, its length in eight bytes.
    struct buf big = {0};
    buf_init(&big, alloc_heap());
    for (size_t i = 0; i < 70'000; i++) {
        buf_put_byte(&big, (char)('a' + i % 26));
    }
    ok = ok && write_frame(c, 0x82, buf_str(&big));
    buf_drop(&big);
    // The close: code 1000, no reason.
    ok = ok && write_frame(c, 0x88, (str){"\x03\xe8", 2});
    return ok || server_fail(sv, "writing the messages");
}

static void serve(void *arg) {
    struct server *sv = arg;
    struct platform_stream c;
    struct error err;
    if (platform_tcp_accept(&sv->l, &c, &err) != status_ok) {
        (void)server_fail(sv, "no client came");
        return;
    }
    bool ok = serve_upgrade(sv, c);
    if (ok && sv->script == script_echo) {
        ok = serve_echo(sv, c);
    }
    if (ok && sv->script == script_quiet) {
        bool word = false;
        ok = platform_queue_recv_ms(sv->go, &word, 10'000) == platform_recv_got || server_fail(sv, "no word to drop");
    }
    sv->ok = ok;
    platform_stream_close(&c);
}

static void server_start(struct server *sv, enum script script) {
    *sv = (struct server){.script = script, .go = platform_queue_new(alloc_heap(), sizeof(bool))};
    buf_init(&sv->request, alloc_heap());
    bool in_use = false;
    struct error err;
    CHECK(platform_tcp_listen(0, &sv->l, &sv->port, &in_use, &err) == status_ok);
    CHECK(platform_thread_start(serve, sv, 0, "ws server", &sv->thread, &err) == status_ok);
}

static void server_stop(struct server *sv) {
    platform_tcp_listener_stop(&sv->l);
    platform_thread_join(sv->thread);
    platform_tcp_listener_close(&sv->l);
    platform_queue_unref(sv->go);
    buf_drop(&sv->request);
}

static void url_of(struct buf *out, const struct server *sv) {
    buf_format(out, "ws://127.0.0.1:%u/api/v1/namespaces/n/pods/p/exec?command=sh&stdin=true", (unsigned)sv->port);
}

static const struct netclient_header asked[] = {
    {STR("Authorization"), STR("Bearer t")},
    {STR("Sec-WebSocket-Protocol"), STR("v5.channel.k8s.io")},
};

static struct netclient_client *client(void) {
    struct netclient_options o = {.no_retry = true};
    return netclient_client_new(&o);
}

// --- The tests ------------------------------------------------------------------------------------------

TEST(messages_go_both_ways_whole) {
    struct error started;
    CHECK(netclient_crypto_start(&started) == status_ok);
    struct server sv;
    server_start(&sv, script_echo);
    struct netclient_client *c = client();
    struct buf url = {0};
    buf_init(&url, alloc_heap());
    url_of(&url, &sv);
    struct netclient_ws_request req = {.url = buf_str(&url), .headers = asked, .header_count = 2};
    struct netclient_ws *ws = nullptr;
    struct netclient_error err;
    CHECK(netclient_ws_open(c, &req, &ws, &err) == status_ok);
    EXPECT_EQ(netclient_ws_status(ws), 101);
    str chosen = {0};
    EXPECT(netclient_ws_header(ws, STR("sec-websocket-protocol"), &chosen));
    EXPECT_STR_EQ(chosen, STR("v5.channel.k8s.io"));
    EXPECT(netclient_ws_send(ws, netclient_ws_binary, STR("\0hello"), &err) == status_ok);

    struct buf got = {0};
    buf_init(&got, alloc_heap());
    enum netclient_ws_kind kind = netclient_ws_none;
    CHECK(netclient_ws_recv(ws, 5000, &kind, &got, &err) == status_ok);
    EXPECT_EQ(kind, netclient_ws_binary);
    EXPECT_STR_EQ(buf_str(&got), STR("\1hello"));
    buf_clear(&got);
    CHECK(netclient_ws_recv(ws, 5000, &kind, &got, &err) == status_ok);
    EXPECT_EQ(kind, netclient_ws_binary);
    EXPECT_STR_EQ(buf_str(&got), STR("abcd"));
    buf_clear(&got);
    CHECK(netclient_ws_recv(ws, 5000, &kind, &got, &err) == status_ok);
    EXPECT_EQ(kind, netclient_ws_binary);
    EXPECT_EQ(got.len, 70'000);
    EXPECT(got.len == 70'000 && got.ptr[69'999] == (char)('a' + 69'999 % 26));
    buf_clear(&got);
    CHECK(netclient_ws_recv(ws, 5000, &kind, &got, &err) == status_ok);
    EXPECT_EQ(kind, netclient_ws_close);
    EXPECT_STR_EQ(buf_str(&got), ((str){"\x03\xe8", 2}));
    // The request carried the caller's headers.
    EXPECT_STR_EQ(header_of(buf_str(&sv.request), STR("Authorization")), STR("Bearer t"));
    EXPECT_STR_EQ(header_of(buf_str(&sv.request), STR("Sec-WebSocket-Protocol")), STR("v5.channel.k8s.io"));
    buf_drop(&got);
    netclient_ws_free(ws);
    server_stop(&sv);
    EXPECT(sv.ok);
    if (!sv.ok) {
        printf("server: %s\n", sv.why);
    }
    buf_drop(&url);
    netclient_client_free(c);
}

TEST(a_refused_upgrade_is_the_servers_answer) {
    struct server sv;
    server_start(&sv, script_refuse);
    struct netclient_client *c = client();
    struct buf url = {0};
    buf_init(&url, alloc_heap());
    url_of(&url, &sv);
    struct netclient_ws_request req = {.url = buf_str(&url), .headers = asked, .header_count = 2};
    struct netclient_ws *ws = nullptr;
    struct netclient_error err;
    CHECK(netclient_ws_open(c, &req, &ws, &err) == status_ok);
    EXPECT_EQ(netclient_ws_status(ws), 403);
    EXPECT_STR_EQ(netclient_ws_status_line(ws), STR("403 Forbidden"));
    EXPECT(netclient_ws_send(ws, netclient_ws_binary, STR("x"), &err) != status_ok);
    EXPECT_STR_EQ(netclient_error_text(&err), STR("websocket: bad handshake: 403 Forbidden"));
    netclient_ws_free(ws);
    server_stop(&sv);
    EXPECT(sv.ok);
    buf_drop(&url);
    netclient_client_free(c);
}

TEST(a_wait_times_out_ends_with_the_cancel_and_sees_the_end) {
    struct error started;
    CHECK(netclient_crypto_start(&started) == status_ok);
    struct server sv;
    server_start(&sv, script_quiet);
    struct netclient_client *c = client();
    struct buf url = {0};
    buf_init(&url, alloc_heap());
    url_of(&url, &sv);
    struct netclient_cancel *cancel = netclient_cancel_new();
    struct netclient_ws_request req = {.url = buf_str(&url), .headers = asked, .header_count = 2, .cancel = cancel};
    struct netclient_ws *ws = nullptr;
    struct netclient_error err;
    CHECK(netclient_ws_open(c, &req, &ws, &err) == status_ok);
    struct buf got = {0};
    buf_init(&got, alloc_heap());
    enum netclient_ws_kind kind = netclient_ws_binary;
    CHECK(netclient_ws_recv(ws, 50, &kind, &got, &err) == status_ok);
    EXPECT_EQ(kind, netclient_ws_none);
    // The server drops the connection: the next wait sees its end.
    bool word = true;
    CHECK(platform_queue_send(sv.go, &word));
    CHECK(netclient_ws_recv(ws, 5000, &kind, &got, &err) == status_ok);
    EXPECT_EQ(kind, netclient_ws_end);
    // A cancelled one fails at once, in Go's words.
    netclient_cancel_cancel(cancel);
    EXPECT(netclient_ws_recv(ws, 5000, &kind, &got, &err) != status_ok);
    EXPECT_STR_EQ(netclient_error_text(&err), STR("context canceled"));
    buf_drop(&got);
    netclient_ws_free(ws);
    netclient_cancel_unref(cancel);
    server_stop(&sv);
    EXPECT(sv.ok);
    buf_drop(&url);
    netclient_client_free(c);
}

TEST(only_ws_urls_open) {
    struct netclient_client *c = client();
    struct netclient_ws_request req = {.url = STR("https://example.invalid/x")};
    struct netclient_ws *ws = nullptr;
    struct netclient_error err;
    EXPECT(netclient_ws_open(c, &req, &ws, &err) != status_ok);
    EXPECT_STR_EQ(netclient_error_text(&err), STR("Get \"https://example.invalid/x\": unsupported protocol scheme \"https\""));
    netclient_client_free(c);
}

// Wakes the WebSocket after a moment, from a thread of its own.
static void waker_run(void *arg) {
    platform_retry_pause_ms(100);
    netclient_ws_wake(arg);
}

TEST(a_wake_ends_a_wait_without_ending_the_websocket) {
    struct error started;
    CHECK(netclient_crypto_start(&started) == status_ok);
    struct server sv;
    server_start(&sv, script_quiet);
    struct netclient_client *c = client();
    struct buf url = {0};
    buf_init(&url, alloc_heap());
    url_of(&url, &sv);
    struct netclient_ws_request req = {.url = buf_str(&url), .headers = asked, .header_count = 2};
    struct netclient_ws *ws = nullptr;
    struct netclient_error err;
    CHECK(netclient_ws_open(c, &req, &ws, &err) == status_ok);
    struct buf got = {0};
    buf_init(&got, alloc_heap());
    enum netclient_ws_kind kind = netclient_ws_binary;
    // Woken from another thread, a long wait ends at once.
    struct platform_thread *waker = nullptr;
    CHECK(platform_thread_start(waker_run, ws, 0, "waker", &waker, &started) == status_ok);
    uint64_t at = platform_timer_ms();
    CHECK(netclient_ws_recv(ws, 600'000, &kind, &got, &err) == status_ok);
    EXPECT_EQ(kind, netclient_ws_none);
    EXPECT(platform_timer_ms() - at < 60'000);
    platform_thread_join(waker);
    // A wake with no wait under way ends the next one; the one after waits as asked.
    netclient_ws_wake(ws);
    kind = netclient_ws_binary;
    CHECK(netclient_ws_recv(ws, 20'000, &kind, &got, &err) == status_ok);
    EXPECT_EQ(kind, netclient_ws_none);
    kind = netclient_ws_binary;
    CHECK(netclient_ws_recv(ws, 50, &kind, &got, &err) == status_ok);
    EXPECT_EQ(kind, netclient_ws_none);
    // The WebSocket is still open: the server's end is seen.
    bool word = true;
    CHECK(platform_queue_send(sv.go, &word));
    CHECK(netclient_ws_recv(ws, 5000, &kind, &got, &err) == status_ok);
    EXPECT_EQ(kind, netclient_ws_end);
    buf_drop(&got);
    netclient_ws_free(ws);
    server_stop(&sv);
    EXPECT(sv.ok);
    buf_drop(&url);
    netclient_client_free(c);
}

TEST(a_message_past_the_limit_fails) {
    struct error started;
    CHECK(netclient_crypto_start(&started) == status_ok);
    struct server sv;
    server_start(&sv, script_echo);
    struct netclient_client *c = client();
    struct buf url = {0};
    buf_init(&url, alloc_heap());
    url_of(&url, &sv);
    struct netclient_ws_request req = {.url = buf_str(&url), .headers = asked, .header_count = 2, .max_message = 1000};
    struct netclient_ws *ws = nullptr;
    struct netclient_error err;
    CHECK(netclient_ws_open(c, &req, &ws, &err) == status_ok);
    CHECK(netclient_ws_send(ws, netclient_ws_binary, STR("\0hello"), &err) == status_ok);
    struct buf got = {0};
    buf_init(&got, alloc_heap());
    enum netclient_ws_kind kind = netclient_ws_none;
    CHECK(netclient_ws_recv(ws, 5000, &kind, &got, &err) == status_ok);
    EXPECT_STR_EQ(buf_str(&got), STR("\1hello"));
    buf_clear(&got);
    CHECK(netclient_ws_recv(ws, 5000, &kind, &got, &err) == status_ok);
    EXPECT_STR_EQ(buf_str(&got), STR("abcd"));
    buf_clear(&got);
    // 70,000 bytes: refused before they are held.
    EXPECT(netclient_ws_recv(ws, 5000, &kind, &got, &err) != status_ok);
    EXPECT_STR_EQ(netclient_error_text(&err), STR("websocket: read limit exceeded"));
    EXPECT_EQ(got.len, 0);
    buf_drop(&got);
    netclient_ws_free(ws);
    server_stop(&sv);
    buf_drop(&url);
    netclient_client_free(c);
}
