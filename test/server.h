// house: os
// The tests' scripted server (the Rust tests.rs's Server): it reads each request on a connection
// and runs the test's handler with the hit's number, which answers, holds, or drops the connection.
// It listens on 127.0.0.1 (or a Unix socket) and reads and writes with the OS's sockets, so this file is an OS file.
// Every server is stopped by its test, which joins its threads and frees what it held, so the test
// build's leak list stays empty. A handler that waits does so on a gate the test opens.
#ifndef NETCLIENT_TEST_SERVER_H
#define NETCLIENT_TEST_SERVER_H

#include "../src/netclient_internal.h"

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
// After winsock2.h, which it needs.
#include <afunix.h>
typedef SOCKET server_socket;
typedef int server_count; // what send and recv return
#define SERVER_NO_SOCKET INVALID_SOCKET
#define server_close closesocket
#define SERVER_SHUT_BOTH SD_BOTH
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
typedef int server_socket;
typedef ssize_t server_count; // what send and recv return
#define SERVER_NO_SOCKET (-1)
#define server_close close
#define SERVER_SHUT_BOTH SHUT_RDWR
#endif

// --- Gates: what a handler waits on, and the test gives or opens ---------------------------------------

struct gate {
    struct platform_mutex lock;
    struct platform_cond cond;
    int tokens;
    bool open;
};

static void gate_init(struct gate *g) {
    platform_mutex_init(&g->lock);
    platform_cond_init(&g->cond);
    g->tokens = 0;
    g->open = false;
}

// Lets one take through.
static void gate_give(struct gate *g) {
    platform_mutex_lock(&g->lock);
    g->tokens++;
    platform_cond_broadcast(&g->cond);
    platform_mutex_unlock(&g->lock);
}

// Lets every take through, now and later: the Rust's drop(release).
static void gate_open(struct gate *g) {
    platform_mutex_lock(&g->lock);
    g->open = true;
    platform_cond_broadcast(&g->cond);
    platform_mutex_unlock(&g->lock);
}

// Waits for a token or the gate's opening; false when it opened with none given.
static bool gate_take(struct gate *g) {
    platform_mutex_lock(&g->lock);
    while (g->tokens == 0 && !g->open) {
        platform_cond_wait(&g->cond, &g->lock);
    }
    bool token = g->tokens > 0;
    if (token) {
        g->tokens--;
    }
    platform_mutex_unlock(&g->lock);
    return token;
}

static void gate_finish(struct gate *g) {
    platform_cond_finish(&g->cond);
    platform_mutex_finish(&g->lock);
}

// --- The server ---------------------------------------------------------------------------------------

// A request as the scripted server read it.
struct seen {
    struct buf method, target, body;
    struct netclient_prepared headers; // its name and value lists only
};

static str seen_header(const struct seen *s, const char *name) {
    for (size_t i = 0; i < s->headers.header_count; i++) {
        struct netclient_header h = netclient_prepared_at(&s->headers, i);
        if (netclient_same_name(h.name, str_from(name))) {
            return h.value;
        }
    }
    return STR("");
}

struct conn;
typedef void server_handler(void *ctx, size_t hit, const struct seen *req, struct conn *c);

struct server {
    server_socket listener;
    char addr[64]; // 127.0.0.1:<port>
    char url[96];  // http://127.0.0.1:<port>/
    uint16_t port;
    server_handler *handler;
    void *ctx;
    struct platform_mutex lock;
    size_t hits, conns;
    struct seen *seen;
    size_t seen_count, seen_cap;
    struct conn **live;
    size_t live_count, live_cap;
    struct platform_thread *acceptor;
    bool stopping;
};

struct conn {
    struct server *server;
    server_socket s;
    struct platform_thread *thread;
    char in[8192];
    size_t in_at, in_len;
    bool dropped;
};

static void server_send(struct conn *c, str bytes) {
    size_t at = 0;
    while (at < bytes.len) {
        server_count n = send(c->s, bytes.ptr + at, (int)(bytes.len - at), 0);
        if (n <= 0) {
            return;
        }
        at += (size_t)n;
    }
}

// The Rust tests' answer: the status, a Content-Length, the headers given, and the body.
static void server_answer(struct conn *c, const char *status, const struct netclient_header *headers, size_t count, str body) {
    struct buf out;
    buf_init(&out, alloc_heap());
    buf_format(&out, "HTTP/1.1 %s\r\nContent-Length: %zu\r\n", status, body.len);
    for (size_t i = 0; i < count; i++) {
        buf_format(&out, "%.*s: %.*s\r\n", NETCLIENT_S(headers[i].name), NETCLIENT_S(headers[i].value));
    }
    buf_put(&out, STR("\r\n"));
    buf_put(&out, body);
    server_send(c, buf_str(&out));
    buf_drop(&out);
}

// Shuts the connection: the client reads its end.
static void server_drop(struct conn *c) {
    shutdown(c->s, SERVER_SHUT_BOTH);
    c->dropped = true;
}

// Whether the server is stopping.
static bool server_stopping(struct server *srv) {
    platform_mutex_lock(&srv->lock);
    bool stopping = srv->stopping;
    platform_mutex_unlock(&srv->lock);
    return stopping;
}

// One byte of the connection, or -1 at its end or once the server stops: it looks every 50 ms,
// since a shutdown doesn't wake a blocked recv on Windows while the client keeps its end open.
static int conn_byte(struct conn *c) {
    if (c->in_at == c->in_len) {
        for (;;) {
            fd_set readable;
            FD_ZERO(&readable);
            FD_SET(c->s, &readable);
            struct timeval wait = {.tv_sec = 0, .tv_usec = 50'000};
            int ready = select((int)c->s + 1, &readable, nullptr, nullptr, &wait);
            if (ready > 0) {
                break;
            }
            if (ready < 0 || server_stopping(c->server)) {
                return -1;
            }
        }
        server_count n = recv(c->s, c->in, (int)sizeof c->in, 0);
        if (n <= 0) {
            return -1;
        }
        c->in_at = 0;
        c->in_len = (size_t)n;
    }
    return (unsigned char)c->in[c->in_at++];
}

// A line without its CR LF; false at the connection's end.
static bool conn_line(struct conn *c, struct buf *line) {
    buf_clear(line);
    for (;;) {
        int b = conn_byte(c);
        if (b < 0) {
            return false;
        }
        if (b == '\n') {
            if (line->len > 0 && line->ptr[line->len - 1] == '\r') {
                line->len--;
            }
            return true;
        }
        buf_put_byte(line, (char)b);
    }
}

static str server_trim(str s) {
    while (s.len > 0 && (s.ptr[0] == ' ' || s.ptr[0] == '\t')) {
        s = str_slice(s, 1, s.len - 1);
    }
    while (s.len > 0 && (s.ptr[s.len - 1] == ' ' || s.ptr[s.len - 1] == '\t')) {
        s.len--;
    }
    return s;
}

static void conn_serve(void *arg) {
    struct conn *c = arg;
    struct server *srv = c->server;
    struct buf line;
    buf_init(&line, alloc_heap());
    while (!c->dropped && conn_line(c, &line)) {
        struct seen req;
        buf_init(&req.method, alloc_heap());
        buf_init(&req.target, alloc_heap());
        buf_init(&req.body, alloc_heap());
        netclient_prepared_init(&req.headers, alloc_heap());
        str l = buf_str(&line);
        size_t sp = str_find(l, STR(" "));
        buf_put(&req.method, str_slice(l, 0, sp));
        str rest = sp < l.len ? str_slice(l, sp + 1, l.len - sp - 1) : STR("");
        buf_put(&req.target, str_slice(rest, 0, str_find(rest, STR(" "))));
        size_t length = 0;
        bool ok = conn_line(c, &line);
        while (ok && line.len > 0) {
            str h = buf_str(&line);
            size_t colon = str_find(h, STR(":"));
            str name = server_trim(str_slice(h, 0, colon));
            str value = colon < h.len ? server_trim(str_slice(h, colon + 1, h.len - colon - 1)) : STR("");
            netclient_prepared_add(&req.headers, name, value);
            if (netclient_same_name(name, STR("Content-Length"))) {
                length = 0;
                for (size_t k = 0; k < value.len && value.ptr[k] >= '0' && value.ptr[k] <= '9'; k++) {
                    length = length * 10 + (size_t)(value.ptr[k] - '0');
                }
            }
            ok = conn_line(c, &line);
        }
        for (size_t i = 0; ok && i < length; i++) {
            int b = conn_byte(c);
            ok = b >= 0;
            if (ok) {
                buf_put_byte(&req.body, (char)b);
            }
        }
        if (!ok) {
            buf_drop(&req.method);
            buf_drop(&req.target);
            buf_drop(&req.body);
            netclient_prepared_drop(&req.headers);
            break;
        }
        platform_mutex_lock(&srv->lock);
        size_t hit = ++srv->hits;
        if (srv->seen_count == srv->seen_cap) {
            size_t cap = srv->seen_cap == 0 ? 8 : srv->seen_cap * 2;
            srv->seen = NETCLIENT_GROW(alloc_heap(), srv->seen, srv->seen_cap, cap);
            srv->seen_cap = cap;
        }
        srv->seen[srv->seen_count++] = req;
        struct seen *kept = &srv->seen[srv->seen_count - 1];
        struct seen copy = *kept;
        platform_mutex_unlock(&srv->lock);
        srv->handler(srv->ctx, hit, &copy, c);
    }
    buf_drop(&line);
}

static void server_accept(void *arg) {
    struct server *srv = arg;
    for (;;) {
        server_socket s = accept(srv->listener, nullptr, nullptr);
        if (s == SERVER_NO_SOCKET) {
            return;
        }
        platform_mutex_lock(&srv->lock);
        if (srv->stopping) {
            platform_mutex_unlock(&srv->lock);
            server_close(s);
            return;
        }
        struct conn *c = ALLOC_ZEROED(alloc_heap(), struct conn, 1);
        c->server = srv;
        c->s = s;
        srv->conns++;
        if (srv->live_count == srv->live_cap) {
            size_t cap = srv->live_cap == 0 ? 8 : srv->live_cap * 2;
            srv->live = NETCLIENT_GROW(alloc_heap(), srv->live, srv->live_cap, cap);
            srv->live_cap = cap;
        }
        srv->live[srv->live_count++] = c;
        struct error err;
        if (platform_thread_start(conn_serve, c, 0, "test-conn", &c->thread, &err) != status_ok) {
            fault("test server: %s", err.text);
        }
        platform_mutex_unlock(&srv->lock);
    }
}

// A server answering on listener, which listens already.
static struct server *server_listening(server_handler *handler, void *ctx, server_socket listener) {
    struct server *srv = ALLOC_ZEROED(alloc_heap(), struct server, 1);
    srv->handler = handler;
    srv->ctx = ctx;
    srv->listener = listener;
    platform_mutex_init(&srv->lock);
    struct error err;
    if (platform_thread_start(server_accept, srv, 0, "test-accept", &srv->acceptor, &err) != status_ok) {
        fault("test server: %s", err.text);
    }
    return srv;
}

static void server_sockets_start(void) {
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fault("WSAStartup failed");
    }
#endif
}

static struct server *server_start(server_handler *handler, void *ctx) {
    server_sockets_start();
    server_socket listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_port = 0};
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t size = sizeof at;
    if (listener == SERVER_NO_SOCKET || bind(listener, (struct sockaddr *)&at, sizeof at) != 0 ||
        listen(listener, 64) != 0 || getsockname(listener, (struct sockaddr *)&at, &size) != 0) {
        fault("test server: can't listen on 127.0.0.1");
    }
    struct server *srv = server_listening(handler, ctx, listener);
    srv->port = ntohs(at.sin_port);
    snprintf(srv->addr, sizeof srv->addr, "127.0.0.1:%u", (unsigned)srv->port);
    snprintf(srv->url, sizeof srv->url, "http://%s/", srv->addr);
    return srv;
}

// A server on the Unix socket at path (which must not exist; the test removes it after), as
// Docker's API listens: its URL names localhost, which only the Host header carries.
static struct server *server_start_unix(server_handler *handler, void *ctx, const char *path) {
    server_sockets_start();
    server_socket listener = socket(AF_UNIX, SOCK_STREAM, 0);
    struct sockaddr_un at = {.sun_family = AF_UNIX};
    if (strlen(path) >= sizeof at.sun_path) {
        fault("test server: socket path too long: %s", path);
    }
    memcpy(at.sun_path, path, strlen(path));
    if (listener == SERVER_NO_SOCKET || bind(listener, (struct sockaddr *)&at, (socklen_t)sizeof at) != 0 ||
        listen(listener, 64) != 0) {
        fault("test server: can't listen on %s", path);
    }
    struct server *srv = server_listening(handler, ctx, listener);
    snprintf(srv->addr, sizeof srv->addr, "localhost");
    snprintf(srv->url, sizeof srv->url, "http://localhost/");
    return srv;
}

static size_t server_hits(struct server *srv) {
    platform_mutex_lock(&srv->lock);
    size_t n = srv->hits;
    platform_mutex_unlock(&srv->lock);
    return n;
}

static size_t server_conns(struct server *srv) {
    platform_mutex_lock(&srv->lock);
    size_t n = srv->conns;
    platform_mutex_unlock(&srv->lock);
    return n;
}

// The requests seen, its n-th.
static struct seen server_seen(struct server *srv, size_t n) {
    platform_mutex_lock(&srv->lock);
    if (n >= srv->seen_count) {
        fault("test server: no request %zu (%zu seen)", n, srv->seen_count);
    }
    struct seen s = srv->seen[n];
    platform_mutex_unlock(&srv->lock);
    return s;
}

// Stops it: no more connections, every connection shut, every thread joined, everything freed.
// Handlers waiting on a gate must have been let go first.
static void server_stop(struct server *srv) {
    platform_mutex_lock(&srv->lock);
    srv->stopping = true;
    platform_mutex_unlock(&srv->lock);
    shutdown(srv->listener, SERVER_SHUT_BOTH);
    server_close(srv->listener);
    platform_thread_join(srv->acceptor);
    for (size_t i = 0; i < srv->live_count; i++) {
        shutdown(srv->live[i]->s, SERVER_SHUT_BOTH);
    }
    for (size_t i = 0; i < srv->live_count; i++) {
        platform_thread_join(srv->live[i]->thread);
        server_close(srv->live[i]->s);
        ALLOC_DROP(alloc_heap(), srv->live[i], 1);
    }
    for (size_t i = 0; i < srv->seen_count; i++) {
        buf_drop(&srv->seen[i].method);
        buf_drop(&srv->seen[i].target);
        buf_drop(&srv->seen[i].body);
        netclient_prepared_drop(&srv->seen[i].headers);
    }
    ALLOC_DROP(alloc_heap(), srv->seen, srv->seen_cap);
    ALLOC_DROP(alloc_heap(), srv->live, srv->live_cap);
    platform_mutex_finish(&srv->lock);
    ALLOC_DROP(alloc_heap(), srv, 1);
#ifdef _WIN32
    WSACleanup();
#endif
}

// A port nothing listens on: bound, then closed.
static uint16_t server_closed_port(void) {
#ifdef _WIN32
    WSADATA wsa;
    (void)WSAStartup(MAKEWORD(2, 2), &wsa);
#endif
    server_socket s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == SERVER_NO_SOCKET) {
        fault("test: can't open a socket");
    }
    struct sockaddr_in at = {.sin_family = AF_INET, .sin_port = 0};
    at.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t size = sizeof at;
    if (bind(s, (struct sockaddr *)&at, sizeof at) != 0 || getsockname(s, (struct sockaddr *)&at, &size) != 0) {
        fault("test: can't bind 127.0.0.1");
    }
    server_close(s);
#ifdef _WIN32
    WSACleanup();
#endif
    return ntohs(at.sin_port);
}

#endif
