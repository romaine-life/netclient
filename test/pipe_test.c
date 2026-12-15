// house: os
// A client given a named pipe sends every request there, as tailscaled's LocalAPI is read on
// Windows (romaine-auth, ORD-510): a pipe this test serves as tailscaled serves its own, one
// request per connection.
#include <test_harness.h>
#include <netclient.h>
#include <platform/core.h>
#include <platform/thread.h>

#include <stdio.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#endif

#ifdef _WIN32

#define PIPE_NAME "\\\\.\\pipe\\netclient-test-"

// The daemon: `want` connections in turn, each read to the end of its head, answered "ok" or, for
// a stream, two lines, and closed. What each asked is kept. The pipe the next client dials is made
// before that client can dial it (next): first by the test, then before each answer, so a busy PC
// never finds no pipe there (ORD-1066).
enum { pipe_daemon_most = 2 };

struct pipe_daemon {
    wchar_t name[96];
    int want;
    bool stream;
    char asked[pipe_daemon_most][512];
    int served;
    HANDLE next;
};

static HANDLE pipe_instance(const struct pipe_daemon *d) {
    return CreateNamedPipeW(d->name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                            PIPE_UNLIMITED_INSTANCES, 4096, 4096, 0, nullptr);
}

static void pipe_daemon_run(void *arg) {
    struct pipe_daemon *d = arg;
    for (int i = 0; i < d->want && i < pipe_daemon_most; i++) {
        HANDLE h = d->next;
        d->next = INVALID_HANDLE_VALUE;
        if (h == INVALID_HANDLE_VALUE) {
            return;
        }
        if (!ConnectNamedPipe(h, nullptr) && GetLastError() != ERROR_PIPE_CONNECTED) {
            CloseHandle(h);
            return;
        }
        char *head = d->asked[i];
        size_t len = 0;
        DWORD n = 0;
        while (len < 511 && strstr(head, "\r\n\r\n") == nullptr &&
               ReadFile(h, &head[len], (DWORD)(511 - len), &n, nullptr) && n > 0) {
            len += n;
            head[len] = 0;
        }
        if (i + 1 < d->want) {
            d->next = pipe_instance(d);
        }
        const char *answer =
            d->stream ? "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{\"State\":2}\n{\"State\":6}\n"
                      : "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        (void)WriteFile(h, answer, (DWORD)strlen(answer), &n, nullptr);
        (void)FlushFileBuffers(h);
        (void)DisconnectNamedPipe(h);
        CloseHandle(h);
        d->served++;
    }
}

TEST(a_named_pipe_in_place_of_the_host) {
    char name[96];
    (void)snprintf(name, sizeof name, PIPE_NAME "%lld", (long long)platform_unix_ns());
    struct pipe_daemon d = {.want = 2, .next = INVALID_HANDLE_VALUE};
    (void)MultiByteToWideChar(CP_UTF8, 0, name, -1, d.name, 96);
    struct netclient_client *c =
        netclient_client_new(&(struct netclient_options){.no_retry = true, .unix_socket = str_from(name)});

    // No daemon: a dial's failure, in the OS's words.
    struct netclient_response *r = nullptr;
    struct netclient_error err;
    CHECK(netclient_get(c, STR("http://local-tailscaled.sock/localapi/v0/status"), &r, &err) == status_failed);
    EXPECT(err.fault == netclient_fault_dial);
    str text = netclient_error_text(&err);
    EXPECT(str_starts_with(text, STR("Get \"http://local-tailscaled.sock/localapi/v0/status\": open \\\\.\\pipe\\")));

    struct platform_thread *t;
    struct error why;
    d.next = pipe_instance(&d);
    CHECK(d.next != INVALID_HANDLE_VALUE);
    CHECK(platform_thread_start(pipe_daemon_run, &d, 0, "pipe-daemon", &t, &why) == status_ok);
    for (int i = 0; i < 2; i++) {
        CHECK(netclient_get(c, STR("http://local-tailscaled.sock/localapi/v0/status?peers=false"), &r, &err) ==
              status_ok);
        struct buf body;
        buf_init(&body, alloc_heap());
        CHECK(netclient_response_read_all(r, &body, &err) == status_ok);
        EXPECT_STR_EQ(buf_str(&body), STR("ok"));
        buf_drop(&body);
        netclient_response_free(r);
    }
    platform_thread_join(t);
    EXPECT_EQ(d.served, 2);
    EXPECT(strstr(d.asked[0], "GET /localapi/v0/status?peers=false HTTP/1.1\r\n") == d.asked[0]);
    EXPECT(strstr(d.asked[0], "\r\nHost: local-tailscaled.sock\r\n") != nullptr);
    EXPECT(strstr(d.asked[1], "GET /localapi/v0/status?peers=false HTTP/1.1\r\n") == d.asked[1]);

    // A stream read to its end, as the IPN bus is, and the pipe let go after it.
    d = (struct pipe_daemon){.want = 1, .stream = true};
    (void)MultiByteToWideChar(CP_UTF8, 0, name, -1, d.name, 96);
    d.next = pipe_instance(&d);
    CHECK(d.next != INVALID_HANDLE_VALUE);
    CHECK(platform_thread_start(pipe_daemon_run, &d, 0, "pipe-daemon", &t, &why) == status_ok);
    CHECK(netclient_get(c, STR("http://local-tailscaled.sock/localapi/v0/watch-ipn-bus?mask=18"), &r, &err) ==
          status_ok);
    struct buf body;
    buf_init(&body, alloc_heap());
    CHECK(netclient_response_read_all(r, &body, &err) == status_ok);
    EXPECT_STR_EQ(buf_str(&body), STR("{\"State\":2}\n{\"State\":6}\n"));
    buf_drop(&body);
    netclient_response_free(r);
    platform_thread_join(t);
    EXPECT_EQ(d.served, 1);
    netclient_client_free(c);
}

#else

// Elsewhere a daemon's socket is a Unix socket (client_test.c).
TEST(a_named_pipe_is_windows_only) {
    EXPECT(true);
}

#endif
