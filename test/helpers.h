// What the client's tests share (the Rust tests.rs's FakeClock, Logged and test_client): a clock the
// test moves, the retry lines the client logged, and reading a body exactly.
#ifndef NETCLIENT_TEST_HELPERS_H
#define NETCLIENT_TEST_HELPERS_H

#include "../src/netclient_internal.h"

#include <test_harness.h>

#include <stdio.h>

constexpr uint64_t IDLE_MS = 60'000;

// Time the test moves: waits end only on fake_advance, and a sleep moves time on at once, so no
// test waits on real seconds.
struct fake_clock {
    struct netclient_clock clock; // first, so the client's pointer is this one's
    struct platform_mutex lock;
    uint64_t offset;
    uint64_t slept[512];
    size_t slept_count;
    CURLM *watchers[16];
    size_t watcher_count;
};

static uint64_t fake_now(struct netclient_clock *self) {
    struct fake_clock *f = (struct fake_clock *)self;
    platform_mutex_lock(&f->lock);
    uint64_t now = 1'000'000 + f->offset;
    platform_mutex_unlock(&f->lock);
    return now;
}

static void fake_advance(struct fake_clock *f, uint64_t ms) {
    platform_mutex_lock(&f->lock);
    f->offset += ms;
    for (size_t i = 0; i < f->watcher_count; i++) {
        curl_multi_wakeup(f->watchers[i]);
    }
    platform_mutex_unlock(&f->lock);
}

static enum netclient_ended fake_sleep(struct netclient_clock *self, uint64_t ms, struct netclient_cancel *cancel) {
    struct fake_clock *f = (struct fake_clock *)self;
    platform_mutex_lock(&f->lock);
    if (f->slept_count < sizeof f->slept / sizeof f->slept[0]) {
        f->slept[f->slept_count++] = ms;
    }
    platform_mutex_unlock(&f->lock);
    fake_advance(f, ms);
    // As Go's fake clock: time moves on, and the caller's end is said after.
    return cancel != nullptr ? netclient_cancel_ended(cancel) : netclient_ended_not;
}

static void fake_watch(struct netclient_clock *self, CURLM *multi, bool on) {
    struct fake_clock *f = (struct fake_clock *)self;
    platform_mutex_lock(&f->lock);
    if (on) {
        if (f->watcher_count == sizeof f->watchers / sizeof f->watchers[0]) {
            fault("fake clock: too many transfers");
        }
        f->watchers[f->watcher_count++] = multi;
    } else {
        for (size_t i = 0; i < f->watcher_count; i++) {
            if (f->watchers[i] == multi) {
                f->watchers[i] = f->watchers[--f->watcher_count];
                break;
            }
        }
    }
    platform_mutex_unlock(&f->lock);
}

static void fake_init(struct fake_clock *f) {
    *f = (struct fake_clock){.clock = {.now = fake_now, .sleep = fake_sleep, .fake = true, .watch = fake_watch}};
    platform_mutex_init(&f->lock);
}

static void fake_finish(struct fake_clock *f) {
    platform_mutex_finish(&f->lock);
}

// The retry lines a client logged, joined by newlines.
struct logged {
    struct platform_mutex lock;
    struct buf lines;
};

static void logged_line(void *ctx, str line) {
    struct logged *l = ctx;
    platform_mutex_lock(&l->lock);
    if (l->lines.len > 0) {
        buf_put_byte(&l->lines, '\n');
    }
    buf_put(&l->lines, line);
    platform_mutex_unlock(&l->lock);
}

static void logged_init(struct logged *l) {
    platform_mutex_init(&l->lock);
    buf_init(&l->lines, alloc_heap());
}

static void logged_finish(struct logged *l) {
    buf_drop(&l->lines);
    platform_mutex_finish(&l->lock);
}

static uint64_t no_jitter(void *ctx, uint64_t pause_ms) {
    (void)ctx;
    return pause_ms;
}

// A client on the fake clock, logging to log, with the Rust tests' idle limit and no jitter.
static struct netclient_client *test_client_with(struct fake_clock *f, struct logged *log, struct netclient_options o) {
    o.idle_ms = IDLE_MS;
    o.log = logged_line;
    o.log_ctx = log;
    return netclient_client_timed(&o, f != nullptr ? &f->clock : nullptr, no_jitter, nullptr);
}

static struct netclient_client *test_client(struct fake_clock *f, struct logged *log) {
    return test_client_with(f, log, (struct netclient_options){0});
}

// Reads exactly n bytes of the body into buf, or fails.
static bool read_exact(struct netclient_response *r, char *buf, size_t n) {
    size_t total = 0;
    while (total < n) {
        size_t got = 0;
        struct netclient_error err;
        if (netclient_response_read(r, buf + total, n - total, &got, &err) != status_ok || got == 0) {
            return false;
        }
        total += got;
    }
    return true;
}

// Whether a call came back ok, its error printed when not.
static inline bool said_ok(enum status s, const struct netclient_error *err) {
    if (s != status_ok) {
        str text = netclient_error_text(err);
        fprintf(stderr, "  error: %.*s\n", NETCLIENT_S(text));
    }
    return s == status_ok;
}

#endif
