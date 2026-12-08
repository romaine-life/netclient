// Time: the real clock, Go's Duration.String, and the backoff that paces retries (the Rust's
// godur.rs and lib.rs's Backoff).
#include "netclient_internal.h"

#include <platform/core.h>

#include <stdio.h>

static uint64_t real_now(struct netclient_clock *self) {
    (void)self;
    return platform_timer_ms();
}

static enum netclient_ended real_sleep(struct netclient_clock *self, uint64_t ms, struct netclient_cancel *cancel) {
    (void)self;
    if (cancel != nullptr) {
        return netclient_cancel_sleep(cancel, ms);
    }
    netclient_pause_ms(ms);
    return netclient_ended_not;
}

void netclient_pause_ms(uint64_t ms) {
    struct platform_mutex lock;
    struct platform_cond cond;
    platform_mutex_init(&lock);
    platform_cond_init(&cond);
    uint64_t until = platform_timer_ms() + ms;
    platform_mutex_lock(&lock);
    for (uint64_t now = platform_timer_ms(); now < until; now = platform_timer_ms()) {
        (void)platform_cond_wait_ms(&cond, &lock, until - now);
    }
    platform_mutex_unlock(&lock);
    platform_cond_finish(&cond);
    platform_mutex_finish(&lock);
}

struct netclient_clock *netclient_real_clock(void) {
    static struct netclient_clock real = {.now = real_now, .sleep = real_sleep, .fake = false, .watch = nullptr};
    return &real;
}

uint64_t netclient_now_ms(void) {
    return platform_timer_ms();
}

// Go's fmtFrac: v's last prec digits as a fraction with trailing zeros dropped (no point when
// they are all zero), written to out; returns what is left of v.
static uint64_t godur_fraction(char *out, size_t cap, uint64_t v, unsigned prec) {
    uint64_t scale = 1;
    for (unsigned i = 0; i < prec; i++) {
        scale *= 10;
    }
    uint64_t whole = v / scale, frac = v % scale;
    out[0] = '\0';
    if (frac == 0) {
        return whole;
    }
    unsigned digits = prec;
    while (frac % 10 == 0) {
        frac /= 10;
        digits--;
    }
    snprintf(out, cap, ".%0*llu", (int)digits, (unsigned long long)frac);
    return whole;
}

void netclient_godur(struct buf *out, uint64_t u) {
    char frac[24];
    if (u == 0) {
        buf_put(out, STR("0s"));
        return;
    }
    if (u < 1'000'000'000) {
        const char *unit = u < 1'000 ? "ns" : u < 1'000'000 ? "\xc2\xb5s" : "ms";
        unsigned prec = u < 1'000 ? 0 : u < 1'000'000 ? 3 : 6;
        uint64_t whole = godur_fraction(frac, sizeof frac, u, prec);
        buf_format(out, "%llu%s%s", (unsigned long long)whole, frac, unit);
        return;
    }
    uint64_t seconds = godur_fraction(frac, sizeof frac, u, 9);
    uint64_t minutes = seconds / 60, hours = minutes / 60;
    if (hours > 0) {
        buf_format(out, "%lluh", (unsigned long long)hours);
    }
    if (minutes > 0) {
        buf_format(out, "%llum", (unsigned long long)(minutes % 60));
    }
    buf_format(out, "%llu%ss", (unsigned long long)(seconds % 60), frac);
}

uint64_t netclient_godur_round(uint64_t n) {
    uint64_t m = n >= 10'000'000'000 ? 1'000'000'000 : 100'000'000;
    uint64_t r = n % m;
    if (r + r < m) {
        return n - r;
    }
    return n > UINT64_MAX - (m - r) ? UINT64_MAX : n + m - r;
}

void netclient_duration(struct buf *out, uint64_t ms) {
    netclient_godur(out, ms > UINT64_MAX / 1'000'000 ? UINT64_MAX : ms * 1'000'000);
}

// Go's text of a pause or a time tried, rounded as the Go package rounds it.
static void rounded(struct buf *out, uint64_t ms) {
    netclient_godur(out, netclient_godur_round(ms > UINT64_MAX / 1'000'000 ? UINT64_MAX : ms * 1'000'000));
}

void netclient_retry_line(struct buf *out, str host, str why, uint32_t attempt, uint64_t pause_ms) {
    buf_format(out, "slow link to %.*s: %.*s, retrying (%u) in ", NETCLIENT_S(host), NETCLIENT_S(why), attempt);
    rounded(out, pause_ms);
}

static uint64_t or_default(uint64_t v, uint64_t otherwise) {
    return v == 0 ? otherwise : v;
}

// A random number below n, for the jitter (Go's math/rand): xorshift, seeded from the clock once.
// Only its spread matters, not its quality.
static uint64_t backoff_random(uint64_t n) {
    static _Atomic uint64_t state;
    uint64_t x = state;
    if (x == 0) {
        x = (platform_timer_ms() + 0x9E3779B97F4A7C15u) | 1;
    }
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    state = x;
    return n == 0 ? 0 : x % n;
}

// Between half and all of a pause, so clients that failed together spread out.
static uint64_t spread(uint64_t ms) {
    uint64_t half = ms / 2;
    return half + backoff_random(half + 1);
}

struct netclient_next netclient_backoff_next(struct netclient_backoff *b) {
    uint64_t give_up = or_default(b->give_up_ms, netclient_default_give_up_ms);
    uint64_t max_pause = or_default(b->max_pause_ms, netclient_default_max_pause_ms);
    uint64_t now = b->now != nullptr ? b->now(b->ctx) : platform_timer_ms();
    if (!b->failing) {
        b->failing = true;
        b->failing_since = now;
    }
    uint64_t tried = now > b->failing_since ? now - b->failing_since : 0;
    if (tried >= give_up) {
        return (struct netclient_next){.pause_ms = 0, .attempt = b->attempt, .tried_ms = tried, .ok = false};
    }
    uint64_t left = give_up - tried;
    if (b->pause_ms == 0) {
        b->pause_ms = or_default(b->first_pause_ms, netclient_default_first_pause_ms);
    }
    b->attempt++;
    uint64_t jittered = b->jitter != nullptr ? b->jitter(b->ctx, b->pause_ms) : spread(b->pause_ms);
    uint64_t pause = jittered < left ? jittered : left;
    b->pause_ms = b->pause_ms > max_pause / 2 ? max_pause : b->pause_ms * 2;
    return (struct netclient_next){.pause_ms = pause, .attempt = b->attempt, .tried_ms = tried, .ok = true};
}

void netclient_backoff_progress(struct netclient_backoff *b) {
    b->failing = false;
    b->pause_ms = 0;
}
