// Ending a request from another thread, as Go's context ends one: cancelled, or past a deadline, or
// because the one it was made from ended (the Rust's cancel.rs). A request given a cancel stops
// where it is (connecting, waiting for headers, in a retry's pause, part-way through its body) once
// it ends, with Go's words for why.
//
// A deadline is a time kept in the cancel, not a timer: whoever waits on it bounds the wait by the
// earliest deadline of it and those it was made from, and asking whether it ended marks it ended
// once that time has passed. Cancelling wakes its waiters and the curl transfers watching it, and
// ends its children.
#include "netclient_internal.h"

#include <stdatomic.h>

struct netclient_cancel {
    _Atomic size_t refs;
    struct platform_mutex lock;
    struct platform_cond cond;
    enum netclient_ended ended;
    uint64_t deadline; // UINT64_MAX: none of its own
    struct netclient_cancel *parent; // held, for its deadline and its end
    // Not held: a child takes itself off its parent's list before it is freed.
    struct netclient_cancel **children;
    size_t child_count, child_cap;
    CURLM **watchers;
    size_t watcher_count, watcher_cap;
    struct retry_stop *stop; // netclient_cancel_stop's, made on the first ask; stopped at its end
};

str netclient_ended_text(enum netclient_ended why) {
    switch (why) {
    case netclient_ended_canceled:
        return STR("context canceled");
    case netclient_ended_deadline:
        return STR("context deadline exceeded");
    case netclient_ended_not:
        break;
    }
    return STR("");
}

static struct netclient_cancel *cancel_make(uint64_t deadline) {
    struct netclient_cancel *c = ALLOC_ZEROED(alloc_heap(), struct netclient_cancel, 1);
    atomic_init(&c->refs, 1);
    platform_mutex_init(&c->lock);
    platform_cond_init(&c->cond);
    c->deadline = deadline;
    return c;
}

static uint64_t after(uint64_t ms) {
    uint64_t now = netclient_now_ms();
    return ms > UINT64_MAX - now ? UINT64_MAX - 1 : now + ms;
}

struct netclient_cancel *netclient_cancel_new(void) {
    return cancel_make(UINT64_MAX);
}

struct netclient_cancel *netclient_cancel_with_timeout(uint64_t ms) {
    return cancel_make(after(ms));
}

static void cancel_end(struct netclient_cancel *c, enum netclient_ended why);

static struct netclient_cancel *cancel_child(struct netclient_cancel *parent, uint64_t deadline) {
    struct netclient_cancel *child = cancel_make(deadline);
    child->parent = netclient_cancel_ref(parent);
    platform_mutex_lock(&parent->lock);
    enum netclient_ended ended = parent->ended;
    if (ended == netclient_ended_not) {
        if (parent->child_count == parent->child_cap) {
            size_t cap = parent->child_cap == 0 ? 4 : parent->child_cap * 2;
            parent->children = NETCLIENT_GROW(alloc_heap(), parent->children, parent->child_cap, cap);
            parent->child_cap = cap;
        }
        parent->children[parent->child_count++] = child;
    }
    platform_mutex_unlock(&parent->lock);
    if (ended != netclient_ended_not) {
        cancel_end(child, ended);
    }
    return child;
}

struct netclient_cancel *netclient_cancel_child(struct netclient_cancel *parent) {
    return cancel_child(parent, UINT64_MAX);
}

struct netclient_cancel *netclient_cancel_child_with_timeout(struct netclient_cancel *parent, uint64_t ms) {
    return cancel_child(parent, after(ms));
}

struct netclient_cancel *netclient_cancel_ref(struct netclient_cancel *c) {
    atomic_fetch_add(&c->refs, 1);
    return c;
}

// A reference to a child its parent is ending, unless the child is already on its way out (its
// count at zero, waiting for the parent's lock to leave the list). Under the parent's lock.
static bool cancel_try_ref(struct netclient_cancel *c) {
    size_t n = atomic_load(&c->refs);
    while (n > 0) {
        if (atomic_compare_exchange_weak(&c->refs, &n, n + 1)) {
            return true;
        }
    }
    return false;
}

void netclient_cancel_unref(struct netclient_cancel *c) {
    if (c == nullptr || atomic_fetch_sub(&c->refs, 1) != 1) {
        return;
    }
    struct netclient_cancel *parent = c->parent;
    if (parent != nullptr) {
        platform_mutex_lock(&parent->lock);
        for (size_t i = 0; i < parent->child_count; i++) {
            if (parent->children[i] == c) {
                parent->children[i] = parent->children[--parent->child_count];
                break;
            }
        }
        platform_mutex_unlock(&parent->lock);
        netclient_cancel_unref(parent);
    }
    ALLOC_DROP(alloc_heap(), c->children, c->child_cap);
    ALLOC_DROP(alloc_heap(), c->watchers, c->watcher_cap);
    retry_stop_free(c->stop);
    platform_cond_finish(&c->cond);
    platform_mutex_finish(&c->lock);
    ALLOC_DROP(alloc_heap(), c, 1);
}

// Ends c and every child of it, unless it has ended already: its waiters and watching transfers
// are woken.
static void cancel_end(struct netclient_cancel *c, enum netclient_ended why) {
    platform_mutex_lock(&c->lock);
    if (c->ended != netclient_ended_not) {
        platform_mutex_unlock(&c->lock);
        return;
    }
    c->ended = why;
    for (size_t i = 0; i < c->watcher_count; i++) {
        curl_multi_wakeup(c->watchers[i]);
    }
    size_t n = 0;
    struct netclient_cancel **children = nullptr;
    if (c->child_count > 0) {
        children = ALLOC(alloc_heap(), struct netclient_cancel *, c->child_count);
        for (size_t i = 0; i < c->child_count; i++) {
            if (cancel_try_ref(c->children[i])) {
                children[n++] = c->children[i];
            }
        }
    }
    size_t taken = c->child_count;
    platform_cond_broadcast(&c->cond);
    struct retry_stop *stop = c->stop;
    platform_mutex_unlock(&c->lock);
    if (stop != nullptr) {
        retry_stop_now(stop);
    }
    for (size_t i = 0; i < n; i++) {
        cancel_end(children[i], why);
        netclient_cancel_unref(children[i]);
    }
    ALLOC_DROP(alloc_heap(), children, taken);
}

void netclient_cancel_cancel(struct netclient_cancel *c) {
    cancel_end(c, netclient_ended_canceled);
}

enum netclient_ended netclient_cancel_ended(struct netclient_cancel *c) {
    platform_mutex_lock(&c->lock);
    enum netclient_ended why = c->ended;
    uint64_t deadline = c->deadline;
    platform_mutex_unlock(&c->lock);
    if (why != netclient_ended_not) {
        return why;
    }
    if (deadline != UINT64_MAX && netclient_now_ms() >= deadline) {
        why = netclient_ended_deadline;
    } else if (c->parent != nullptr) {
        why = netclient_cancel_ended(c->parent);
    }
    if (why != netclient_ended_not) {
        cancel_end(c, why);
        // Another end may have come first: its reason stands.
        platform_mutex_lock(&c->lock);
        why = c->ended;
        platform_mutex_unlock(&c->lock);
    }
    return why;
}

struct retry_stop *netclient_cancel_stop(struct netclient_cancel *c) {
    platform_mutex_lock(&c->lock);
    bool made = c->stop == nullptr;
    if (made) {
        c->stop = retry_stop_new();
    }
    struct retry_stop *stop = c->stop;
    bool ended = c->ended != netclient_ended_not;
    platform_mutex_unlock(&c->lock);
    // One made after the end is stopped here; one made before is stopped by cancel_end, which sees it under the lock.
    if (made && ended) {
        retry_stop_now(stop);
    }
    return stop;
}

uint64_t netclient_cancel_deadline(struct netclient_cancel *c) {
    uint64_t earliest = UINT64_MAX;
    for (struct netclient_cancel *at = c; at != nullptr; at = at->parent) {
        if (at->deadline < earliest) {
            earliest = at->deadline;
        }
    }
    return earliest;
}

void netclient_cancel_watch(struct netclient_cancel *c, CURLM *multi, bool on) {
    platform_mutex_lock(&c->lock);
    if (on) {
        if (c->watcher_count == c->watcher_cap) {
            size_t cap = c->watcher_cap == 0 ? 2 : c->watcher_cap * 2;
            c->watchers = NETCLIENT_GROW(alloc_heap(), c->watchers, c->watcher_cap, cap);
            c->watcher_cap = cap;
        }
        c->watchers[c->watcher_count++] = multi;
    } else {
        for (size_t i = 0; i < c->watcher_count; i++) {
            if (c->watchers[i] == multi) {
                c->watchers[i] = c->watchers[--c->watcher_count];
                break;
            }
        }
    }
    platform_mutex_unlock(&c->lock);
    // A parent's end reaches this one's watchers through cancel_end of this one, which runs once
    // the parent's end is seen; a transfer bounds its waits by the deadlines, and an ancestor's
    // cancel ends its children at once.
}

// Waits until c ends or the time until passes (UINT64_MAX: no time): why it ended, else not.
static enum netclient_ended cancel_wait_until(struct netclient_cancel *c, uint64_t until) {
    for (;;) {
        enum netclient_ended why = netclient_cancel_ended(c);
        if (why != netclient_ended_not) {
            return why;
        }
        uint64_t now = netclient_now_ms();
        uint64_t bound = netclient_cancel_deadline(c);
        if (until < bound) {
            bound = until;
        }
        if (until != UINT64_MAX && now >= until) {
            return netclient_ended_not;
        }
        platform_mutex_lock(&c->lock);
        if (c->ended == netclient_ended_not) {
            if (bound == UINT64_MAX) {
                platform_cond_wait(&c->cond, &c->lock);
            } else if (bound > now) {
                (void)platform_cond_wait_ms(&c->cond, &c->lock, bound - now);
            }
        }
        platform_mutex_unlock(&c->lock);
    }
}

enum netclient_ended netclient_cancel_sleep(struct netclient_cancel *c, uint64_t ms) {
    return cancel_wait_until(c, after(ms));
}

enum netclient_ended netclient_cancel_wait(struct netclient_cancel *c) {
    return cancel_wait_until(c, UINT64_MAX);
}
