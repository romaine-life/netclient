// house: counter
// An answer and its body (the Rust's body.rs and lib.rs's respond): bounded by the idle limit, so it
// fails only once that passes with no bytes arriving, unpacked when it is gzip the client asked
// for, and resumed with a Range request when it breaks, if the server answers with ranges.
#include "netclient_internal.h"

#include <stdio.h>
#include <string.h>
#include "zlib_world.h"

// Its fields widest first, so it packs without padding.
struct netclient_response {
    struct allocator *a;
    uint64_t length; // when has_length
    // The body: the stream it reads now, and the request's retry state it resumes with (none for
    // an answer with no body).
    struct netclient_call *call;
    struct netclient_transfer *t;
    uint64_t deadline; // the idle watch, on the client's clock; 0 once stopped
    uint64_t n;
    struct buf status_line;
    struct buf url;
    struct buf validator, etag;
    struct buf presented; // a pairing client's: the certificate (DER) the server showed as its own
    struct netclient_heads heads;
    z_stream z; // gzip, unpacked as it is read
    struct netclient_error pending; // when pending_set
    uint16_t status;
    bool has_length;
    bool uncompressed;
    bool done;
    bool pending_set;
    bool resumable;
    bool gzip;
    bool z_live, z_end, raw_end;
    char zin[16 * 1024];
};

static str header_or_empty(const struct netclient_heads *h, str name) {
    str v = {"", 0};
    return netclient_heads_get(h, name, &v) ? v : (str){"", 0};
}

// Go's strconv.ParseUint of a whole header value.
static bool parse_u64(str s, uint64_t *out) {
    if (s.len == 0) {
        return false;
    }
    uint64_t v = 0;
    for (size_t i = 0; i < s.len; i++) {
        if (s.ptr[i] < '0' || s.ptr[i] > '9' || v > (UINT64_MAX - (uint64_t)(s.ptr[i] - '0')) / 10) {
            return false;
        }
        v = v * 10 + (uint64_t)(s.ptr[i] - '0');
    }
    *out = v;
    return true;
}

bool netclient_content_range_starts_at(str content_range, uint64_t offset) {
    if (!str_starts_with(content_range, STR("bytes "))) {
        return false;
    }
    str rest = str_slice(content_range, 6, SIZE_MAX);
    size_t dash = str_find(rest, STR("-"));
    uint64_t start;
    return parse_u64(str_slice(rest, 0, dash), &start) && start == offset;
}

const char *netclient_gzip_words(const char *zlib_msg) {
    str msg = zlib_msg != nullptr ? str_from(zlib_msg) : STR("");
    bool header = str_find(msg, STR("header")) < msg.len || str_find(msg, STR("compression method")) < msg.len;
    return header ? "gzip: invalid header" : "flate: corrupt input";
}

static bool trimmed_equal_bytes(str s) {
    while (s.len > 0 && (s.ptr[0] == ' ' || s.ptr[0] == '\t')) {
        s = str_slice(s, 1, SIZE_MAX);
    }
    while (s.len > 0 && (s.ptr[netclient_minus(s.len, 1)] == ' ' || s.ptr[netclient_minus(s.len, 1)] == '\t')) {
        s.len--;
    }
    return netclient_same_name(s, STR("bytes"));
}

static uint64_t watch_from_now(struct netclient_call *call) {
    struct netclient_clock *clock = call->client->clock;
    uint64_t at = clock->now(clock) + call->idle_ms;
    return at == 0 ? 1 : at;
}

struct netclient_response *netclient_respond(struct netclient_call *call, struct netclient_transfer *t) {
    struct allocator *a = call->client->a;
    struct netclient_response *r = ALLOC_ZEROED(a, struct netclient_response, 1);
    r->a = a;
    buf_init(&r->status_line, a);
    buf_init(&r->heads.text, a);
    buf_init(&r->url, a);
    buf_init(&r->validator, a);
    buf_init(&r->etag, a);
    buf_init(&r->presented, a);
    buf_put(&r->presented, buf_str(&t->presented));
    r->status = t->status;
    netclient_status_line(&r->status_line, t->status, buf_str(&t->reason));
    str encoding = header_or_empty(&t->heads, STR("Content-Encoding"));
    r->gzip = t->gzip_asked && netclient_same_name(encoding, STR("gzip"));
    // The headers, gzip's gone once it is unpacked.
    str all = buf_str(&t->heads.text);
    for (size_t i = 0; i < t->heads.len; i++) {
        str name = str_slice(all, t->heads.items[i].name_at, t->heads.items[i].name_len);
        if (r->gzip && (netclient_same_name(name, STR("Content-Encoding")) || netclient_same_name(name, STR("Content-Length")))) {
            continue;
        }
        if (r->heads.len == r->heads.cap) {
            size_t cap = r->heads.cap == 0 ? 16 : netclient_times(r->heads.cap, 2);
            r->heads.items = NETCLIENT_GROW(a, r->heads.items, r->heads.cap, cap);
            r->heads.cap = cap;
        }
        size_t at = r->heads.text.len;
        str value = str_slice(all, t->heads.items[i].value_at, t->heads.items[i].value_len);
        buf_put(&r->heads.text, name);
        buf_put(&r->heads.text, value);
        r->heads.items[r->heads.len].name_at = at;
        r->heads.items[r->heads.len].name_len = name.len;
        r->heads.items[r->heads.len].value_at = netclient_plus(at, name.len);
        r->heads.items[r->heads.len].value_len = value.len;
        r->heads.len++;
    }
    // Go's length for an answer that has no body by its status.
    if ((r->status >= 100 && r->status <= 199) || r->status == 204 || r->status == 304) {
        r->has_length = true;
        r->length = 0;
    } else if (!r->gzip) {
        r->has_length = parse_u64(header_or_empty(&t->heads, STR("Content-Length")), &r->length);
    }
    r->uncompressed = r->gzip;
    (void)netclient_url_part(&r->url, call->req.url, CURLUPART_URL);
    str method = buf_str(&call->req.method);
    if ((method.len == 0 || str_eq(method, STR("GET"))) && !netclient_prepared_has(&call->req, STR("Range")) &&
        r->status == 200 && !r->gzip && trimmed_equal_bytes(header_or_empty(&t->heads, STR("Accept-Ranges")))) {
        r->resumable = true;
        str etag = header_or_empty(&t->heads, STR("ETag"));
        str modified = header_or_empty(&t->heads, STR("Last-Modified"));
        if (etag.len > 0 && !str_starts_with(etag, STR("W/"))) {
            buf_put(&r->etag, etag);
            buf_put(&r->validator, etag);
        } else if (modified.len > 0) {
            buf_put(&r->validator, modified);
        }
    }
    r->call = call;
    if (str_eq(method, STR("HEAD"))) {
        // No body: the connection is the pool's again.
        netclient_transfer_free(t);
        r->done = true;
        return r;
    }
    r->t = t;
    r->deadline = watch_from_now(call);
    return r;
}

void netclient_drain_raw(struct netclient_call *call, struct netclient_transfer *t, size_t limit) {
    uint64_t deadline = watch_from_now(call);
    char sink[4096];
    size_t total = 0;
    while (total < limit) {
        size_t got = 0;
        struct netclient_error ignored;
        size_t left = netclient_minus(limit, total);
        size_t want = left < sizeof sink ? left : sizeof sink;
        if (netclient_transfer_read(t, sink, want, &got, &deadline, &ignored) != status_ok || got == 0) {
            break;
        }
        total = netclient_plus(total, got);
    }
    netclient_transfer_free(t);
}

uint16_t netclient_response_status(const struct netclient_response *r) {
    return r->status;
}

str netclient_response_status_line(const struct netclient_response *r) {
    return buf_str(&r->status_line);
}

bool netclient_response_header(const struct netclient_response *r, str name, str *value) {
    return netclient_heads_get(&r->heads, name, value);
}

size_t netclient_response_header_count(const struct netclient_response *r) {
    return r->heads.len;
}

struct netclient_header netclient_response_header_at(const struct netclient_response *r, size_t i) {
    str all = buf_str(&r->heads.text);
    return (struct netclient_header){
        .name = str_slice(all, r->heads.items[i].name_at, r->heads.items[i].name_len),
        .value = str_slice(all, r->heads.items[i].value_at, r->heads.items[i].value_len),
    };
}

bool netclient_response_content_length(const struct netclient_response *r, uint64_t *length) {
    *length = r->length;
    return r->has_length;
}

bool netclient_response_uncompressed(const struct netclient_response *r) {
    return r->uncompressed;
}

str netclient_response_url(const struct netclient_response *r) {
    return buf_str(&r->url);
}

uint64_t netclient_response_delivered(const struct netclient_response *r) {
    return r->n;
}

bool netclient_response_presented(const struct netclient_response *r, struct buf *pem) {
    return netclient_tls_pem(pem, buf_str(&r->presented));
}

// The body's bytes as they come off the stream, unpacked when gzip.
STATUS static enum status body_inner(struct netclient_response *r, char *buf, size_t cap, size_t *got,
                                     struct netclient_error *err) {
    if (!r->gzip) {
        return netclient_transfer_read(r->t, buf, cap, got, &r->deadline, err);
    }
    *got = 0;
    if (r->z_end) {
        return status_ok;
    }
    if (!r->z_live) {
        memset(&r->z, 0, sizeof r->z);
        zlib_world_memory(&r->z, r->a);
        if (inflateInit2(&r->z, 16 + MAX_WBITS) != Z_OK) {
            fault("zlib: inflateInit2 failed");
        }
        r->z_live = true;
    }
    r->z.next_out = (Bytef *)buf;
    uInt room = (uInt)(cap > UINT32_MAX ? UINT32_MAX : cap);
    r->z.avail_out = room;
    for (;;) {
        if (r->z.avail_in == 0 && !r->raw_end) {
            size_t n = 0;
            if (netclient_transfer_read(r->t, r->zin, sizeof r->zin, &n, &r->deadline, err) != status_ok) {
                return status_failed;
            }
            if (n == 0) {
                r->raw_end = true;
            }
            r->z.next_in = (Bytef *)r->zin;
            r->z.avail_in = (uInt)n;
        }
        int z = inflate(&r->z, Z_NO_FLUSH);
        size_t made = (size_t)(room - r->z.avail_out);
        if (z == Z_STREAM_END) {
            r->z_end = true;
            *got = made;
            return status_ok;
        }
        if (z == Z_DATA_ERROR || z == Z_NEED_DICT || z == Z_STREAM_ERROR || z == Z_MEM_ERROR) {
            // Go's words: a bad gzip header, or a deflate stream that doesn't decode.
            netclient_fault(err, netclient_fault_other, "%s", netclient_gzip_words(r->z.msg));
            return status_failed;
        }
        if (made > 0) {
            *got = made;
            return status_ok;
        }
        if (r->raw_end && r->z.avail_in == 0) {
            netclient_fault(err, netclient_fault_unexpected_eof, "unexpected EOF");
            return status_failed;
        }
    }
}

// Reads and drops n bytes of a new stream: the same file again from the start.
STATUS static enum status body_skip(struct netclient_response *r, struct netclient_transfer *t, uint64_t n,
                                    struct netclient_error *err) {
    char sink[32 * 1024];
    while (n > 0) {
        size_t got = 0;
        size_t want = n < sizeof sink ? (size_t)n : sizeof sink;
        if (netclient_transfer_read(t, sink, want, &got, &r->deadline, err) != status_ok) {
            return status_failed;
        }
        if (got == 0) {
            netclient_fault(err, netclient_fault_unexpected_eof, "unexpected EOF");
            return status_failed;
        }
        n = netclient_minus(n, got);
    }
    return status_ok;
}

// Go's resume: asks for the rest of the body after a failure, retrying as a request does; says
// whether the body continues. On a give-up, *err becomes it.
static bool body_resume(struct netclient_response *r, struct netclient_error *err) {
    struct netclient_call *call = r->call;
    if (call == nullptr || r->t == nullptr) {
        return false;
    }
    struct netclient_client *client = call->client;
    if (!r->resumable || client->no_retry || netclient_call_ended(call) != netclient_ended_not || !err->transient) {
        return false;
    }
    struct netclient_error last = *err;
    for (;;) {
        uint64_t pause = 0;
        struct netclient_error gave_up;
        if (!netclient_call_next(call, &pause, &gave_up)) {
            netclient_set_gave_up(err, buf_str(&call->host), gave_up.ms, &last);
            return false;
        }
        if (!netclient_call_waits(call, netclient_error_detail(&last))) {
            *err = last;
            return false;
        }
        struct buf line;
        buf_init(&line, r->a);
        buf_format(&line, "slow link to %.*s: ", NETCLIENT_S(buf_str(&call->host)));
        netclient_fault_short(&line, &last);
        buf_format(&line, ", resuming at byte %llu (%u) in ", (unsigned long long)r->n, call->backoff.attempt);
        netclient_godur(&line, netclient_godur_round(pause * 1'000'000));
        netclient_log(client, buf_str(&line));
        buf_drop(&line);
        if (netclient_call_pause(call, pause) != netclient_ended_not) {
            return false;
        }
        struct netclient_prepared req;
        netclient_prepared_copy(&req, &call->req);
        netclient_prepared_remove(&req, STR("Range"));
        netclient_prepared_remove(&req, STR("If-Range"));
        char range[48];
        snprintf(range, sizeof range, "bytes=%llu-", (unsigned long long)r->n);
        netclient_prepared_add(&req, STR("Range"), str_from(range));
        if (r->validator.len > 0) {
            netclient_prepared_add(&req, STR("If-Range"), buf_str(&r->validator));
        }
        struct netclient_transfer *next = nullptr;
        bool sent = false;
        struct netclient_error failed;
        enum status st = netclient_attempt(call, &req, &next, &sent, &failed);
        netclient_prepared_drop(&req);
        if (st != status_ok) {
            if (netclient_call_ended(call) != netclient_ended_not || !failed.transient) {
                return false;
            }
            last = failed;
            continue;
        }
        str content_range = header_or_empty(&next->heads, STR("Content-Range"));
        str etag = header_or_empty(&next->heads, STR("ETag"));
        r->deadline = watch_from_now(call);
        if (next->status == 206 && netclient_content_range_starts_at(content_range, r->n)) {
            // Carries on from here.
        } else if (next->status == 200 && r->etag.len > 0 && str_eq(etag, buf_str(&r->etag))) {
            if (body_skip(r, next, r->n, &failed) != status_ok) {
                netclient_transfer_free(next);
                last = failed;
                continue;
            }
        } else {
            bool again = netclient_retry_status(next->status);
            if (again) {
                struct buf status;
                buf_init(&status, r->a);
                netclient_status_line(&status, next->status, buf_str(&next->reason));
                netclient_fault(&last, netclient_fault_other, "%.*s", NETCLIENT_S(buf_str(&status)));
                buf_drop(&status);
            }
            netclient_transfer_free(next);
            if (again) {
                continue;
            }
            return false;
        }
        // Carry on from the new answer's stream, under this body's timer.
        netclient_transfer_free(r->t);
        r->t = next;
        r->deadline = watch_from_now(call);
        return true;
    }
}

STATUS enum status netclient_response_read(struct netclient_response *r, char *buf, size_t cap, size_t *got,
                                           struct netclient_error *err) {
    *got = 0;
    if (r->done || cap == 0) {
        return status_ok;
    }
    for (;;) {
        if (r->pending_set) {
            r->pending_set = false;
            *err = r->pending;
            if (!body_resume(r, err)) {
                return status_failed;
            }
            continue;
        }
        size_t n = 0;
        if (body_inner(r, buf, cap, &n, &r->pending) != status_ok) {
            r->pending_set = true;
            continue;
        }
        if (n == 0) {
            r->deadline = 0;
            r->done = true;
            return status_ok;
        }
        r->deadline = watch_from_now(r->call);
        netclient_backoff_progress(&r->call->backoff);
        r->n = netclient_plus(r->n, n);
        *got = n;
        return status_ok;
    }
}

STATUS enum status netclient_response_read_all(struct netclient_response *r, struct buf *out, struct netclient_error *err) {
    for (;;) {
        buf_reserve(out, 32'768);
        size_t got = 0;
        if (netclient_response_read(r, &out->ptr[out->len], netclient_minus(out->cap, out->len), &got, err) != status_ok) {
            return status_failed;
        }
        if (got == 0) {
            return status_ok;
        }
        out->len = netclient_plus(out->len, got);
    }
}

STATUS enum status netclient_response_discard(struct netclient_response *r, uint64_t limit, struct netclient_error *err) {
    char chunk[16384];
    uint64_t left = limit;
    while (left > 0) {
        size_t got = 0;
        size_t want = left < sizeof chunk ? (size_t)left : sizeof chunk;
        if (netclient_response_read(r, chunk, want, &got, err) != status_ok) {
            return status_failed;
        }
        if (got == 0) {
            break;
        }
        left = netclient_minus(left, got);
    }
    return status_ok;
}

void netclient_response_free(struct netclient_response *r) {
    if (r == nullptr) {
        return;
    }
    netclient_transfer_free(r->t);
    if (r->z_live) {
        inflateEnd(&r->z);
    }
    netclient_call_free(r->call);
    buf_drop(&r->status_line);
    buf_drop(&r->heads.text);
    ALLOC_DROP(r->a, r->heads.items, r->heads.cap);
    buf_drop(&r->url);
    buf_drop(&r->validator);
    buf_drop(&r->etag);
    buf_drop(&r->presented);
    ALLOC_DROP(r->a, r, 1);
}
