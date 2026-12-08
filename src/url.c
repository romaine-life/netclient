// house: counter
// URLs over curl's URL API, and the request one attempt sends (the Rust's conn.rs Prepared).
#include "netclient_internal.h"

#include <string.h>

bool netclient_url_part(struct buf *out, CURLU *u, CURLUPart part) {
    char *text = nullptr;
    if (curl_url_get(u, part, &text, 0) != CURLUE_OK || text == nullptr) {
        return false;
    }
    buf_put(out, str_from(text));
    curl_free(text);
    return true;
}

void netclient_url_host(struct buf *out, CURLU *u) {
    struct buf host;
    buf_init(&host, alloc_heap());
    (void)netclient_url_part(&host, u, CURLUPART_HOST);
    str h = buf_str(&host);
    if (h.len >= 2 && h.ptr[0] == '[' && h.ptr[netclient_minus(h.len, 1)] == ']') {
        h = str_slice(h, 1, netclient_minus(h.len, 2));
    }
    for (size_t i = 0; i < h.len; i++) {
        char ch = h.ptr[i];
        buf_put_byte(out, ch >= 'A' && ch <= 'Z' ? (char)(ch - 'A' + 'a') : ch);
    }
    buf_drop(&host);
}

void netclient_url_authority(struct buf *out, CURLU *u) {
    (void)netclient_url_part(out, u, CURLUPART_HOST);
    struct buf port;
    buf_init(&port, alloc_heap());
    // The port as written: curl gives one only when the URL names it.
    if (netclient_url_part(&port, u, CURLUPART_PORT)) {
        buf_put_byte(out, ':');
        buf_put(out, buf_str(&port));
    }
    buf_drop(&port);
}

void netclient_prepared_init(struct netclient_prepared *p, struct allocator *a) {
    memset(p, 0, sizeof *p);
    buf_init(&p->method, a);
    buf_init(&p->header_text, a);
    buf_init(&p->body, a);
}

void netclient_prepared_drop(struct netclient_prepared *p) {
    struct allocator *a = p->method.a;
    buf_drop(&p->method);
    buf_drop(&p->header_text);
    buf_drop(&p->body);
    ALLOC_DROP(a, p->headers, p->header_cap);
    if (p->url != nullptr) {
        curl_url_cleanup(p->url);
    }
    p->url = nullptr;
    p->headers = nullptr;
    p->header_count = p->header_cap = 0;
}

void netclient_prepared_add(struct netclient_prepared *p, str name, str value) {
    if (p->header_count == p->header_cap) {
        size_t cap = p->header_cap == 0 ? 8 : netclient_times(p->header_cap, 2);
        p->headers = NETCLIENT_GROW(p->method.a, p->headers, p->header_cap, cap);
        p->header_cap = cap;
    }
    size_t at = p->header_text.len;
    buf_put(&p->header_text, name);
    buf_put(&p->header_text, value);
    p->headers[p->header_count].name_at = at;
    p->headers[p->header_count].name_len = name.len;
    p->headers[p->header_count].value_at = netclient_plus(at, name.len);
    p->headers[p->header_count].value_len = value.len;
    p->header_count++;
}

struct netclient_header netclient_prepared_at(const struct netclient_prepared *p, size_t i) {
    str all = buf_str(&p->header_text);
    return (struct netclient_header){
        .name = str_slice(all, p->headers[i].name_at, p->headers[i].name_len),
        .value = str_slice(all, p->headers[i].value_at, p->headers[i].value_len),
    };
}

static bool same_name(str a, str b) {
    if (a.len != b.len) {
        return false;
    }
    for (size_t i = 0; i < a.len; i++) {
        char x = a.ptr[i], y = b.ptr[i];
        x = x >= 'A' && x <= 'Z' ? (char)(x - 'A' + 'a') : x;
        y = y >= 'A' && y <= 'Z' ? (char)(y - 'A' + 'a') : y;
        if (x != y) {
            return false;
        }
    }
    return true;
}

bool netclient_prepared_has(const struct netclient_prepared *p, str name) {
    for (size_t i = 0; i < p->header_count; i++) {
        if (same_name(netclient_prepared_at(p, i).name, name)) {
            return true;
        }
    }
    return false;
}

void netclient_prepared_remove(struct netclient_prepared *p, str name) {
    struct netclient_prepared kept;
    netclient_prepared_init(&kept, p->method.a);
    for (size_t i = 0; i < p->header_count; i++) {
        struct netclient_header h = netclient_prepared_at(p, i);
        if (!same_name(h.name, name)) {
            netclient_prepared_add(&kept, h.name, h.value);
        }
    }
    buf_drop(&p->header_text);
    ALLOC_DROP(p->method.a, p->headers, p->header_cap);
    p->header_text = kept.header_text;
    p->headers = kept.headers;
    p->header_count = kept.header_count;
    p->header_cap = kept.header_cap;
    buf_drop(&kept.method);
    buf_drop(&kept.body);
}

void netclient_prepared_copy(struct netclient_prepared *to, const struct netclient_prepared *from) {
    netclient_prepared_init(to, from->method.a);
    buf_put(&to->method, buf_str(&from->method));
    to->url = from->url != nullptr ? curl_url_dup(from->url) : nullptr;
    for (size_t i = 0; i < from->header_count; i++) {
        struct netclient_header h = netclient_prepared_at(from, i);
        netclient_prepared_add(to, h.name, h.value);
    }
    to->has_body = from->has_body;
    buf_put(&to->body, buf_str(&from->body));
}

bool netclient_same_name(str a, str b) {
    return same_name(a, b);
}
