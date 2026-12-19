// What netclient asks of the OS, all of it through ix/platform (kb c-world-platforms; the calls
// themselves were this file's until 2026-12-19): the words an OS error code reads as, the
// certificates the OS trusts as curl takes them, and, on Windows, the socket curl opens, which fails
// a refused loopback connection at once.
#include "netclient_internal.h"

#include <platform/core.h>
#include <platform/ipc.h>

#ifdef _WIN32
const char netclient_read_op[] = "wsarecv", netclient_write_op[] = "wsasend", netclient_connect_op[] = "connectex";
#else
const char netclient_read_op[] = "read", netclient_write_op[] = "write", netclient_connect_op[] = "connect";
#endif

void netclient_os_reason(struct buf *out, long code) {
    size_t from = out->len;
    (void)platform_error_words(code, out);
#ifndef _WIN32
    // Go's errno table is lowercase; Windows' sentence is as Windows writes it.
    if (out->len > from && out->ptr[from] >= 'A' && out->ptr[from] <= 'Z') {
        out->ptr[from] = (char)(out->ptr[from] - 'A' + 'a');
    }
#else
    (void)from;
#endif
}

bool netclient_os_no_such_name(str host) {
    return platform_dns_no_such_name(host);
}

bool netclient_os_timeout(long code) {
    return platform_net_code_timed_out(code);
}

bool netclient_os_roots(struct curl_blob *blob, const char **path, struct error *err) {
    str pem = {};
    if (!platform_trusted_roots(&pem, path, err)) {
        blob->data = nullptr;
        blob->len = 0;
        return false;
    }
    // The bundle is platform's, kept for the process: curl reads it where it is.
    blob->data = pem.len > 0 ? (void *)pem.ptr : nullptr;
    blob->len = pem.len;
    if (pem.len > 0) blob->flags = CURL_BLOB_NOCOPY;
    return true;
}

#ifdef _WIN32
curl_socket_t netclient_os_open_socket(void *clientp, curlsocktype purpose, struct curl_sockaddr *address) {
    struct netclient_transfer *t = clientp;
    if (t != nullptr && t->call->client->local_pipe && purpose == CURLSOCKTYPE_IPCXN) {
        const struct buf *path = &t->call->client->unix_socket;
        struct platform_stream stream;
        if (platform_local_socket_connect((str){path->ptr, path->len - 1}, &stream, &t->pipe_err) != status_ok) {
            t->pipe_failed = true;
            return CURL_SOCKET_BAD;
        }
        return (curl_socket_t)stream.socket;
    }
    intptr_t s = platform_net_socket(address->family, address->socktype, address->protocol,
                                     purpose == CURLSOCKTYPE_IPCXN ? &address->addr : nullptr);
    return s < 0 ? CURL_SOCKET_BAD : (curl_socket_t)s;
}

int netclient_os_socket_connected(void *clientp, curl_socket_t s, curlsocktype purpose) {
    (void)s;
    (void)purpose;
    const struct netclient_transfer *t = clientp;
    return t != nullptr && t->call->client->local_pipe ? CURL_SOCKOPT_ALREADY_CONNECTED : CURL_SOCKOPT_OK;
}
#endif
