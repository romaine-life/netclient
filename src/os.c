// house: os
// netclient's calls into the OS, its one file that makes them (kb c-world-platforms: a small
// library whose Rust called the OS directly keeps those calls in one file of its own). The words an
// OS error code reads as, the certificates the OS trusts, and, on Windows, the socket that fails a
// refused loopback connection at once.
#include "netclient_internal.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32

#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>

const char netclient_read_op[] = "wsarecv", netclient_write_op[] = "wsasend", netclient_connect_op[] = "connectex";

// UTF-16 from Windows, appended as UTF-8 (kb c-world-unicode).
static void os_put_wide(struct buf *out, const wchar_t *w, int units) {
    int n = WideCharToMultiByte(CP_UTF8, 0, w, units, nullptr, 0, nullptr, nullptr);
    if (n <= 0) {
        return;
    }
    buf_reserve(out, (size_t)n);
    WideCharToMultiByte(CP_UTF8, 0, w, units, &out->ptr[out->len], n, nullptr, nullptr);
    out->len += (size_t)n;
}

void netclient_os_reason(struct buf *out, long code) {
    wchar_t text[512];
    DWORD n = FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, (DWORD)code, 0, text,
                             sizeof text / sizeof text[0], nullptr);
    // Windows' sentence without its line ending, as Go and the Rust print it.
    while (n > 0 && (text[n - 1] == L'\r' || text[n - 1] == L'\n' || text[n - 1] == L' ')) {
        n--;
    }
    if (n == 0) {
        buf_format(out, "Windows error %ld", code);
        return;
    }
    os_put_wide(out, text, (int)n);
}

bool netclient_os_timeout(long code) {
    return code == WSAETIMEDOUT || code == WSAEWOULDBLOCK;
}

// The ROOT store's certificates as one PEM bundle, made once and kept for the process.
static struct platform_mutex os_roots_lock = PLATFORM_MUTEX_INIT;
static struct buf os_roots_pem;
static bool os_roots_made;

static void os_roots_free(void) {
    buf_drop(&os_roots_pem);
}

static void os_base64(struct buf *out, const unsigned char *data, size_t len) {
    static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t column = 0;
    for (size_t i = 0; i < len; i += 3) {
        uint32_t v = (uint32_t)data[i] << 16;
        if (i + 1 < len) {
            v |= (uint32_t)data[i + 1] << 8;
        }
        if (i + 2 < len) {
            v |= data[i + 2];
        }
        char four[4] = {digits[(v >> 18) & 63], digits[(v >> 12) & 63], i + 1 < len ? digits[(v >> 6) & 63] : '=',
                        i + 2 < len ? digits[v & 63] : '='};
        buf_put(out, (str){four, 4});
        column += 4;
        if (column == 64) {
            buf_put_byte(out, '\n');
            column = 0;
        }
    }
    if (column > 0) {
        buf_put_byte(out, '\n');
    }
}

bool netclient_os_roots(struct curl_blob *blob, const char **path, struct error *err) {
    *path = nullptr;
    platform_mutex_lock(&os_roots_lock);
    if (!os_roots_made) {
        HCERTSTORE store = CertOpenSystemStoreW(0, L"ROOT");
        if (store == nullptr) {
            platform_mutex_unlock(&os_roots_lock);
            struct buf words;
            buf_init(&words, alloc_heap());
            netclient_os_reason(&words, (long)GetLastError());
            error_set(err, "the ROOT store won't open: %.*s", NETCLIENT_S(buf_str(&words)));
            buf_drop(&words);
            return false;
        }
        buf_init(&os_roots_pem, alloc_heap());
        PCCERT_CONTEXT cert = nullptr;
        while ((cert = CertEnumCertificatesInStore(store, cert)) != nullptr) {
            buf_put(&os_roots_pem, STR("-----BEGIN CERTIFICATE-----\n"));
            os_base64(&os_roots_pem, cert->pbCertEncoded, cert->cbCertEncoded);
            buf_put(&os_roots_pem, STR("-----END CERTIFICATE-----\n"));
        }
        CertCloseStore(store, 0);
        buf_put_byte(&os_roots_pem, '\0');
        os_roots_made = true;
        // Given back at exit, before the test build's leak report (registered earlier, run later).
        (void)atexit(os_roots_free); // NOLINT(cert-env32-c): a free at exit, nothing more
    }
    platform_mutex_unlock(&os_roots_lock);
    blob->data = os_roots_pem.ptr;
    blob->len = os_roots_pem.len;
    blob->flags = CURL_BLOB_NOCOPY;
    return true;
}

// SIO_TCP_INITIAL_RTO (IOC_IN | IOC_VENDOR | 17) and its parameters: no SYN sent again after a
// refusal (TCP_INITIAL_RTO_NO_SYN_RETRANSMISSIONS), with Windows' own round trip
// (TCP_INITIAL_RTO_UNSPECIFIED_RTT), as Go's dialer asks for on a loopback address.
#define OS_SIO_TCP_INITIAL_RTO 0x98000011u

struct os_initial_rto {
    unsigned short rtt;
    unsigned char max_syn_retransmissions;
};

static bool os_loopback(const struct curl_sockaddr *address) {
    if (address->family == AF_INET) {
        const struct sockaddr_in *in = (const struct sockaddr_in *)&address->addr;
        return (ntohl(in->sin_addr.s_addr) >> 24) == 127;
    }
    if (address->family == AF_INET6) {
        const struct sockaddr_in6 *in6 = (const struct sockaddr_in6 *)&address->addr;
        static const unsigned char one[16] = {[15] = 1};
        return memcmp(&in6->sin6_addr, one, sizeof one) == 0;
    }
    return false;
}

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
    SOCKET s = socket(address->family, address->socktype, address->protocol);
    if (s != INVALID_SOCKET && purpose == CURLSOCKTYPE_IPCXN && os_loopback(address)) {
        struct os_initial_rto params = {.rtt = 0xFFFF, .max_syn_retransmissions = 0xFE};
        DWORD out = 0;
        // A failure only loses the speed-up, as in Go.
        (void)WSAIoctl(s, OS_SIO_TCP_INITIAL_RTO, &params, sizeof params, nullptr, 0, &out, nullptr, nullptr);
    }
    return s;
}

int netclient_os_socket_connected(void *clientp, curl_socket_t s, curlsocktype purpose) {
    (void)s;
    (void)purpose;
    const struct netclient_transfer *t = clientp;
    return t != nullptr && t->call->client->local_pipe ? CURL_SOCKOPT_ALREADY_CONNECTED : CURL_SOCKOPT_OK;
}

#else

#include <errno.h>

const char netclient_read_op[] = "read", netclient_write_op[] = "write", netclient_connect_op[] = "connect";

void netclient_os_reason(struct buf *out, long code) {
    char text[256];
    if (strerror_r((int)code, text, sizeof text) != 0) {
        snprintf(text, sizeof text, "errno %ld", code);
    }
    // Go's errno table is lowercase.
    if (text[0] >= 'A' && text[0] <= 'Z') {
        text[0] = (char)(text[0] - 'A' + 'a');
    }
    buf_put(out, str_from(text));
}

bool netclient_os_timeout(long code) {
    return code == ETIMEDOUT || code == EAGAIN || code == EWOULDBLOCK;
}

bool netclient_os_roots(struct curl_blob *blob, const char **path, struct error *err) {
    // The distributions' bundles, in the order Go's crypto/x509 looks for them.
    static const char *const bundles[] = {
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/ca-bundle.pem",
        "/etc/pki/tls/cacert.pem",
        "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
        "/etc/ssl/cert.pem",
    };
    blob->data = nullptr;
    blob->len = 0;
    for (size_t i = 0; i < sizeof bundles / sizeof bundles[0]; i++) {
        FILE *f = fopen(bundles[i], "rb");
        if (f != nullptr) {
            fclose(f);
            *path = bundles[i];
            return true;
        }
    }
    error_set(err, "no certificate bundle in /etc/ssl or /etc/pki");
    return false;
}

#endif
