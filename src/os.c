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
#include <windns.h>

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

// getaddrinfo's own code doesn't tell the two apart: with no network it is WSAHOST_NOT_FOUND as well.
bool netclient_os_no_such_name(str host) {
    wchar_t name[DNS_MAX_NAME_BUFFER_LENGTH];
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, host.ptr, (int)host.len, name, DNS_MAX_NAME_BUFFER_LENGTH - 1);
    if (n <= 0) {
        return false;
    }
    name[n] = 0;
    PDNS_RECORD found = nullptr;
    DNS_STATUS said = DnsQuery_W(name, DNS_TYPE_A, DNS_QUERY_STANDARD, nullptr, &found, nullptr);
    DnsRecordListFree(found, DnsFreeRecordList);
    return said == DNS_ERROR_RCODE_NAME_ERROR;
}

bool netclient_os_timeout(long code) {
    return code == WSAETIMEDOUT || code == WSAEWOULDBLOCK;
}

// The ROOT stores' certificates as one PEM bundle, made once and kept for the process, and how
// they were opened.
static struct platform_mutex os_roots_lock = PLATFORM_MUTEX_INIT;
static struct buf os_roots_pem;
static bool os_roots_made;
static struct netclient_os_roots_how os_roots_how;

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

// The ROOT system store at location, read-only, and only if it is there. CertOpenStore without
// CERT_STORE_READONLY_FLAG creates a registry store's keys with KEY_ALL_ACCESS, which a service's
// virtual account (NT SERVICE\<name>) is refused ("Access is denied", ORD-1171), as
// CertOpenSystemStore did; read-only it opens the keys with KEY_READ, which the machine's store
// grants BUILTIN\Users.
static HCERTSTORE os_roots_open(DWORD location) {
    return CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                         location | CERT_STORE_READONLY_FLAG | CERT_STORE_OPEN_EXISTING_FLAG, L"ROOT");
}

static void os_roots_put(PCCERT_CONTEXT cert) {
    buf_put(&os_roots_pem, STR("-----BEGIN CERTIFICATE-----\n"));
    os_base64(&os_roots_pem, cert->pbCertEncoded, cert->cbCertEncoded);
    buf_put(&os_roots_pem, STR("-----END CERTIFICATE-----\n"));
}

bool netclient_os_roots(struct curl_blob *blob, const char **path, struct error *err) {
    *path = nullptr;
    platform_mutex_lock(&os_roots_lock);
    if (!os_roots_made) {
        // The machine's roots, which every account may read, a service's included.
        HCERTSTORE machine = os_roots_open(CERT_SYSTEM_STORE_LOCAL_MACHINE);
        if (machine == nullptr) {
            long code = (long)GetLastError();
            platform_mutex_unlock(&os_roots_lock);
            struct buf words;
            buf_init(&words, alloc_heap());
            netclient_os_reason(&words, code);
            error_set(err, "the machine's ROOT store won't open: %.*s", NETCLIENT_S(buf_str(&words)));
            buf_drop(&words);
            return false;
        }
        os_roots_how = (struct netclient_os_roots_how){};
        DWORD state = 0;
        DWORD size = sizeof state;
        if (CertGetStoreProperty(machine, CERT_ACCESS_STATE_PROP_ID, &state, &size)) {
            os_roots_how.machine_store = (state & CERT_ACCESS_STATE_LM_SYSTEM_STORE_FLAG) != 0;
            os_roots_how.writable = (state & CERT_ACCESS_STATE_WRITE_PERSIST_FLAG) != 0;
        }
        buf_init(&os_roots_pem, alloc_heap());
        PCCERT_CONTEXT cert = nullptr;
        while ((cert = CertEnumCertificatesInStore(machine, cert)) != nullptr) {
            os_roots_put(cert);
            os_roots_how.machine_roots++;
        }
        // Then the roots the signed-in user added, as the user's ROOT store gave before: those the
        // machine's store lacks. An account without its own store (a service's) goes on without.
        HCERTSTORE user = os_roots_open(CERT_SYSTEM_STORE_CURRENT_USER);
        if (user == nullptr) {
            os_roots_how.user_error = (long)GetLastError();
        } else {
            while ((cert = CertEnumCertificatesInStore(user, cert)) != nullptr) {
                PCCERT_CONTEXT same = CertFindCertificateInStore(machine, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING,
                                                                 cert, nullptr);
                if (same != nullptr) {
                    CertFreeCertificateContext(same);
                } else {
                    os_roots_put(cert);
                    os_roots_how.user_roots++;
                }
            }
            CertCloseStore(user, 0);
        }
        CertCloseStore(machine, 0);
        buf_put_byte(&os_roots_pem, '\0');
        os_roots_made = true;
        // Given back at exit, before the test build's leak report (registered earlier, run later).
        (void)atexit(os_roots_free); // a free at exit, nothing more
    }
    platform_mutex_unlock(&os_roots_lock);
    blob->data = os_roots_pem.ptr;
    blob->len = os_roots_pem.len;
    blob->flags = CURL_BLOB_NOCOPY;
    return true;
}

void netclient_os_roots_opened(struct netclient_os_roots_how *out) {
    platform_mutex_lock(&os_roots_lock);
    *out = os_roots_how;
    platform_mutex_unlock(&os_roots_lock);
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

bool netclient_os_no_such_name(str host) {
    struct platform_buf_list found = {.a = alloc_heap()};
    struct error ignored;
    enum platform_lookup_failure why = platform_lookup_other;
    bool none = platform_net_lookup(host, &found, &why, &ignored) != status_ok && why == platform_lookup_no_such_host;
    platform_buf_list_drop(&found);
    return none;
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
