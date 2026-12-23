// A TLS stream's own declarations, shared by its two ends: tls_stream.c (the client's, and what both
// do: the socket under mbedTLS, reads and writes) and tls_server.c (the server's). It is included with
// the settings mbedTLS is built with defined (the world's list): its threads as tls_threads.c hands
// them over.
#ifndef NETCLIENT_TLS_INTERNAL_H
#define NETCLIENT_TLS_INTERNAL_H

#include "netclient_internal.h"

#include <mbedtls/net_sockets.h>
#include <mbedtls/pk.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>

// A record's most, and more.
enum : size_t { NETCLIENT_TLS_AHEAD = (size_t)17 * 1024 };

struct netclient_tls {
    mbedtls_ssl_context ssl;
    const struct netclient_tls_trust *trust;   // the client's end, or nullptr
    const struct netclient_tls_server *server; // the server's end, or nullptr
    struct platform_stream stream;
    // The time the operation under way must end by (platform_timer_ms), or 0 for none.
    uint64_t deadline;
    // What the socket said when it failed under mbedTLS, for the caller.
    bool io_failed;
    enum netclient_tls_failure io_why;
    struct error io_err;
    // The flags of the certificates above the peer's own, held back until its own is seen.
    uint32_t above;
    bool broken;  // a record was part sent, or TLS failed: nothing more may be written
    bool open;    // the handshake is done
    // What the socket gave past what mbedTLS asked for, ahead[ahead_at] to ahead[ahead_end]; the client's end alone, as who
    // serves waits on the socket for what comes next. A record is asked for in two parts, its length first: when the
    // other end closes on what was still being sent to it, Windows drops what it has taken in and not given yet, and with
    // it the last thing that end said.
    size_t ahead_at, ahead_end;
    unsigned char ahead[NETCLIENT_TLS_AHEAD];
};

// Sets s up on stream (its ssl initialized, the socket under it), with nothing sent yet.
void netclient_tls_attach(struct netclient_tls *s, struct platform_stream stream);
// Starts an operation of ms milliseconds (0: no limit).
void netclient_tls_begin(struct netclient_tls *s, uint64_t ms);
// Parses the PEM certificates of pem into chain: mbedTLS's answer, 0 when every one read.
int netclient_tls_parse(mbedtls_x509_crt *chain, str pem);
// The same for a private key.
int netclient_tls_parse_key(mbedtls_pk_context *key, str pem);

// mbedTLS's failure r as it is written: -0x7780 for what it calls MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE.
static inline unsigned netclient_tls_code(int r) {
    return 0U - (unsigned)r;
}

#endif
