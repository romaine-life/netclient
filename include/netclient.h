// netclient: the HTTP client every home tool uses for calls that leave the machine, built for slow,
// lossy links (hotel Wi-Fi: a quarter-second round trip and a third of packets lost, the tunnel
// home still working), where a fixed total timeout fails a transfer that was still moving and an
// agent reads "the network is down". The C of ix/netclient's Rust, on libcurl (HTTP/1.1, and
// HTTP/2 by ALPN through nghttp2), mbedTLS and zlib (the world's list, ix/ix release/outside.pin).
//
// - No total-duration cap. Connecting (dial and TLS) is bounded by dial_ms, the wait for response
//   headers by headers_ms, and a body by idle_ms: a body fails only after idle_ms passes with no
//   bytes arriving, so a slow transfer that keeps moving never fails.
// - Transient failures are retried with a doubling, jittered pause up to max_pause_ms: failures to
//   connect, timeouts, resets, a stalled body, and 502/503/504. It gives up once give_up_ms has
//   passed without progress, naming the host and how long it tried.
// - A host whose name doesn't exist (DNS answered so) fails at once, as that is no link to wait for. A
//   name nobody answers for (no network, a DNS server that is away) is tried again.
// - A request is retried only when sending it again is safe: GET, HEAD, OPTIONS, TRACE, PUT and
//   DELETE, or one marked netclient_replay_idempotent. Any request, a POST included, is retried
//   when it failed before a connection was made, since nothing of it was sent. One marked
//   netclient_replay_never is retried only then.
// - A GET whose body breaks part-way resumes with a Range request when the server answers with
//   ranges (Accept-Ranges: bytes), instead of starting again.
// - Each retry writes one line, to stderr or the log a background tool gives it: "slow link to
//   <host>: <error>, retrying (n) in <pause>", so a reader sees slow, not down.
// - A request given a cancel ends where it is once that ends, from any thread, as a Go request ends
//   with its context; its idle_ms sets its body's idle limit in place of the client's, for a stream
//   that may be quiet.
//
// As Go's http.Client does, it follows up to 10 redirects (or none, netclient_redirects_never),
// asks for gzip and unpacks it, and keeps connections open between calls to the same host. Calls
// block the calling thread, and any thread may call. Failures read as Go's do: `Get "<url>":
// <reason>`.
#ifndef NETCLIENT_H
#define NETCLIENT_H

#include <base.h>
#include <platform/ipc.h>
// A cancel's stop (netclient_cancel_stop) is ix/retry's.
#include <retry.h>

// The bounds a zero in netclient_options takes, as the Go package has them.
constexpr uint64_t netclient_default_dial_ms = 30'000;
constexpr uint64_t netclient_default_headers_ms = 60'000;
constexpr uint64_t netclient_default_idle_ms = 60'000;
constexpr uint64_t netclient_default_give_up_ms = 600'000;
constexpr uint64_t netclient_default_first_pause_ms = 1'000;
constexpr uint64_t netclient_default_max_pause_ms = 30'000;

// --- Cancels -----------------------------------------------------------------------------------
//
// Ends the requests given it, from any thread: Go's context.Context with its cancel. It is counted:
// each holder takes a reference (netclient_cancel_ref) and lets it go (netclient_cancel_unref).

// Why a cancel ended: Go's context.Canceled ("context canceled") and context.DeadlineExceeded
// ("context deadline exceeded", which is a timeout). netclient_ended_not while it hasn't.
enum netclient_ended : uint8_t {
    netclient_ended_not,
    netclient_ended_canceled,
    netclient_ended_deadline,
};

// Go's words for why it ended; empty for netclient_ended_not.
str netclient_ended_text(enum netclient_ended why);

struct netclient_cancel;

// One that ends only when cancelled: Go's context.WithCancel.
struct netclient_cancel *netclient_cancel_new(void);
// One that ends by itself once ms have passed: Go's context.WithTimeout.
struct netclient_cancel *netclient_cancel_with_timeout(uint64_t ms);
// One that ends when parent does, or when cancelled itself.
struct netclient_cancel *netclient_cancel_child(struct netclient_cancel *parent);
// A child that also ends by itself once ms have passed: Go's context.WithTimeout of parent.
struct netclient_cancel *netclient_cancel_child_with_timeout(struct netclient_cancel *parent, uint64_t ms);
struct netclient_cancel *netclient_cancel_ref(struct netclient_cancel *c);
void netclient_cancel_unref(struct netclient_cancel *c);
// Ends it, and every child of it, unless it has ended already.
void netclient_cancel_cancel(struct netclient_cancel *c);
// Why it ended, or netclient_ended_not while it hasn't: Go's ctx.Err().
enum netclient_ended netclient_cancel_ended(struct netclient_cancel *c);
// Waits ms, or less once it ends: Go's select on ctx.Done() and time.After. netclient_ended_not
// when the whole time passed.
enum netclient_ended netclient_cancel_sleep(struct netclient_cancel *c, uint64_t ms);
// Waits until it ends, and says why.
enum netclient_ended netclient_cancel_wait(struct netclient_cancel *c);
// A stop of ix/retry's, stopped when it ends by a cancel (its own, or one it was made from): the stop a
// retry_ready_wait on something inside ix is given beside the cancel, so the cancel ends that wait at once. It is the
// cancel's, made on the first ask and freed with it: a waiter holds the cancel while it waits. A deadline's end comes
// with no one to stop it: a wait that must end with it is limited by it too.
struct retry_stop *netclient_cancel_stop(struct netclient_cancel *c);

// --- Errors ------------------------------------------------------------------------------------

// What kind of failure it was.
enum netclient_fault : uint8_t {
    netclient_fault_dial,           // connecting failed: refused, unreachable, reset, or past dial_ms
    netclient_fault_lookup,         // the host's name didn't resolve; transient unless there is no such name
    netclient_fault_tls_timeout,    // the TLS handshake outlasted dial_ms
    netclient_fault_tls,            // the TLS handshake was refused: a certificate, an alert
    netclient_fault_header_timeout, // the headers didn't come within headers_ms
    netclient_fault_eof,            // the connection closed before an answer
    netclient_fault_unexpected_eof, // the connection closed inside an answer
    netclient_fault_io,             // a read or write on the connection failed
    netclient_fault_stall,          // a body received nothing for its idle limit
    netclient_fault_gave_up,        // it kept failing until give_up_ms passed without progress
    netclient_fault_ended,          // the caller's cancel ended it
    netclient_fault_other,          // anything else: a malformed answer, a bad URL, a redirect refused
};

// A failure, in the words Go's net/http used: from a call, Go's *url.Error (`Get "<url>":
// <detail>`); from a body read, the detail alone.
struct netclient_error {
    struct error text;
    size_t detail_at; // where the detail starts in text
    enum netclient_fault fault;
    bool timeout;   // Go's Timeout()
    bool transient; // a network failure that may pass (Go's transient)
    // A stall's and a give-up's host, and its idle limit or how long it was retried.
    char host[256];
    uint64_t ms;
    // A give-up's last failure: its kind, and where its words start in text.
    enum netclient_fault last_fault;
    size_t last_at;
    // A cancel's reason, for netclient_fault_ended.
    enum netclient_ended ended;
};

str netclient_error_text(const struct netclient_error *e);
// The failure's own reason, without the method and URL.
str netclient_error_detail(const struct netclient_error *e);
// A give-up's last failure, in Go's words.
str netclient_error_last(const struct netclient_error *e);
// A give-up made outside the client, as a caller with a retry loop of its own over
// netclient_backoff makes one (netfs's reads): "gave up on <host> after <tried> of retrying a slow
// or failing link: <last>".
void netclient_gave_up(struct netclient_error *e, str host, uint64_t tried_ms, str last);

// --- Pacing retries ----------------------------------------------------------------------------
//
// Paces the retries of one operation: a jittered pause that doubles from first_pause_ms up to
// max_pause_ms, given up once give_up_ms has passed without progress (zeros take the defaults).
// The client paces each request with one, and a file-share reader each read. Start it zeroed but
// for the bounds.
struct netclient_backoff {
    uint64_t give_up_ms;
    uint64_t first_pause_ms;
    uint64_t max_pause_ms;
    // The time in ms (none: the monotonic clock), and the jittered pause (none: between half and
    // all of it), for tests.
    uint64_t (*now)(void *ctx);
    uint64_t (*jitter)(void *ctx, uint64_t pause_ms);
    void *ctx;
    uint32_t attempt;
    uint64_t pause_ms;
    bool failing;
    uint64_t failing_since;
};

// What netclient_backoff_next decided.
struct netclient_next {
    uint64_t pause_ms; // the pause before the next attempt
    uint32_t attempt;  // the next attempt's number
    uint64_t tried_ms; // how long it has failed without progress
    bool ok;           // false once give_up_ms has passed without progress
};

// Counts a failure and returns the pause before the next attempt and its number, or ok false and
// how long it tried once give_up_ms has passed without progress.
struct netclient_next netclient_backoff_next(struct netclient_backoff *b);
// The operation is moving again, so a later failure starts a fresh count.
void netclient_backoff_progress(struct netclient_backoff *b);

// The line a retry writes, into out: "slow link to <host>: <why>, retrying (<attempt>) in <pause>".
void netclient_retry_line(struct buf *out, str host, str why, uint32_t attempt, uint64_t pause_ms);
// Go's Duration.String of ms: 1s, 1.5s, 500ms, 2m30s, 10m0s, 1h0m0s.
void netclient_duration(struct buf *out, uint64_t ms);

// --- A thread whose calls wait for a failing link ------------------------------------------------
//
// A thread that says it is at work (ix.md 7's busy) isn't while a call of its only waits to try a failing
// link again. It is asked as each such pause comes, whichever client and whatever calls it (libgit2 over
// libgit2-world among them), and says whether it waits.
struct netclient_waits {
    void *ctx;
    // host is to be tried again after a pause; why the last try failed. False: it isn't waited for, and the
    // call fails with that, as a client with no_retry does.
    bool (*waits)(void *ctx, str host, str why);
    // The pause that waits said yes to is over; nullptr when nothing is to be done then.
    void (*over)(void *ctx);
};
// The calling thread's from here on, not copied; nullptr for none, and every pause is waited. Gives the one
// before, for the caller to put back.
const struct netclient_waits *netclient_thread_waits(const struct netclient_waits *w);

// --- The client --------------------------------------------------------------------------------

enum netclient_redirects : uint8_t {
    netclient_redirects_follow, // up to 10, as Go's client does by default
    netclient_redirects_never,  // none: a redirect is the answer, so a credential goes only where it was meant
};

// Takes each retry's line.
typedef void netclient_log_fn(void *ctx, str line);

// A client's bounds; a zero takes its default.
struct netclient_options {
    uint64_t dial_ms;        // connecting, TLS included
    uint64_t headers_ms;     // waiting for the response's headers, from the request's last byte that moved
    uint64_t idle_ms;        // a body with no bytes arriving
    uint64_t give_up_ms;     // retrying without progress
    uint64_t first_pause_ms; // the first retry's pause
    uint64_t max_pause_ms;   // the most a pause doubles to
    netclient_log_fn *log;   // none writes the line to stderr
    void *log_ctx;
    // One attempt, still bounded by dial, headers and idle: for tests of what a caller does with a
    // failure.
    bool no_retry;
    enum netclient_redirects redirects;
    // The certificates (PEM) its TLS trusts in place of the OS's, as Go's transport with
    // TLSClientConfig.RootCAs: a server of one's own, the home cluster's API under its own CA.
    // Empty for the OS's. Copied; the caller's may go once the client is made.
    str roots_pem;
    // The one certificate (PEM) a server must show as its own, byte for byte, and nothing else: a
    // device that makes its own and names no host of ours (the Samsung TV's, which a door's secret
    // holds). It is taken whatever its name, issuer or dates say; the handshake's signature is still
    // checked with its key, so only the one that holds the key gets through. Neither roots_pem nor
    // the OS's roots count then. Never "any certificate", with one exception: pairing, below. Empty for
    // none. Copied, as roots_pem; one that doesn't read fails each call ("the pinned certificate didn't
    // read").
    str pinned_pem;
    // Pairing: the one exception to "never any certificate". Whatever certificate a server shows as
    // its own is taken, whatever its name, issuer or dates, and handed back as PEM
    // (netclient_response_presented, netclient_ws_presented); the handshake's signature is still
    // checked with its key. It is for a device that makes its own certificate and lets a client in
    // only once a person confirms it on the device itself (the Samsung TV's Allow): that person is
    // what pairing trusts, and the caller keeps the certificate at once and pins every later
    // connection to it (pinned_pem), so no other connection is ever taken this way. Each call makes a
    // new connection, with no TLS session taken up again, so each is shown the certificate.
    // A pairing client pins nothing: one given pinned_pem fails each call.
    bool pairing;
    // The Unix socket every request connects to in place of its URL's host and port, as Go's
    // transport with a DialContext that dials "unix": Docker's API on /var/run/docker.sock. The
    // URL still names the host its Host header carries. Empty for TCP. Copied, as roots_pem. On
    // Windows a named pipe's path (\\.\pipe\...) is that pipe, as tailscaled's LocalAPI is read
    // (romaine-auth, ORD-510): each connection is platform_local_socket_connect's stream, and a pipe
    // that won't open fails as a dial, "open <path>: <the OS's words>".
    str unix_socket;
};

struct netclient_client;

// A client with o's bounds (o may be nullptr for every default). It has no total timeout: each
// phase is bounded. Its connections are kept open between calls; any thread may use it. Calls on
// one client from several threads wait for the network at the same time, but take turns at curl's
// own work on them (a lock around each step, never around a wait: ORD-224), so CPU-heavy work such
// as many TLS handshakes at once goes faster on a client per thread.
struct netclient_client *netclient_client_new(const struct netclient_options *o);
// Closes its connections and frees it; no call may be running on it.
void netclient_client_free(struct netclient_client *c);
// The shared client, logging retries to stderr, made on first use and kept for the process.
struct netclient_client *netclient_shared(void);
// Closes the connections kept open between calls.
void netclient_close_idle_connections(struct netclient_client *c);

// Readies mbedTLS for a program that uses it itself (a hash, a signature through PSA): netclient
// starts curl and mbedTLS, so it sets mbedTLS's process-wide hooks (its memory from base, its
// threads as platform's), once, then starts PSA's crypto (psa_crypto_init). Call it before the
// first PSA call; any thread may, any number of times. Without the hooks psa_crypto_init fails
// (PSA_ERROR_SERVICE_FAILURE: no mutexes).
STATUS enum status netclient_crypto_start(struct error *err);

// Whether sending a request again is safe.
enum netclient_replay : uint8_t {
    netclient_replay_by_method,  // GET, HEAD, OPTIONS, TRACE, PUT and DELETE are
    netclient_replay_idempotent, // safe although its method says otherwise (Go's Idempotent)
    netclient_replay_never,      // unsafe although its method says otherwise (Go's NoReplay)
};

struct netclient_header {
    str name;
    str value;
};

// A request to send. Its strings are the caller's, read during the call.
struct netclient_request {
    str method; // empty is GET
    str url;
    const struct netclient_header *headers;
    size_t header_count;
    bool has_body;
    str body;
    enum netclient_replay replay;
    // Ends it where it is once this ends (Go's request context): connecting, waiting for headers,
    // in a retry's pause, or part-way through its body. The response keeps its own reference.
    struct netclient_cancel *cancel;
    // Its body's idle limit in place of the client's, or zero for the client's.
    uint64_t idle_ms;
    // The far end of the door it is sent through (ix/decl's decl_doors.h, which sets it): a redirect to a URL
    // that is at none of its places is refused (netclient_fault_other), and a client with a unix_socket sends it
    // only when a place names that socket ("unix:<path>"). Empty for none: the kit's own calls, and tests.
    str within;
};

struct netclient_response;

// A call out is a door (kb ix-doors-declared-in-c-generated-at-build): a part compiled with PLATFORM_DOORS_ONLY has
// none of the calls below that take a URL, only its OUTs, which the build made from its doors.h (ix/decl's
// decl_doors.h) and which call these.
#ifndef PLATFORM_DOORS_ONLY
// Sends req, retrying what is safe to retry and following redirects as Go's client does. On
// success *out is the caller's to free with netclient_response_free.
STATUS enum status netclient_send(struct netclient_client *c, const struct netclient_request *req,
                                  struct netclient_response **out, struct netclient_error *err);
STATUS enum status netclient_get(struct netclient_client *c, str url, struct netclient_response **out,
                                 struct netclient_error *err);
STATUS enum status netclient_post(struct netclient_client *c, str url, str content_type, str body,
                                  struct netclient_response **out, struct netclient_error *err);
#else
// One named anyway, in a declaration of a part's own, names a function nothing defines, so it doesn't link.
#define netclient_send netclient_send_calls_out_by_an_undeclared_door
#define netclient_get netclient_get_calls_out_by_an_undeclared_door
#define netclient_post netclient_post_calls_out_by_an_undeclared_door
#define netclient_ws_open netclient_ws_open_calls_out_by_an_undeclared_door
#endif

// The status code: 200.
uint16_t netclient_response_status(const struct netclient_response *r);
// The status as Go's resp.Status has it: "200 OK".
str netclient_response_status_line(const struct netclient_response *r);
// A header's first value, its name in any case.
bool netclient_response_header(const struct netclient_response *r, str name, str *value);
size_t netclient_response_header_count(const struct netclient_response *r);
struct netclient_header netclient_response_header_at(const struct netclient_response *r, size_t i);
// The body's length when the server gave it and it wasn't unpacked.
bool netclient_response_content_length(const struct netclient_response *r, uint64_t *length);
// The body was gzip the client asked for, and is read unpacked.
bool netclient_response_uncompressed(const struct netclient_response *r);
// The URL this answer came from, after any redirect.
str netclient_response_url(const struct netclient_response *r);
// Reads up to cap bytes of the body into buf; *got 0 is its end. A failure reads as the detail
// alone ("no data from <host> for 1m0s", "context canceled"), after the bytes already read.
STATUS enum status netclient_response_read(struct netclient_response *r, char *buf, size_t cap, size_t *got,
                                           struct netclient_error *err);
// The rest of the body, appended to out: Go's io.ReadAll.
STATUS enum status netclient_response_read_all(struct netclient_response *r, struct buf *out,
                                               struct netclient_error *err);
// Up to limit bytes of the body, read and dropped (Go's io.Copy(io.Discard, io.LimitReader(body, limit))): what
// a caller that wants the connection kept, and not the answer, reads. A failure to read is said in err.
// feed-client and alertstate each carried a copy (ix/checks' twice rule).
STATUS enum status netclient_response_discard(struct netclient_response *r, uint64_t limit, struct netclient_error *err);
// Bytes of the body delivered so far.
uint64_t netclient_response_delivered(const struct netclient_response *r);
// The certificate the server showed as its own on a pairing client's call (netclient_options'
// pairing), as PEM, appended to pem. False, with nothing appended, when none was taken: a client not
// pairing, or a call without TLS.
bool netclient_response_presented(const struct netclient_response *r, struct buf *pem);
// Frees it, closing its connection unless its body was read to its end.
void netclient_response_free(struct netclient_response *r);

// --- WebSockets ----------------------------------------------------------------------------------
//
// A WebSocket client (RFC 6455) on curl's, as browser-test's exec reaches the Kubernetes API's
// exec. It opens with the client's dial and header limits, its TLS and the certificates the OS
// trusts, and is retried only when it failed before a connection was made, as a POST is. Its
// cancel ends the open and any wait on it; the connection is the WebSocket's own, never pooled.
// One thread uses a WebSocket at a time.

struct netclient_ws_request {
    str url; // ws:// or wss://
    const struct netclient_header *headers;
    size_t header_count;
    struct netclient_cancel *cancel;
    // The biggest message taken (0: no limit): one past it fails netclient_ws_recv with Go's
    // gorilla's words, "websocket: read limit exceeded", before more of it is held.
    size_t max_message;
    // As a request's: the door's far end, whose places a client's unix_socket must be among.
    str within;
};

// A message's kind, as its frame's opcode names it.
enum netclient_ws_kind : uint8_t {
    netclient_ws_none,   // no message came within the wait
    netclient_ws_text,   //
    netclient_ws_binary, //
    netclient_ws_close,  // the server's close, its payload the code and reason
    netclient_ws_ping,   // to send: one that comes is answered by netclient_ws_recv, and not given
    netclient_ws_pong,   //
    netclient_ws_end,    // the connection ended without a close
};

struct netclient_ws;

// Opens a WebSocket to req's URL. On success *out is the caller's to free with netclient_ws_free,
// whether or not the server took the upgrade: netclient_ws_status says which (101 when it did,
// else the server's answer, as Go's websocket dialers return it with a bad handshake). A failure
// reads as Go's *url.Error: `Get "<url>": <reason>`.
#ifndef PLATFORM_DOORS_ONLY
STATUS enum status netclient_ws_open(struct netclient_client *c, const struct netclient_ws_request *req,
                                     struct netclient_ws **out, struct netclient_error *err);
#endif
// The status of the server's answer to the upgrade: 101 once it is a WebSocket.
uint16_t netclient_ws_status(const struct netclient_ws *ws);
// The status as Go's resp.Status has it: "101 Switching Protocols", "403 Forbidden".
str netclient_ws_status_line(const struct netclient_ws *ws);
// A header of the server's answer, its name in any case: Sec-WebSocket-Protocol says the
// subprotocol it chose.
bool netclient_ws_header(const struct netclient_ws *ws, str name, str *value);
// The certificate the server showed as its own, as netclient_response_presented has it.
bool netclient_ws_presented(const struct netclient_ws *ws, struct buf *pem);
// Sends one message of kind (text, binary, close, ping or pong) with data as its payload, whole.
STATUS enum status netclient_ws_send(struct netclient_ws *ws, enum netclient_ws_kind kind, str data,
                                     struct netclient_error *err);
// Waits up to ms for the next whole message: its kind in *kind and its payload appended to out, or
// netclient_ws_none when none came in time, or netclient_ws_end once the connection has ended.
// A message part-way when the wait ends is kept for the next call. Fails when the connection
// breaks or the cancel ends.
STATUS enum status netclient_ws_recv(struct netclient_ws *ws, uint64_t ms, enum netclient_ws_kind *kind,
                                     struct buf *out, struct netclient_error *err);
// Ends a wait in netclient_ws_recv on another thread at once (netclient_ws_none), or the next one
// when none is waiting, without ending the WebSocket: so the thread that uses it can wait for the
// next message and still be told, by an event, that it has something to send. Any thread may call
// it while the WebSocket lives.
void netclient_ws_wake(struct netclient_ws *ws);
// Closes the connection, without a close message, and frees it.
void netclient_ws_free(struct netclient_ws *ws);

// --- A TLS stream over a TCP connection ---------------------------------------------------------
//
// TLS 1.2 or 1.3 on a connection the caller dialed (platform_tcp_dial), from its start or after a
// protocol's STARTTLS, for protocols that aren't HTTP: tuimail's IMAP, POP3 and SMTP and its HTTP
// over its own connections (the Rust's tokio-rustls with rustls-platform-verifier, ORD-392). The
// server's certificate is checked, with its name, against what the OS trusts (as curl's requests
// are) and the caller's own certificates. Nothing is retried: the caller's protocol drives it, and
// every wait has the caller's limit. One thread uses a stream at a time; a trust may be shared.

// Why a TLS stream failed.
enum netclient_tls_failure : uint8_t {
    netclient_tls_timed_out,   // the time ran out first
    netclient_tls_dropped,     // the connection ended or was reset under it
    netclient_tls_io,          // reading or writing the connection failed otherwise (the OS's words)
    netclient_tls_certificate, // the server's certificate was refused (Go's words: x509: ...)
    netclient_tls_handshake,   // TLS failed otherwise: an alert, a protocol error
};

// What a stream trusts.
struct netclient_tls_trust;

// The OS's roots, and the certificates of extra_pem (PEM; empty for none), which are trusted as
// roots too and, presented by the server as its own byte for byte, accepted whatever their name or
// issuer (pinned: servers that make their own, such as Proton Mail Bridge). An extra_pem with no
// certificate fails ("no certificate in it"), as does one with a certificate that doesn't read. Its
// own is freed with netclient_tls_trust_free.
STATUS enum status netclient_tls_trust_new(str extra_pem, struct netclient_tls_trust **out, struct error *err);
// The CA certificates of ca_pem alone, and nothing of the OS's: a service of the house's own under its own CA (the
// Claude service, ix/claude-call), whose certificate must chain to one of them and name the host. TLS 1.3 only. Fails
// as netclient_tls_trust_new does for a ca_pem without a certificate or with one that doesn't read.
STATUS enum status netclient_tls_trust_only(str ca_pem, struct netclient_tls_trust **out, struct error *err);
// What a server that asks for a certificate is shown: cert_pem's and its key. Once, before the first
// stream.
STATUS enum status netclient_tls_trust_identity(struct netclient_tls_trust *t, str cert_pem, str key_pem,
                                                struct error *err);
void netclient_tls_trust_free(struct netclient_tls_trust *t);

struct netclient_tls;

// TLS on stream (still the caller's, to close after netclient_tls_free) with the server checked as
// host, a name or an IP address without brackets; the handshake within ms (0: no limit). trust
// must outlive the stream.
STATUS enum status netclient_tls_open(struct platform_stream stream, str host, const struct netclient_tls_trust *trust,
                                      uint64_t ms, struct netclient_tls **out, enum netclient_tls_failure *why,
                                      struct error *err);
// Reads up to cap bytes within ms (0: no limit); *got == 0 at the end: the other end's close_notify or
// the connection closed without one, as some servers close it. A read that timed out may be asked
// again.
STATUS enum status netclient_tls_read(struct netclient_tls *s, void *buffer, size_t cap, uint64_t ms, size_t *got,
                                      enum netclient_tls_failure *why, struct error *err);
// Writes all of bytes within ms (0: no limit).
STATUS enum status netclient_tls_write(struct netclient_tls *s, str bytes, uint64_t ms,
                                       enum netclient_tls_failure *why, struct error *err);
// Says there is no more to come (a close_notify), within ms: the other end then knows it has it all.
// Nothing, on a stream that has failed.
void netclient_tls_end(struct netclient_tls *s, uint64_t ms);
// Frees it without a close_notify, as the Rust's stream is dropped; the connection stays open.
void netclient_tls_free(struct netclient_tls *s);

// --- The server's end of a TLS stream -----------------------------------------------------------
//
// For ix/serve: TLS 1.3 on a connection the caller accepted. With anybody it is an ordinary https
// server's end, and each request says who asks. Without it one client alone may ask (kb
// ix-takes-no-anonymous-calls), which gets through only with a certificate that the one CA named
// signed itself, in date, for a client's use, with client_name among its DNS names: any other client's
// connection ends in the handshake. Once it is done the stream is read, written, ended and freed as a
// client's is.

struct netclient_tls_server_options {
    str cert_pem; // what the server shows: its certificate, then those that lead to its CA, if any
    str key_pem;
    bool anybody;      // no certificate is asked of a client: the next two are empty
    str client_ca_pem; // else the one CA whose clients are let in: one certificate
    str client_name;   // and the one client: a DNS name in its certificate, exactly
};

struct netclient_tls_server;

// Any thread may accept with it. The options are copied. Its own is freed with
// netclient_tls_server_free, after its streams.
STATUS enum status netclient_tls_server_new(const struct netclient_tls_server_options *o,
                                            struct netclient_tls_server **out, struct error *err);
void netclient_tls_server_free(struct netclient_tls_server *v);
// When the first certificate in pem ends, Unix seconds: whoever shows one says in time that it wasn't renewed.
STATUS enum status netclient_tls_certificate_ends(str pem, int64_t *ends, struct error *err);
// The server's end on stream (still the caller's, to close after netclient_tls_free). Nothing is read
// or written until the handshake.
STATUS enum status netclient_tls_accept(struct platform_stream stream, const struct netclient_tls_server *server,
                                        struct netclient_tls **out, struct error *err);
// Does the handshake within ms (0: no limit). On netclient_tls_timed_out it may be called again, to go
// on from where it was. err says what the client did, after the client's name or address: "it showed
// no certificate", "its certificate has expired".
STATUS enum status netclient_tls_let_in(struct netclient_tls *s, uint64_t ms, enum netclient_tls_failure *why,
                                        struct error *err);
// A new key (P-256) and a certificate for the DNS name it signs itself, good until 2126, each PEM and
// appended: what a server shows a client that pins it.
STATUS enum status netclient_tls_identity_new(str name, struct buf *cert_pem, struct buf *key_pem, struct error *err);

// --- A sealed stream ----------------------------------------------------------------------------
//
// TLS 1.3 between two ends that know each other by keys of their own, not by certificates (the PCs'
// ixes, ix/auth-client's link.c). TLS here only encrypts: until the callers have proven themselves,
// each end speaks to it doesn't know whom. They prove it by signing the binding, which both ends
// of this one stream have alike and no other stream has, somebody's in between included (RFC 9266,
// tls-exporter).
//
// One thread may read while others write. Nothing says it is the stream's end but the connection's,
// so what the callers say must say itself when it is whole.

#define NETCLIENT_SEALED_BINDING 32

struct netclient_sealed;

// Seals stream (still the caller's, to close after netclient_sealed_free) within ms: the end that
// accepted the connection is listening.
STATUS enum status netclient_sealed_open(struct platform_stream stream, bool listening, uint64_t ms,
                                         struct netclient_sealed **out, struct error *err);
void netclient_sealed_free(struct netclient_sealed *s);
// Its NETCLIENT_SEALED_BINDING bytes.
const uint8_t *netclient_sealed_binding(const struct netclient_sealed *s);
// As platform_stream_read_within and platform_stream_write_within; ms is never 0. A read that timed
// out may be asked again. After a write that failed nothing more is written.
STATUS enum status netclient_sealed_read(struct netclient_sealed *s, void *buffer, size_t cap, uint64_t ms, size_t *got,
                                         enum platform_stream_failure *why, struct error *err);
STATUS enum status netclient_sealed_write(struct netclient_sealed *s, str bytes, uint64_t ms,
                                          enum platform_stream_failure *why, struct error *err);

#endif
