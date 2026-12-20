// What netclient's files share, and the hooks its tests take: the clock, the faults in Go's words,
// URLs, one attempt over curl, and the body as it is read.
#ifndef NETCLIENT_INTERNAL_H
#define NETCLIENT_INTERNAL_H

#include <platform/thread.h>

#include "netclient.h"

// curl is in the program (the world's list). Without this its header says that it is in a DLL, and the link then leaves out of ix each of
// its functions that only we call, while we still call it.
#define CURL_STATICLIB
#include <curl/curl.h>

#define NETCLIENT_S(s) (int)(s).len, (s).ptr

// Sizes checked for overflow (kb c-world-zones-and-rules): the sums and differences here stay
// within lengths already held, so an overflow is a bug, and faults (fault.c).
size_t netclient_plus(size_t a, size_t b);
size_t netclient_minus(size_t a, size_t b);
size_t netclient_times(size_t a, size_t b);

// An array grown to new_count: a first grab when it has none yet, as base's resize wants one.
#define NETCLIENT_GROW(a, ptr, old_count, new_count)                                                                    \
    ((ptr) == nullptr ? ALLOC((a), typeof(*(ptr)), (new_count)) : ALLOC_RESIZE((a), (ptr), (old_count), (new_count)))

// --- Time ---------------------------------------------------------------------------------------

// Time, which tests replace: the time, sleeps, and the waits a body's idle limit makes.
struct netclient_clock {
    // Milliseconds on a monotonic clock.
    uint64_t (*now)(struct netclient_clock *self);
    // Waits ms, or less once cancel (which may be nullptr) ends; why it ended, else netclient_ended_not.
    enum netclient_ended (*sleep)(struct netclient_clock *self, uint64_t ms, struct netclient_cancel *cancel);
    // A test's clock moves only when the test moves it: a wait for one of its times blocks until
    // woken, and the clock wakes the curl handles it is told of (watch on and off) when it moves.
    bool fake;
    void (*watch)(struct netclient_clock *self, CURLM *multi, bool on);
};

// The real clock: platform's monotonic milliseconds.
struct netclient_clock *netclient_real_clock(void);

// Go's Duration.String of ns, and the Go package's round: to the second from ten seconds, else to
// a tenth of one, a half rounded up.
void netclient_godur(struct buf *out, uint64_t ns);
uint64_t netclient_godur_round(uint64_t ns);

// Waits ms: a retry's pause with no cancel to end it (ix/retry's pause, on a stop no one stops).
void netclient_pause_ms(uint64_t ms);
// Milliseconds on the cancels' clock (real time, as Go's contexts keep).
uint64_t netclient_now_ms(void);
// The earliest deadline c or any it was made from has, in netclient_now_ms's milliseconds;
// UINT64_MAX when none has one.
uint64_t netclient_cancel_deadline(struct netclient_cancel *c);
// Tells c to wake multi (curl_multi_wakeup) when it ends, or stops telling it.
void netclient_cancel_watch(struct netclient_cancel *c, CURLM *multi, bool on);

// --- Faults -------------------------------------------------------------------------------------

// Sets e to a fault of kind with its words (the detail alone), and its timeout and transient flags
// as Go's net/http has them.
[[gnu::format(printf, 3, 4)]] void netclient_fault(struct netclient_error *e, enum netclient_fault kind,
                                                   const char *format, ...);
void netclient_fault_timeout(struct netclient_error *e, bool timeout);
void netclient_set_ended(struct netclient_error *e, enum netclient_ended why);
void netclient_set_stall(struct netclient_error *e, str host, uint64_t idle_ms);
// A give-up after tried_ms, its last failure last.
void netclient_set_gave_up(struct netclient_error *e, str host, uint64_t tried_ms, const struct netclient_error *last);
// Puts `<Op> "<url>": ` before e's detail (Go's *url.Error).
void netclient_fault_call(struct netclient_error *e, str op, str url);
// Go's shortError: the detail on one line, at most 160 bytes.
void netclient_fault_short(struct buf *out, const struct netclient_error *e);

// Go's strconv.Quote, as Go's %q prints a URL, a scheme or a header name.
void netclient_quote(struct buf *out, str s);

// The OS's words for an error code curl saw (CURLINFO_OS_ERRNO), as Go words them: Windows' own
// sentence, or on Unix strerror lowercased. Whether it is a timeout. os.c, on ix/platform's calls.
void netclient_os_reason(struct buf *out, long code);
bool netclient_os_timeout(long code);
// Whether DNS says there is no such name as host, rather than not answering. Asked after a lookup failed,
// so the answer is in the OS's cache.
bool netclient_os_no_such_name(str host);
// The syscall Go names: wsarecv, wsasend and connectex on Windows; read, write and connect elsewhere.
extern const char netclient_read_op[], netclient_write_op[], netclient_connect_op[];

// --- The outside libraries' memory (outside_memory.c) ---------------------------------------------

// Once per process, before the first client: curl's and mbedTLS's memory from base's heap,
// mbedTLS's threads as platform's, then curl's global state. A test that uses mbedTLS or curl
// itself calls it first.
void netclient_outside_start(void);

// --- TLS and sockets (os.c on ix/platform, tls_threads.c) ---------------------------------------

// Once per process before curl: mbedTLS's memory from base, and its mutexes and condition
// variables as platform's.
void netclient_tls_start(void);
// How curl reaches the OS's trusted roots: on Windows a PEM bundle of the ROOT store (blob), on
// Linux the distribution's bundle file (path). Made once per process. False with the reason in err.
bool netclient_os_roots(struct curl_blob *blob, const char **path, struct error *err);
// Windows: a socket that to a loopback address doesn't send its SYN again after a refusal, so a
// closed local port fails at once (Go's dialer); elsewhere curl's own.
// clientp is the transfer: for a client whose socket is a named pipe, the pipe's relayed stream,
// or CURL_SOCKET_BAD with why in the transfer's pipe_err.
curl_socket_t netclient_os_open_socket(void *clientp, curlsocktype purpose, struct curl_sockaddr *address);
// Windows: the pipe's stream is connected already; any other socket is curl's to connect.
int netclient_os_socket_connected(void *clientp, curl_socket_t s, curlsocktype purpose);

// --- The client -----------------------------------------------------------------------------------

struct netclient_client {
    struct allocator *a;
    uint64_t dial_ms, headers_ms, idle_ms, give_up_ms, first_pause_ms, max_pause_ms;
    netclient_log_fn *log;
    void *log_ctx;
    bool no_retry;
    enum netclient_redirects redirects;
    // The certificates trusted in place of the OS's (PEM, with its terminating zero), when given.
    struct buf roots;
    bool has_roots;
    // The one certificate a server must show (netclient_options' pinned_pem, with its terminating zero), and
    // it as mbedTLS reads it (nullptr when it didn't read), when given.
    struct buf pinned;
    struct netclient_tls_pin *pin;
    bool has_pinned;
    // Pairing (netclient_options' pairing): each transfer takes the certificate shown, and keeps it.
    bool pairing;
    struct buf unix_socket; // NUL-terminated, when has_unix_socket
    bool has_unix_socket;
    // Windows: unix_socket is a named pipe (tailscaled's LocalAPI, ORD-510), each connection the
    // loopback stream platform_local_socket_connect relays it to. curl is pointed at 127.0.0.1
    // (connect_to) so it looks up no name, and takes the stream as already connected.
    bool local_pipe;
    struct curl_slist *connect_to;
    struct netclient_clock *clock;
    uint64_t (*jitter)(void *ctx, uint64_t pause_ms); // none: between half and all of a pause
    void *jitter_ctx;
    // The connections, names and TLS sessions its calls share, under these locks.
    CURLSH *share;
    struct platform_mutex locks[CURL_LOCK_DATA_LAST];
    // Taken around every curl call that can move a pooled connection between transfers or let one
    // go (perform, add, remove, cleanup), never around a wait. In curl 8.23 a connection and the
    // transfer that last used it count their peer (Curl_peer) without a lock: one thread's
    // curl_easy_cleanup unlinks it (Curl_close, url.c:245) while another's reuse of the connection
    // relinks it (url_conn_reuse_adjust, url.c:1934), which the share's CONNECT lock doesn't cover
    // (ORD-224). Calls on one client take turns at curl's work, not at their waits.
    struct platform_mutex curl_lock;
    // Failures the next dials meet instead of connecting: tests' stand-in for Go's Base.
    struct platform_mutex faults_lock;
    struct netclient_error *dial_faults;
    size_t dial_fault_count, dial_fault_cap;
};

void netclient_log(struct netclient_client *c, str line);
// Whether a call through a door whose far end is within (empty: none) may be sent on c: a client's unix_socket must
// be one of its places. Says why not in err.
bool netclient_socket_within(const struct netclient_client *c, str within, struct netclient_error *err);

// Tests: a client on clock with jitter (nullptr: the real ones).
struct netclient_client *netclient_client_timed(const struct netclient_options *o, struct netclient_clock *clock,
                                                uint64_t (*jitter)(void *ctx, uint64_t pause_ms), void *jitter_ctx);
// Tests: the next dial meets fault instead of connecting.
void netclient_push_dial_fault(struct netclient_client *c, const struct netclient_error *fault);
// Tests: the certificates trusted in place of the system's (PEM), or nothing to go back to them.
void netclient_test_roots(str pem);
// The test's certificates (PEM, with its terminating zero) when a test set them.
bool netclient_test_roots_get(str *pem);

// --- URLs (over curl's URL API) ---------------------------------------------------------------------

// The URL's host and port as written, Go's URL.Host: "h", "h:8080", "[::1]:8080".
void netclient_url_authority(struct buf *out, CURLU *u);
// Whether two header names are the same, as Go compares them: without case.
bool netclient_same_name(str a, str b);
// Its host without brackets, lowercased.
void netclient_url_host(struct buf *out, CURLU *u);
// Part of a URL, appended; false when it has none.
bool netclient_url_part(struct buf *out, CURLU *u, CURLUPart part);

// --- One request's retry state, and one attempt -----------------------------------------------------

// The request one attempt sends.
struct netclient_prepared {
    struct buf method;
    CURLU *url;
    struct buf header_text; // the headers' names and values, back to back
    struct {
        size_t name_at, name_len, value_at, value_len;
    } *headers;
    size_t header_count, header_cap;
    bool has_body;
    struct buf body;
    bool ws; // a WebSocket's upgrade (ws.c)
};

void netclient_prepared_init(struct netclient_prepared *p, struct allocator *a);
void netclient_prepared_drop(struct netclient_prepared *p);
void netclient_prepared_copy(struct netclient_prepared *to, const struct netclient_prepared *from);
void netclient_prepared_add(struct netclient_prepared *p, str name, str value);
bool netclient_prepared_has(const struct netclient_prepared *p, str name);
void netclient_prepared_remove(struct netclient_prepared *p, str name);
struct netclient_header netclient_prepared_at(const struct netclient_prepared *p, size_t i);

// One request's retry state, shared by its attempts and its body's resumes (the Rust's Call). The
// response holds it until it is freed.
struct netclient_call {
    struct netclient_client *client;
    struct netclient_prepared req;
    struct buf host; // host[:port], as retry lines name it
    enum netclient_replay replay;
    struct netclient_backoff backoff;
    uint64_t idle_ms;
    struct netclient_cancel *cancel;
};

// Why the caller's cancel ended, once it has.
enum netclient_ended netclient_call_ended(struct netclient_call *call);
// The pause before the next attempt, or false and a give-up in err once give_up_ms passed.
bool netclient_call_next(struct netclient_call *call, uint64_t *pause_ms, struct netclient_error *err);
// Whether the thread waits to try call again, after why (netclient_thread_waits); then the pause, which ends
// with why it was ended, else netclient_ended_not.
bool netclient_call_waits(const struct netclient_call *call, str why);
enum netclient_ended netclient_call_pause(const struct netclient_call *call, uint64_t pause_ms);

// A header block as it came: names and values back to back in text.
struct netclient_heads {
    struct buf text;
    struct {
        size_t name_at, name_len, value_at, value_len;
    } *items;
    size_t len, cap;
};

// One attempt: a curl transfer of its own, its headers once they have come, and its body as it
// arrives. Its connection goes back to the client's pool when its body was read to the end.
struct netclient_transfer {
    struct allocator *a;
    struct netclient_call *call;
    CURL *easy;
    CURLM *multi;
    CURLU *url;
    struct curl_slist *list;
    char errbuf[CURL_ERROR_SIZE];
    // Why a named pipe didn't open (platform's words), for the dial's fault.
    struct error pipe_err;
    bool pipe_failed;
    // What curl delivered: the status, the reason, the headers, and the body not yet read.
    uint16_t status;
    struct buf reason;
    struct netclient_heads heads;
    bool heads_done;
    struct buf pending;
    size_t pending_at;
    // A pairing client's: the certificate (DER) the server showed as its own, as its handshake took it.
    struct buf presented;
    // The request went out on a connection (curl's prerequest callback ran).
    bool sent;
    bool h2;
    bool agent_set;
    bool gzip_asked;
    bool done;
    CURLcode result;
    bool watched; // registered with the cancel and the clock
};

// curl's failure as Go words it (fault.c); in_body is a failure part-way through an answer.
void netclient_transfer_fault(struct netclient_transfer *t, CURLcode code, bool in_body, struct netclient_error *err);
// curl's prerequest callback (tls_threads.c): the request goes out on a connection, so some of it
// may reach the server; Go's User-Agent follows the protocol the connection's ALPN chose.
int netclient_tls_prerequest(void *clientp, char *conn_primary_ip, char *conn_local_ip, int conn_primary_port,
                             int conn_local_port);
// A certificate's refusal in Go's words, from mbedTLS's verify flags (tls_threads.c).
void netclient_tls_verify_words(struct buf *out, long flags, str host);
// A client's pinned certificate as mbedTLS reads it (tls_stream.c): nullptr when pem holds no certificate or one
// that doesn't read. Freed with netclient_tls_pin_free.
struct netclient_tls_pin *netclient_tls_pin_new(str pem);
void netclient_tls_pin_free(struct netclient_tls_pin *p);
// curl's TLS setup callback (CURLOPT_SSL_CTX_FUNCTION) for a client with a pin, userptr the pin: the server's own
// certificate is taken when it is the pinned one byte for byte, and refused otherwise, whatever the roots say.
CURLcode netclient_tls_pin_setup(CURL *curl, void *ssl_ctx, void *userptr);
// curl's TLS setup callback for a pairing client, userptr the transfer: the server's own certificate is taken whatever
// is said of it, and kept in the transfer's presented; the handshake's signature is still checked with its key.
CURLcode netclient_tls_pair_setup(CURL *curl, void *ssl_ctx, void *userptr);
// A certificate's DER as PEM, appended to out (mbedTLS's PEM writer, as the identities' certificates are written);
// false, with nothing appended, for none.
bool netclient_tls_pem(struct buf *out, str der);

// One attempt of req: its answer's headers in *out, or a fault in err. *sent says whether a
// connection was made, after which some of the request may have reached the server.
STATUS enum status netclient_attempt(struct netclient_call *call, const struct netclient_prepared *req,
                                     struct netclient_transfer **out, bool *sent, struct netclient_error *err);
void netclient_transfer_free(struct netclient_transfer *t);
// Runs what curl can do now on t, and notes its end.
void netclient_transfer_step(struct netclient_transfer *t);
// Waits for t's sockets or timers, a wake from its cancel or the clock, or ms (UINT64_MAX: no bound
// of ours).
void netclient_transfer_wait(struct netclient_transfer *t, uint64_t ms);
// One request's retry state, made as a round trip makes it (client.c), and freed.
struct netclient_call *netclient_call_new(struct netclient_client *c, struct netclient_prepared *req, enum netclient_replay replay,
                                          uint64_t idle_ms, struct netclient_cancel *cancel);
// A header's first value.
bool netclient_heads_get(const struct netclient_heads *h, str name, str *value);
// Go's resp.Status: the code and the reason the server gave, or the standard one.
void netclient_status_line(struct buf *out, uint16_t status, str reason);
// The answer's bytes as they arrive: up to cap of them, 0 at its end, or a fault. *deadline is the
// body's idle watch, on the client's clock (0: none): passing it stalls the read.
STATUS enum status netclient_transfer_read(struct netclient_transfer *t, char *buf, size_t cap, size_t *got,
                                           const uint64_t *deadline, struct netclient_error *err);

// The caller's answer from an attempt's (body.c): its body watched, resumable when the server
// answers a plain GET with ranges, gzip's headers gone once it is unpacked. The response takes the
// call and the transfer.
struct netclient_response *netclient_respond(struct netclient_call *call, struct netclient_transfer *t);
// Reads up to limit bytes of an answer straight from its connection, as a retried gateway's error
// page is, so they aren't progress; the connection is kept if that was all of it. Frees t.
void netclient_drain_raw(struct netclient_call *call, struct netclient_transfer *t, size_t limit);
// Whether a Content-Range header starts at offset.
bool netclient_content_range_starts_at(str content_range, uint64_t offset);
// Go's words for zlib's message on a body that doesn't unpack: a bad gzip header, or a deflate
// stream that doesn't decode.
const char *netclient_gzip_words(const char *zlib_msg);
// Frees a call (client.c); nullptr is none.
void netclient_call_free(struct netclient_call *call);

// A gateway's answer that the service behind it is briefly unreachable.
bool netclient_retry_status(uint16_t status);

#endif
