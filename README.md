# netclient

> A library of [ordos](https://forgejo.romaine.life/ix/ix): ordos is its first consumer,
> and what ordos needs decides a change here. Repositories outside ordos use it too, from
> `forgejo.romaine.life/ix/netclient`; what they need comes second.

The HTTP client every home tool uses for calls that leave the machine, built for slow,
lossy links (hotel Wi-Fi: a quarter-second round trip and a third of packets lost, with
the tunnel home still working). A fixed total timeout fails a transfer that was still
moving, and an agent then reads "the network is down"; this client fails only a transfer
that has stopped.

- No total-duration cap. Connecting (dial and TLS) is bounded by `Dial`, the wait for
  response headers by `Headers`, and a body by `Idle`: a body fails only once `Idle`
  passes with no bytes arriving. The wait for the headers begins anew as long as the
  request's own body moves, so a big upload on a slow line isn't cut. What the system still holds of it once
  the last byte is handed over (up to some 4 MB on Linux) has one such wait to get out.
- Transient failures (failing to connect, timeouts, resets, a stalled body, 502/503/504)
  are retried with a doubling, jittered pause up to `MaxPause`, until `GiveUp` passes
  with no progress; the error then names the host and how long it tried.
  A host DNS says doesn't exist fails at once, and a thread may say it won't wait, or be told
  it does (`netclient_thread_waits`).
- Only a request that is safe to send again is retried: GET, HEAD, OPTIONS, TRACE, PUT and
  DELETE, or one marked `Idempotent`. Any request is retried when it failed before a
  connection was made. `NoReplay` limits a request to that case.
- A GET whose body breaks part-way resumes with a Range request when the server offers
  ranges.
- Each retry writes one line, to stderr or the tool's `Log`: `slow link to <host>: <error>,
  retrying (n) in <pause>`.

It was agent-tools' `netclient` package until shared packages got repositories of their own
([AGT-85](https://openproject.home.romaine.life/wp/AGT-85),
[AHT-258](https://openproject.home.romaine.life/wp/AHT-258)).

## Using it

**Go** (`forgejo.romaine.life/ix/netclient`). The Go goes when its last Go importer has
converted ([ATT-52](https://openproject.home.romaine.life/wp/ATT-52)).

```text
require forgejo.romaine.life/ix/netclient v0.1.1
```

```go
import "forgejo.romaine.life/ix/netclient"

resp, err := netclient.Client().Get(url)            // the shared client, retries to stderr
c := netclient.New(netclient.Options{Log: logLine}) // a background tool's own log
```

**C** (`include/netclient.h`, a component of the ix world, ORD-167, ORD-178; it replaced the
Rust crate, which is in this repository's history up to `28d62cf`). A world component builds it
in through ix/builder, beside ix/base and ix/platform:

```c
#include "netclient.h"

struct netclient_response *resp = nullptr;
struct netclient_error err;
if (netclient_get(netclient_shared(), url, &resp, &err) != status_ok) {
    // netclient_error_text(&err): Get "<url>": <reason>, in Go's words
}
struct buf body;
buf_init(&body, alloc_heap());
if (netclient_response_read_all(resp, &body, &err) != status_ok) {
    // netclient_error_text(&err): the body's failure, its bytes so far in body
}
netclient_response_free(resp);
buf_drop(&body);

struct netclient_client *c = netclient_client_new(&(struct netclient_options){.log = log_line, .log_ctx = &log});
```

What a later port relies on:

- **Its prefix is `netclient_`** (`NETCLIENT_` for macros), in the `prefix` file the house
  checker reads. Strings are base's `str`; owned text is base's `struct buf`; a call that can
  fail is `STATUS enum status` with a `struct netclient_error`, whose `netclient_error_text` is
  Go's words for it, `fault` its kind, and `timeout` and `transient` Go's `Timeout()` and
  whether it may pass.
- **The Go and Rust names**, as C: `Options` is `struct netclient_options` (milliseconds, a zero
  takes Go's default; `log` and `log_ctx` take each retry line, none writes it to stderr);
  `Client()` is `netclient_shared()`, kept for the process; `New` is `netclient_client_new`, freed
  with `netclient_client_free` once no call runs on it. A request (`struct netclient_request`)
  carries its method, URL, headers, body, `replay` (`netclient_replay_idempotent` is Go's
  `Idempotent`, `netclient_replay_never` its `NoReplay`), `cancel` (Go's request context) and
  `idle_ms` (its own idle limit). `redirects = netclient_redirects_never` is Go's
  `CheckRedirect` returning `ErrUseLastResponse`. `roots_pem` is the transport's
  `TLSClientConfig.RootCAs`: certificates trusted in place of the OS's, their names still held
  against the host. `pinned_pem` is the one certificate a server must show, byte for byte, and
  nothing else: a device that makes its own and names no host of ours (the Samsung TV's `wss://`),
  taken whatever its name, issuer or dates, the handshake's signature still checked with its key
  (`test/tls_test.c`, against a stand-in with a self-signed certificate). `pairing` is the one exception to "never
  any certificate": whatever certificate the server shows is taken, the handshake's signature still checked, and
  handed back as PEM (`netclient_response_presented`, `netclient_ws_presented`), for a device that lets a client in
  only once a person confirms it on the device itself (the TV's Allow); the caller keeps it at once and pins every
  later connection to it. `unix_socket` is a transport
  whose `DialContext` dials "unix": every request goes to that socket (Docker's API), the URL's host
  only its `Host` header.
- **Cancels** (`struct netclient_cancel`) are Go's contexts: `netclient_cancel_new`,
  `_with_timeout`, `_child`, `_child_with_timeout`, `netclient_cancel_cancel`, and
  `netclient_cancel_ended` for `ctx.Err()`. They are counted: each holder takes a reference and
  lets it go (`netclient_cancel_ref`, `_unref`); a response keeps its own.
- **`struct netclient_backoff`** paces a retry loop of the caller's own (netfs's reads):
  `netclient_backoff_next` and `_progress`, with `netclient_gave_up` and `netclient_retry_line`
  for its words.
- **Calls block the calling thread, and any thread may call.** Each attempt is a curl transfer
  driven on the calling thread by a multi handle of its own, so a cancel wakes its wait; a
  client's curl share keeps connections open between calls to the same host.
- **Outside code**, from the world's list (ix/ix `release/outside.pin`; this repository names
  them in `uses`): libcurl 8.23.0 for HTTP/1.1 and HTTP/2, nghttp2 1.71.0 under it, mbedTLS
  4.1.2 for TLS, and zlib 1.3.2 to unpack a gzip answer. mbedTLS is built with
  `MBEDTLS_THREADING_ALT`: `src/tls_threads.c` hands it ix/platform's mutexes and condition
  variables. Their memory comes from ix/base's allocator (kb c-world-memory-model):
  `src/outside_memory.c` wires curl's (and so nghttp2's under it), mbedTLS's (built with
  `MBEDTLS_PLATFORM_MEMORY`) to base's C library's shape, and ix/zlib-world sets zlib's streams'
  hooks the same way
  (`alloc_c_malloc` and the rest, ix/base#6), so a test build's leak report counts them too; `netclient_outside_start` wires
  them once per process, before the first client. On Windows the trusted roots are the ROOT store's certificates, handed to curl as one
  PEM bundle; on Linux, the first of the distributions' bundles that Go's crypto/x509 looks for.
- **It calls the OS through ix/platform** (kb c-world-platforms; its own OS file moved there on
  2026-12-19): the words an OS error code reads as (`platform_error_words`), whether DNS says no
  such name, the certificates the OS trusts (`platform_trusted_roots`, its PEM's base64 ix/base's),
  and, on Windows, the socket curl connects on (`platform_net_socket`), opened so a refused
  loopback connection fails at once as Go's dialer makes it. `src/os.c` hands them to curl. `src/body.c`, `src/client.c`, `src/transfer.c`, `src/url.c` and `src/ws.c`, which
  read what a server sends, are marked `// house: counter`.

Like Go's `http.Client`, it follows up to 10 redirects (dropping a credential on a move to
another domain and the body's headers when a POST turns into a GET), asks for gzip and unpacks
it, keeps connections open between calls to a host, and fails a refused loopback connection at
once on Windows as Go does. It speaks HTTP/2 where the server picks it by ALPN, as Go's
transport negotiates it on every TLS connection (with Go's HTTP/2 User-Agent,
`Go-http-client/2.0`), and HTTP/1.1 otherwise (NETC-1: the gateway before the home OpenBao
refuses LIST over HTTP/1.1); `test/h2_test.c` checks both against a local TLS server. It reads
no proxy from the environment.

A request given a cancel ends where it is once that ends, from any thread, as a Go request
ends with its context: connecting, waiting for headers, in a retry's or a resume's pause, or
part-way through its body. The call fails with `Get "<url>": context canceled` (or
`context deadline exceeded`, which is a timeout), and a body read with the bare words,
after the bytes already read; nothing ended is retried. A request's own idle limit
(`idle_ms`) keeps a stream that may be quiet for minutes, such as a watch, from
failing at the client's 60 seconds; Go set that on a client of its own
([ATT-106](https://openproject.home.romaine.life/wp/ATT-106)).

**WebSockets** (`netclient_ws_open`, ORD-351), for browser-test's exec into a pod: curl's own
client (`CURLOPT_CONNECT_ONLY` 2, `curl_ws_send` and `curl_ws_recv`) over HTTP/1.1, with the
request's headers (a subprotocol among them) and its cancel. The open succeeds once the server
has answered, upgrade or not: `netclient_ws_status`, `_status_line` and `_header` read the
answer, and a send or receive on a refused upgrade fails with `websocket: bad handshake`.
`netclient_ws_recv` waits up to its milliseconds and hands back whole messages (a message in
several frames comes as one), `netclient_ws_close` for the server's close and `netclient_ws_end` once
the connection has ended without one; curl answers pings
itself. Only `ws` and `wss` URLs open. The answer to a refused upgrade has no body to read:
curl drops it. `netclient_ws_wake`, from any thread, ends the user's wait at once without
ending the WebSocket, so one thread can wait on both the server and its own queue to send
(tuimail's relay, ORD-400); a request's `max_message` caps what a message may grow to before it
fails with `websocket: read limit exceeded`.

**A TLS stream** (`netclient_tls_open`, ORD-392), for protocols that aren't HTTP: tuimail's
IMAP, POP3 and SMTP, and its own HTTP requests over its own connections. mbedTLS's client on a
`platform_stream` the caller dialed (`platform_tcp_dial`), from its start or after a protocol's
STARTTLS: TLS 1.2 or 1.3, the server's certificate and name checked against the OS's roots (the
same as curl's requests use, or a test's) and the caller's own PEM certificates
(`netclient_tls_trust_new`), which are trusted as roots and, presented byte for byte as the
server's own, accepted whatever their name (pinned: Proton Mail Bridge and the like make their
own). The handshake, each read and each write wait no longer than the caller says; a failure says
why (`enum netclient_tls_failure`: timed out, dropped, the socket, the certificate in Go's words,
or TLS otherwise). A read sees the end at the server's close_notify or the connection's close
without one, as some servers close, and what had come before a reset is read first: the stream takes
in what the socket has, not a record's length and then the rest. So nobody waits on the socket
beside it. Nothing sends a close_notify, as the Rust's dropped stream
didn't. `test/tls_test.c` checks it against a local mbedTLS server.

**The server's end** (`netclient_tls_accept`, `src/tls_server.c`), for ix/serve. It is the same stream, read, written and freed as a
client's, once `netclient_tls_let_in` has done the handshake:
- TLS 1.3 only. The server shows its certificate and those that lead to its CA.
- With `anybody` it is an ordinary https server's: no certificate is asked of a client.
- Without it only one client may ask (kb ix-takes-no-anonymous-calls). It must show a certificate signed by the one CA given (no certificate between
  them), in date, for a client's use, with the one name given among its DNS names, exactly. Its
  subject isn't looked at, and nothing is resumed, so each connection shows it again.
- Anything else fails in the handshake, with what the client did in `err` ("it showed no
  certificate").
- A handshake or a read that timed out may be asked again, so a server can wait a little at a time.
- `netclient_tls_identity_new` makes a key and a certificate it signs itself, for a server whose
  clients pin it. `netclient_tls_trust_identity` gives the client's end a certificate to show, and
  `netclient_tls_end` says there is no more to come.

`test/tls_server_test.c` checks who is let in and who isn't; its clients' certificates are
`test/client_certs.h`.

Known differences from Go, left as they are:

- A certificate for another host reads `x509: certificate is not valid for <host>`, where Go
  names the hosts the certificate is for; a refusal mbedTLS has no Go words for reads with its
  flags.
- A malformed URL is worded as curl's URL parser words it.
- On Windows the trusted roots are the ROOT store's certificates alone, where Go's verifier asks
  Windows to build the chain (which may fetch a root Windows doesn't hold yet).
- curl may send a request again on a fresh connection when a kept one turns out to be closed
  before any answer, whatever its method; Go's transport does that only for a request that is
  safe to replay.
- `netclient_close_idle_connections` closes nothing while a call is running on the client: curl
  won't drop a share's connections while one is in use. Go's limit of two idle connections a host
  isn't kept; curl keeps its own pool.
- After a 1xx answer the connection closes and Go says `net/http: HTTP/1.x transport
  connection broken: unexpected EOF` where the C says `EOF`; a malformed status line and a
  malformed chunk are worded as curl words them.

## Testing

```sh
go test ./...
genesis part ix/netclient:<branch>   # from a pushed branch
```

The tests run against local test servers (`test/server.h`, and `test/h2_test.c`'s TLS server
with a self-signed certificate made for it) and a fake clock, so they need no network.

Header values holding bytes outside ASCII go as they are; control characters, refused before
connecting with Go's `net/http: invalid header field value for "<Name>"`; spaces and tabs at
a value's ends, trimmed as Go trims them; and POST, PUT and GET through chains of 301, 302,
303, 307 and 308, where once a hop drops the body its Content-Type and Content-Language never
come back.

## Shipping

The Go: the `release-module` topic in
[pipeline-templates](https://forgejo.romaine.life/romaine-life/pipeline-templates)' `fleet.json`
tags each merge that changes the code, and every fleet repository whose `go.mod` requires it
gets a take-up. Forgejo pushes it to its public GitHub copy, which `proxy.golang.org` serves
to builds outside CI. The C is built into ix.exe by the world (kb c-world-birth-playbook), not
taken by tag.
