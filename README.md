# netclient

> A library of [ordos](https://forgejo.romaine.life/ordos/ordos): ordos is its first consumer,
> and what ordos needs decides a change here. Repositories outside ordos use it too, from
> `forgejo.romaine.life/ordos/netclient`; what they need comes second.

The HTTP client every home tool uses for calls that leave the machine, built for slow,
lossy links (hotel Wi-Fi: a quarter-second round trip and a third of packets lost, with
the tunnel home still working). A fixed total timeout fails a transfer that was still
moving, and an agent then reads "the network is down"; this client fails only a transfer
that has stopped.

- No total-duration cap. Connecting (dial and TLS) is bounded by `Dial`, the wait for
  response headers by `Headers`, and a body by `Idle`: a body fails only once `Idle`
  passes with no bytes arriving.
- Transient failures (failing to connect, timeouts, resets, a stalled body, 502/503/504)
  are retried with a doubling, jittered pause up to `MaxPause`, until `GiveUp` passes
  with no progress; the error then names the host and how long it tried.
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

```text
require forgejo.romaine.life/ordos/netclient v0.1.1
```

```go
import "forgejo.romaine.life/ordos/netclient"

resp, err := netclient.Client().Get(url)            // the shared client, retries to stderr
c := netclient.New(netclient.Options{Log: logLine}) // a background tool's own log
```

**Rust** (`netclient`, by git tag): a Go module and a Rust crate (`rust/`) with the same
behavior, taken as [logline](https://forgejo.romaine.life/ordos/logline) is. The Go
goes when its last Go importer has converted
([ATT-52](https://openproject.home.romaine.life/wp/ATT-52)).

```toml
netclient = { git = "https://forgejo.romaine.life/ordos/netclient", tag = "v0.1.2" }
```

```rust
let resp = netclient::client().get(url)?; // the shared client, retries to stderr
let c = netclient::Client::new(netclient::Options { log: Some(log_line), ..Default::default() });
let resp = c.send(netclient::Request::post(url, "application/json", body).idempotent())?;
```

| Go | Rust |
| --- | --- |
| `Client()`, `New(Options)` | `client()`, `Client::new(Options)` |
| `Options{Dial, Headers, Idle, GiveUp, FirstPause, MaxPause, Log, NoRetry}` | the same fields in snake case; `log` is `Option<Arc<dyn Fn(&str)>>` |
| `CheckRedirect = noRedirect` | `Options { redirects: Redirects::Never, .. }` |
| `Idempotent(req)`, `NoReplay(req)` | `Request::idempotent()`, `Request::no_replay()` |
| `http.NewRequestWithContext(ctx, ...)` | `Request::cancel_on(&cancel)` |
| `context.WithCancel`, `WithTimeout` (of a parent), `cancel()`, `ctx.Err()` | `Cancel::new()`, `Cancel::with_timeout(d)` (`parent.child_with_timeout(d)`, `parent.child()`), `cancel()`, `ended()` (`Ended::Canceled`, `Ended::DeadlineExceeded`); `sleep(d)` is a select on `ctx.Done()` and `time.After(d)` |
| a client of its own for one stream's `Idle` | `Request::idle(d)`: that request's body idle limit |
| `*url.Error`, `netDetail(err)`, `Timeout()` | `Error` (same text), `Error::detail()`, `Error::is_timeout()` |
| `*StallError`, `*GaveUpError` | `StallError`, `GaveUpError` (`Error::gave_up()`, `body_fault(&io_err)`); a retry loop of its own over `Backoff` makes one with `GaveUpError::new(host, tried, last).with_source(err)`, as Go code builds `&GaveUpError{Host, Tried, Err}` |
| `Backoff{...}.Next()`, `Progress()` | `Backoff { .. }.next_pause()`, `progress()` |
| `RetryLine` | `retry_line` |

Calls block the calling thread; the network work runs on the crate's own two threads, so a
call is safe from inside an async runtime. Like Go's `http.Client`, it follows up to 10
redirects (dropping a credential on a move to another domain and the body's headers when a
POST turns into a GET), asks for gzip and unpacks it, keeps connections open between calls
to a host, races IPv6 against IPv4 as Go's dialer does, and fails a refused loopback
connection at once on Windows as Go does. It verifies certificates with what Windows trusts,
as Go's verifier did there. It speaks HTTP/2 where the server picks it by ALPN, as Go's transport negotiates it on every TLS
connection (with Go's HTTP/2 User-Agent, `Go-http-client/2.0`), and HTTP/1.1 otherwise (NETC-1:
the gateway before the home OpenBao refuses LIST over HTTP/1.1). `src/tests_h2.rs` checks both
against a local TLS server. It reads no proxy from the environment.

A request given a `Cancel` ends where it is once that ends, from any thread, as a Go request
ends with its context: connecting, waiting for headers, in a retry's or a resume's pause, or
part-way through its body. The call fails with `Get "<url>": context canceled` (or
`context deadline exceeded`, which is a timeout), and a body read with the bare words,
after the bytes already read; nothing ended is retried. A request's own idle limit
(`Request::idle`) keeps a stream that may be quiet for minutes, such as a watch, from
failing at the client's 60 seconds; Go set that on a client of its own
([ATT-106](https://openproject.home.romaine.life/wp/ATT-106)).

Measured against the Go on 64 scripted exchanges (stalls, resets, truncations, Range
resumes, slow headers, gateway errors, redirects, gzip, refused and unresolvable hosts): the
101 requests the server received are identical, and the answers, errors and retry lines
differ only in two error texts for a malformed answer (a bad status line, a bad `Location`).
Over real HTTPS (Forgejo, OpenBao, OpenProject, badssl.com) the answers match; a certificate
for another host reads `certificate is not valid for <host>`, where Go names the hosts the
certificate is for.

Cancelling and the per-request idle limit were measured against the Go side by side on 84
scripted exchanges (a cancel, a deadline and a parent's cancel before sending, during a TLS
handshake never answered, waiting for headers, part-way through a body with a length,
chunked and gzip, a body still moving, in a retry's pause after a 503 and after a dropped
connection, in a resume's pause, waiting for a resume's headers, part-way through a resumed
body; GET and POST; idle limits stalling, resuming, and outlasted by a quiet body): every
error, timeout flag, status, body, body error, retry line and request the server saw is
identical, five runs in a row.

## Testing

`go test ./...` and `cargo test`. The tests run against local test servers and a fake clock,
so they need no network.

The side-by-side comparison of cancelling is kept in the repository and runs only when
`CMP_DIR` names an empty folder: the Go writes the exchanges and its answers there, then the
Rust runs the same exchanges and prints every difference.

```text
CMP_DIR=<folder> go test -run TestCompareCancel .
CMP_DIR=<folder> cargo test compare_cancel -- --nocapture
```

The headers a request sends and how they carry through redirects are compared the same way,
against a raw scripted server that keeps each request's whole head:

```text
CMP_DIR=<folder> go test -run TestCompareHeaders .
CMP_DIR=<folder> cargo test compare_headers -- --nocapture
```

On 2026-12-03 (Go 1.26.4): 50 cases, every request and answer Go's. They cover header values
holding bytes outside ASCII, which go as they are; control characters, refused before
connecting with Go's `net/http: invalid header field value for "<Name>"`; spaces and tabs at
a value's ends, trimmed as Go trims them; and POST, PUT and GET through chains of 301, 302,
303, 307 and 308, where once a hop drops the body its Content-Type and Content-Language never
come back.

Known differences, wording only, left as they are (hub decision, ATT-52): after a 1xx answer
the connection closes and Go says `net/http: HTTP/1.x transport connection broken:
unexpected EOF` where the crate says `EOF`; a malformed status line and a malformed chunk are
worded as hyper words them, and a URL with no scheme as the url crate does.

## Shipping

A library: the `release-module` topic in
[pipeline-templates](https://forgejo.romaine.life/romaine-life/pipeline-templates)' `fleet.json`
tags each merge that changes the code, and every fleet repository whose `go.mod` requires it
gets a take-up. Forgejo pushes it to its public GitHub copy, which `proxy.golang.org` serves
to builds outside CI.
