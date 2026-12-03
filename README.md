# netclient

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
require forgejo.romaine.life/romaine-life/netclient v0.1.1
```

```go
import "forgejo.romaine.life/romaine-life/netclient"

resp, err := netclient.Client().Get(url)            // the shared client, retries to stderr
c := netclient.New(netclient.Options{Log: logLine}) // a background tool's own log
```

**Rust** (`netclient`, by git tag): a Go module and a Rust crate (`rust/`) with the same
behavior, taken as [logline](https://forgejo.romaine.life/romaine-life/logline) is. The Go
goes when its last Go importer has converted
([ATT-52](https://openproject.home.romaine.life/wp/ATT-52)).

```toml
netclient = { git = "https://forgejo.romaine.life/romaine-life/netclient", tag = "v0.1.2" }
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
| `*url.Error`, `netDetail(err)`, `Timeout()` | `Error` (same text), `Error::detail()`, `Error::is_timeout()` |
| `*StallError`, `*GaveUpError` | `StallError`, `GaveUpError` (`Error::gave_up()`, `body_fault(&io_err)`) |
| `Backoff{...}.Next()`, `Progress()` | `Backoff { .. }.next_pause()`, `progress()` |
| `RetryLine` | `retry_line` |

Calls block the calling thread; the network work runs on the crate's own two threads, so a
call is safe from inside an async runtime. Like Go's `http.Client`, it follows up to 10
redirects (dropping a credential on a move to another domain and the body's headers when a
POST turns into a GET), asks for gzip and unpacks it, keeps connections open between calls
to a host, races IPv6 against IPv4 as Go's dialer does, and fails a refused loopback
connection at once on Windows as Go does. It verifies certificates with what Windows trusts,
as Go's verifier did there. It speaks HTTP/1.1 only, and reads no proxy from the environment.

Measured against the Go on 64 scripted exchanges (stalls, resets, truncations, Range
resumes, slow headers, gateway errors, redirects, gzip, refused and unresolvable hosts): the
101 requests the server received are identical, and the answers, errors and retry lines
differ only in two error texts for a malformed answer (a bad status line, a bad `Location`).
Over real HTTPS (Forgejo, OpenBao, OpenProject, badssl.com) the answers match; a certificate
for another host reads `certificate is not valid for <host>`, where Go names the hosts the
certificate is for.

## Testing

`go test ./...` and `cargo test`. The tests run against local test servers and a fake clock,
so they need no network.

## Shipping

A library: the `release-module` topic in
[pipeline-templates](https://forgejo.romaine.life/romaine-life/pipeline-templates)' `fleet.json`
tags each merge that changes the code, and every fleet repository whose `go.mod` requires it
gets a take-up. Forgejo pushes it to its public GitHub copy, which `proxy.golang.org` serves
to builds outside CI.
