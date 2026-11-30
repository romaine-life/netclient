// Package netclient is the HTTP client every home tool uses for calls that leave the
// machine. It is built for slow, lossy links (hotel Wi-Fi: a quarter-second round trip
// and a third of packets lost, the tunnel home still working), where a fixed total
// timeout fails a transfer that was still moving and an agent reads "the network is
// down".
//
//   - No total-duration cap. Connecting (dial and TLS) is bounded by Dial, the wait for
//     response headers by Headers, and a body by Idle: a body fails only after Idle
//     passes with no bytes arriving, so a slow transfer that keeps moving never fails.
//   - Transient failures are retried with a doubling, jittered pause up to MaxPause:
//     failures to connect, timeouts, resets, a stalled body, and 502/503/504. It gives
//     up once GiveUp has passed without progress, naming the host and how long it tried.
//   - A request is retried only when sending it again is safe: GET, HEAD, OPTIONS,
//     TRACE, PUT and DELETE, or a request marked with Idempotent. Any request, a POST
//     included, is retried when it failed before a connection was made, since nothing
//     of it was sent. A request marked with NoReplay is retried only then. A request
//     whose body can't be replayed (no GetBody) is never retried.
//   - A GET whose body breaks part-way resumes with a Range request when the server
//     answers with ranges (Accept-Ranges: bytes), instead of starting again.
//   - Each retry writes one line, to stderr or the Log a background tool gives it:
//     "slow link to <host>: <error>, retrying (n) in <pause>", so a reader sees slow,
//     not down.
package netclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Options tunes a client; a zero field takes its default.
type Options struct {
	Dial       time.Duration // connecting, TLS included; 30s
	Headers    time.Duration // waiting for the response's headers once sent; 60s
	Idle       time.Duration // a body with no bytes arriving; 60s
	GiveUp     time.Duration // retrying without progress; 10m
	FirstPause time.Duration // the first retry's pause; 1s
	MaxPause   time.Duration // the most a pause doubles to; 30s
	// Log takes each retry's line; nil writes it to stderr.
	Log func(line string)
	// Base makes each attempt; nil is an http.Transport with Dial and Headers.
	Base http.RoundTripper
	// NoRetry makes one attempt, still bounded by Dial, Headers and Idle: for tests
	// of what a caller does with a failure.
	NoRetry bool

	clock  clock
	jitter func(time.Duration) time.Duration
}

// Defaults.
const (
	DefaultDial       = 30 * time.Second
	DefaultHeaders    = 60 * time.Second
	DefaultIdle       = 60 * time.Second
	DefaultGiveUp     = 10 * time.Minute
	DefaultFirstPause = time.Second
	DefaultMaxPause   = 30 * time.Second
)

var (
	shared     *http.Client
	sharedOnce sync.Once
)

// Client is the shared client, logging retries to stderr. Its connections are pooled
// across a process's calls.
func Client() *http.Client {
	sharedOnce.Do(func() { shared = New(Options{}) })
	return shared
}

// New is a client with o's bounds. It has no Timeout: its transport bounds each phase.
func New(o Options) *http.Client { return &http.Client{Transport: NewTransport(o)} }

// NewTransport is the round tripper New uses, for callers that keep their own client.
func NewTransport(o Options) *Transport {
	o.Dial = or(o.Dial, DefaultDial)
	o.Headers = or(o.Headers, DefaultHeaders)
	o.Idle = or(o.Idle, DefaultIdle)
	o.GiveUp = or(o.GiveUp, DefaultGiveUp)
	o.FirstPause = or(o.FirstPause, DefaultFirstPause)
	o.MaxPause = or(o.MaxPause, DefaultMaxPause)
	if o.Log == nil {
		o.Log = func(line string) { fmt.Fprintln(os.Stderr, line) }
	}
	if o.Base == nil {
		base := http.DefaultTransport.(*http.Transport).Clone()
		base.DialContext = (&net.Dialer{Timeout: o.Dial, KeepAlive: 30 * time.Second}).DialContext
		base.TLSHandshakeTimeout = o.Dial
		base.ResponseHeaderTimeout = o.Headers
		o.Base = base
	}
	if o.clock == nil {
		o.clock = realClock{}
	}
	if o.jitter == nil {
		o.jitter = spread
	}
	return &Transport{o: o}
}

func or(d, otherwise time.Duration) time.Duration {
	if d > 0 {
		return d
	}
	return otherwise
}

type marker int

const (
	markIdempotent marker = iota + 1
	markNoReplay
)

type markKey struct{}

// Idempotent marks req as safe to send again after it may have been delivered, for a
// POST whose receiver drops a repeat (a message with an ID or revision it has seen).
// Its body must be replayable: http.NewRequest sets GetBody for a bytes.Reader,
// bytes.Buffer or strings.Reader.
func Idempotent(req *http.Request) *http.Request {
	return req.WithContext(context.WithValue(req.Context(), markKey{}, markIdempotent))
}

// NoReplay marks req as unsafe to send twice although its method says otherwise (a PUT
// carrying the version it replaces): it is retried only when nothing of it was sent.
func NoReplay(req *http.Request) *http.Request {
	return req.WithContext(context.WithValue(req.Context(), markKey{}, markNoReplay))
}

func replayable(req *http.Request) bool {
	switch req.Context().Value(markKey{}) {
	case markIdempotent:
		return true
	case markNoReplay:
		return false
	}
	switch req.Method {
	case "", http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace, http.MethodPut, http.MethodDelete:
		return true
	}
	return false
}

// hasBody says whether req carries a body, which a retry must rebuild with GetBody.
func hasBody(req *http.Request) bool { return req.Body != nil && req.Body != http.NoBody }

// Transport retries and bounds requests over Base; see the package comment.
type Transport struct{ o Options }

// StallError is a body that received nothing for Idle.
type StallError struct {
	Host string
	Idle time.Duration
}

func (e *StallError) Error() string {
	return fmt.Sprintf("no data from %s for %s", e.Host, e.Idle)
}

// GaveUpError is a request that kept failing for GiveUp.
type GaveUpError struct {
	Host  string
	Tried time.Duration
	Err   error
}

func (e *GaveUpError) Error() string {
	return fmt.Sprintf("gave up on %s after %s of retrying a slow or failing link: %v", e.Host, round(e.Tried), e.Err)
}
func (e *GaveUpError) Unwrap() error { return e.Err }

// Backoff paces the retries of one operation: a jittered pause that doubles from
// FirstPause up to MaxPause, given up once GiveUp has passed without progress. The
// transport paces each request with one, and netfs each read of a file share.
type Backoff struct {
	GiveUp, FirstPause, MaxPause time.Duration                     // a zero field takes its default
	Now                          func() time.Time                  // nil is time.Now
	Jitter                       func(time.Duration) time.Duration // nil is between half and all of the pause

	attempt int
	pause   time.Duration
	failing time.Time // since when it has failed without progress; zero while it works
}

// Next counts a failure and returns the pause before the next attempt and that
// attempt's number, or ok false and how long it tried once GiveUp has passed without
// progress.
func (b *Backoff) Next() (pause time.Duration, attempt int, tried time.Duration, ok bool) {
	giveUp, maxPause := or(b.GiveUp, DefaultGiveUp), or(b.MaxPause, DefaultMaxPause)
	now := time.Now()
	if b.Now != nil {
		now = b.Now()
	}
	if b.failing.IsZero() {
		b.failing = now
	}
	tried = now.Sub(b.failing)
	left := giveUp - tried
	if left <= 0 {
		return 0, b.attempt, tried, false
	}
	if b.pause == 0 {
		b.pause = or(b.FirstPause, DefaultFirstPause)
	}
	jitter := b.Jitter
	if jitter == nil {
		jitter = spread
	}
	b.attempt++
	pause = min(jitter(b.pause), left)
	b.pause = min(b.pause*2, maxPause)
	return pause, b.attempt, tried, true
}

// Progress says the operation is moving again, so a later failure starts a fresh count.
func (b *Backoff) Progress() {
	b.failing = time.Time{}
	b.pause = 0
}

// spread is between half and all of a pause, so clients that failed together spread out.
func spread(d time.Duration) time.Duration { return d/2 + rand.N(d/2+1) }

// RetryLine is the line a retry writes: "slow link to <host>: <error>, retrying (n) in
// <pause>", so a reader sees slow, not down.
func RetryLine(host, why string, attempt int, pause time.Duration) string {
	return fmt.Sprintf("slow link to %s: %s, retrying (%d) in %s", host, why, attempt, round(pause))
}

// call is one request's retry state, shared by its attempts and its body's resumes.
type call struct {
	t    *Transport
	req  *http.Request
	host string
	b    Backoff
}

// RoundTrip sends req, retrying what is safe to retry.
func (t *Transport) RoundTrip(req *http.Request) (*http.Response, error) {
	c := &call{t: t, req: req, host: req.URL.Host, b: Backoff{GiveUp: t.o.GiveUp, FirstPause: t.o.FirstPause, MaxPause: t.o.MaxPause, Now: t.o.clock.Now, Jitter: t.o.jitter}}
	for {
		resp, err, sent := c.once(req)
		if err == nil && !retryStatus(resp.StatusCode) {
			c.b.failing = time.Time{}
			return resp, nil
		}
		if t.o.NoRetry || req.Context().Err() != nil || !c.allowed(sent, err) {
			return resp, err
		}
		var why string
		if err != nil {
			why = shortError(err)
		} else {
			why = resp.Status
		}
		pause, gaveUp := c.next()
		if gaveUp != nil {
			if err == nil {
				// A status is the server's answer: the caller reads it as it would have.
				t.o.Log(fmt.Sprintf("slow link to %s: %s, giving up after %s", c.host, why, round(gaveUp.Tried)))
				return resp, nil
			}
			gaveUp.Err = err
			return nil, gaveUp
		}
		if resp != nil {
			// Drained past the watch, so a gateway's error page doesn't count as progress.
			io.Copy(io.Discard, io.LimitReader(resp.Body.(*body).rc, 64<<10))
			resp.Body.Close()
		}
		t.o.Log(RetryLine(c.host, why, c.b.attempt, pause))
		if err := t.o.clock.Sleep(req.Context(), pause); err != nil {
			return nil, err
		}
	}
}

// allowed says whether a failure may be retried: transient, and safe to send again.
func (c *call) allowed(sent bool, err error) bool {
	if hasBody(c.req) && c.req.GetBody == nil {
		return false
	}
	if err != nil && !transient(err) {
		return false
	}
	return !sent || replayable(c.req)
}

// next counts a failure and returns the pause before the next attempt, or the give-up
// once GiveUp has passed without progress.
func (c *call) next() (time.Duration, *GaveUpError) {
	pause, _, tried, ok := c.b.Next()
	if !ok {
		return 0, &GaveUpError{Host: c.host, Tried: tried}
	}
	return pause, nil
}

// once makes one attempt of r (req, or a resume of it). sent says whether a connection
// was made, after which some of the request may have reached the server.
func (c *call) once(r *http.Request) (*http.Response, error, bool) {
	ctx, cancel := context.WithCancel(r.Context())
	var mu sync.Mutex
	connected := false
	trace := &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { mu.Lock(); connected = true; mu.Unlock() }}
	attempt := r.Clone(httptrace.WithClientTrace(ctx, trace))
	if hasBody(r) && (c.b.attempt > 0 || r != c.req) {
		body, err := r.GetBody()
		if err != nil {
			cancel()
			return nil, err, false
		}
		attempt.Body = body
	}
	resp, err := c.t.o.Base.RoundTrip(attempt)
	mu.Lock()
	sent := connected
	mu.Unlock()
	if err != nil {
		cancel()
		return nil, err, sent
	}
	resp.Body = c.watch(resp, cancel)
	return resp, nil, sent
}

// retryStatus is a gateway's answer that the service behind it is briefly unreachable
// (agent-tools' forgejo client reads these as unreachable too).
func retryStatus(code int) bool {
	return code == http.StatusBadGateway || code == http.StatusServiceUnavailable || code == http.StatusGatewayTimeout
}

// transient says whether err is a network failure that may pass.
func transient(err error) bool {
	var stall *StallError
	var dns *net.DNSError
	var netErr net.Error
	var op *net.OpError
	switch {
	case errors.As(err, &stall), errors.As(err, &dns):
		return true
	case errors.Is(err, context.Canceled):
		// The caller's own cancel is checked before this; a cancel here is the stall timer's.
		return true
	case errors.As(err, &netErr) && netErr.Timeout():
		return true
	case errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF):
		return true
	case errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.ECONNABORTED), errors.Is(err, syscall.ECONNREFUSED),
		errors.Is(err, syscall.ENETUNREACH), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.EPIPE):
		return true
	case errors.As(err, &op):
		return true
	}
	// Windows' socket errors that carry no errno net knows: WSAECONNRESET and the like
	// arrive inside an OpError, handled above; what's left is read by its text.
	text := err.Error()
	for _, s := range []string{"connection reset", "forcibly closed", "broken pipe", "TLS handshake timeout", "server closed idle connection", "use of closed network connection"} {
		if strings.Contains(text, s) {
			return true
		}
	}
	return false
}

// shortError is err without the method and URL net/http wraps it in, on one line.
func shortError(err error) string {
	var u *url.Error
	if errors.As(err, &u) {
		err = u.Err
	}
	s := strings.Join(strings.Fields(err.Error()), " ")
	if len(s) > 160 {
		s = s[:157] + "..."
	}
	return s
}

func round(d time.Duration) time.Duration {
	if d >= 10*time.Second {
		return d.Round(time.Second)
	}
	return d.Round(100 * time.Millisecond)
}

// body is a response body bounded by Idle and resumed with a Range request when it
// breaks, if the server allows.
type body struct {
	c       *call
	timer   timer
	mu      sync.Mutex
	rc      io.ReadCloser
	cancel  context.CancelFunc
	stalled bool
	pending error // a failure behind bytes already returned

	n                 int64  // bytes delivered
	resumable         bool   // the server answered with ranges, to a plain GET
	validator, etag   string // If-Range's value; the ETag, if strong
	partialBase, size int64  // a 206's start, and the whole size when known
}

func (c *call) watch(resp *http.Response, cancel context.CancelFunc) io.ReadCloser {
	b := &body{c: c, rc: resp.Body, cancel: cancel, size: -1}
	r := c.req
	if r.Method == http.MethodGet && r.Header.Get("Range") == "" && resp.StatusCode == http.StatusOK && !resp.Uncompressed &&
		strings.EqualFold(strings.TrimSpace(resp.Header.Get("Accept-Ranges")), "bytes") {
		b.resumable = true
		b.size = resp.ContentLength
		if etag := resp.Header.Get("ETag"); etag != "" && !strings.HasPrefix(etag, "W/") {
			b.etag, b.validator = etag, etag
		} else if lm := resp.Header.Get("Last-Modified"); lm != "" {
			b.validator = lm
		}
	}
	b.timer = c.t.o.clock.AfterFunc(c.t.o.Idle, b.stall)
	return b
}

func (b *body) stall() {
	b.mu.Lock()
	b.stalled = true
	cancel := b.cancel
	b.mu.Unlock()
	cancel()
}

func (b *body) Read(p []byte) (int, error) {
	for {
		if b.pending != nil {
			err := b.pending
			b.pending = nil
			if !b.resume(err) {
				return 0, b.failure(err)
			}
			continue
		}
		b.mu.Lock()
		rc := b.rc
		b.mu.Unlock()
		n, err := rc.Read(p)
		if n > 0 {
			b.timer.Reset(b.c.t.o.Idle)
			b.n += int64(n)
			b.c.b.Progress()
		}
		if err == nil || err == io.EOF {
			if err == io.EOF {
				b.timer.Stop()
			}
			return n, err
		}
		err = b.failure(err)
		if n > 0 {
			b.pending = err
			return n, nil
		}
		b.pending = err
	}
}

// failure names a stall as one rather than as the cancel that ended it.
func (b *body) failure(err error) error {
	var stall *StallError
	var gaveUp *GaveUpError
	if errors.As(err, &stall) || errors.As(err, &gaveUp) {
		return err
	}
	b.mu.Lock()
	stalled := b.stalled
	b.mu.Unlock()
	if stalled {
		return &StallError{Host: b.c.host, Idle: b.c.t.o.Idle}
	}
	return err
}

// resume asks for the rest of the body after a failure, retrying as RoundTrip does;
// it reports whether the body continues.
func (b *body) resume(err error) bool {
	c := b.c
	if !b.resumable || c.t.o.NoRetry || c.req.Context().Err() != nil || !transient(err) {
		return false
	}
	for {
		pause, gaveUp := c.next()
		if gaveUp != nil {
			gaveUp.Err = err
			b.pending = gaveUp
			return false
		}
		c.t.o.Log(fmt.Sprintf("slow link to %s: %s, resuming at byte %d (%d) in %s", c.host, shortError(err), b.n, c.b.attempt, round(pause)))
		if c.t.o.clock.Sleep(c.req.Context(), pause) != nil {
			return false
		}
		r := c.req.Clone(c.req.Context())
		r.Header.Set("Range", "bytes="+strconv.FormatInt(b.n, 10)+"-")
		if b.validator != "" {
			r.Header.Set("If-Range", b.validator)
		}
		resp, rerr, _ := c.once(r)
		if rerr != nil {
			if c.req.Context().Err() != nil || !transient(rerr) {
				return false
			}
			err = rerr
			continue
		}
		next := resp.Body.(*body)
		switch {
		case resp.StatusCode == http.StatusPartialContent && startsAt(resp.Header.Get("Content-Range"), b.n):
		case resp.StatusCode == http.StatusOK && b.etag != "" && resp.Header.Get("ETag") == b.etag:
			// The same file again from the start: skip what was already delivered.
			if _, serr := io.CopyN(io.Discard, next.rc, b.n); serr != nil {
				next.Close()
				err = serr
				continue
			}
		default:
			if retryStatus(resp.StatusCode) {
				next.Close()
				err = errors.New(resp.Status)
				continue
			}
			next.Close()
			return false
		}
		// Carry on from the new response's stream, under this body's timer.
		next.timer.Stop()
		b.mu.Lock()
		old := b.rc
		b.rc, b.cancel, b.stalled = next.rc, next.cancel, false
		b.mu.Unlock()
		old.Close()
		b.timer.Reset(c.t.o.Idle)
		return true
	}
}

// startsAt says whether a Content-Range header starts at offset.
func startsAt(contentRange string, offset int64) bool {
	rest, ok := strings.CutPrefix(contentRange, "bytes ")
	if !ok {
		return false
	}
	start, _, _ := strings.Cut(rest, "-")
	n, err := strconv.ParseInt(start, 10, 64)
	return err == nil && n == offset
}

func (b *body) Close() error {
	b.timer.Stop()
	b.mu.Lock()
	rc, cancel := b.rc, b.cancel
	b.mu.Unlock()
	err := rc.Close()
	cancel()
	return err
}

// clock is time, which tests replace.
type clock interface {
	Now() time.Time
	AfterFunc(d time.Duration, f func()) timer
	Sleep(ctx context.Context, d time.Duration) error
}

type timer interface {
	Reset(d time.Duration) bool
	Stop() bool
}

type realClock struct{}

func (realClock) Now() time.Time                            { return time.Now() }
func (realClock) AfterFunc(d time.Duration, f func()) timer { return time.AfterFunc(d, f) }
func (realClock) Sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// CloseIdleConnections closes Base's idle connections, as http.Client asks.
func (t *Transport) CloseIdleConnections() {
	if c, ok := t.o.Base.(interface{ CloseIdleConnections() }); ok {
		c.CloseIdleConnections()
	}
}
