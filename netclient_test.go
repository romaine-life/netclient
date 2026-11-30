package netclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeClock is time the test moves: timers fire only on Advance, and Sleep moves time
// on at once, so no test waits on real seconds.
type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
	slept  []time.Duration
}

type fakeTimer struct {
	c    *fakeClock
	at   time.Time
	f    func()
	live bool
}

func newClock() *fakeClock { return &fakeClock{now: time.Unix(1_000_000, 0)} }

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *fakeClock) AfterFunc(d time.Duration, f func()) timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{c: c, at: c.now.Add(d), f: f, live: true}
	c.timers = append(c.timers, t)
	return t
}
func (c *fakeClock) Sleep(ctx context.Context, d time.Duration) error {
	c.mu.Lock()
	c.slept = append(c.slept, d)
	c.mu.Unlock()
	c.Advance(d)
	return ctx.Err()
}

// Advance moves time on by d and runs the timers that came due.
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	var due []func()
	for _, t := range c.timers {
		if t.live && !t.at.After(c.now) {
			t.live = false
			due = append(due, t.f)
		}
	}
	c.mu.Unlock()
	for _, f := range due {
		f()
	}
}

func (t *fakeTimer) Reset(d time.Duration) bool {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	was := t.live
	t.at, t.live = t.c.now.Add(d), true
	return was
}
func (t *fakeTimer) Stop() bool {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	was := t.live
	t.live = false
	return was
}

const idle = time.Minute

type logged struct {
	mu    sync.Mutex
	lines []string
}

func (l *logged) add(s string) { l.mu.Lock(); l.lines = append(l.lines, s); l.mu.Unlock() }
func (l *logged) all() string  { l.mu.Lock(); defer l.mu.Unlock(); return strings.Join(l.lines, "\n") }

func testClient(clock *fakeClock, log *logged, base http.RoundTripper) *http.Client {
	return New(Options{Idle: idle, clock: clock, Log: log.add, Base: base, jitter: func(d time.Duration) time.Duration { return d }})
}

func flush(w http.ResponseWriter) { w.(http.Flusher).Flush() }

// A body that stops arriving fails once Idle passes with nothing, naming the host.
func TestStalledBodyFailsAfterIdle(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("0123456789"))
		flush(w)
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(release)
	clock, log := newClock(), &logged{}
	resp, err := testClient(clock, log, nil).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	first := make([]byte, 10)
	if _, err := io.ReadFull(resp.Body, first); err != nil {
		t.Fatal(err)
	}
	clock.Advance(idle - time.Second)
	clock.Advance(time.Second)
	_, err = resp.Body.Read(make([]byte, 10))
	var stall *StallError
	if !errors.As(err, &stall) || !strings.Contains(err.Error(), srv.Listener.Addr().String()) {
		t.Fatalf("want a stall naming the host, got %v", err)
	}
}

// A body that keeps moving succeeds however long it takes in all.
func TestSlowMovingBodySucceeds(t *testing.T) {
	next := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		flush(w) // headers now; the body comes as the test asks
		for range 5 {
			<-next
			w.Write([]byte("chunk"))
			flush(w)
		}
	}))
	defer srv.Close()
	clock, log := newClock(), &logged{}
	resp, err := testClient(clock, log, nil).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var got bytes.Buffer
	for range 5 {
		next <- struct{}{}
		chunk := make([]byte, 5)
		if _, err := io.ReadFull(resp.Body, chunk); err != nil {
			t.Fatal(err)
		}
		got.Write(chunk)
		clock.Advance(idle - time.Second) // five of these are far past Idle in all
	}
	rest, err := io.ReadAll(resp.Body)
	if err != nil || len(rest) != 0 || got.String() != strings.Repeat("chunk", 5) {
		t.Fatalf("%q %q %v", got.String(), rest, err)
	}
}

// A gateway's 503 is retried, with a line that says the link is slow.
func TestRetries503(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			http.Error(w, "busy", http.StatusServiceUnavailable)
			return
		}
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	clock, log := newClock(), &logged{}
	resp, err := testClient(clock, log, nil).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	want := "slow link to " + srv.Listener.Addr().String() + ": 503 Service Unavailable, retrying (1) in 1s"
	if resp.StatusCode != 200 || string(b) != "ok" || hits.Load() != 2 || log.all() != want {
		t.Fatalf("status %d %q hits %d log %q", resp.StatusCode, b, hits.Load(), log.all())
	}
}

// A POST that reached the server is never sent again, even when its answer is lost.
func TestPostNotResentOnceSent(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.ReadAll(r.Body)
		panic(http.ErrAbortHandler) // the connection drops before any answer
	}))
	defer srv.Close()
	clock, log := newClock(), &logged{}
	_, err := testClient(clock, log, nil).Post(srv.URL, "text/plain", strings.NewReader("once"))
	if err == nil || hits.Load() != 1 || log.all() != "" {
		t.Fatalf("err %v hits %d log %q", err, hits.Load(), log.all())
	}
}

// A POST marked Idempotent is sent again after a dropped connection.
func TestIdempotentPostResent(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if hits.Add(1) == 1 {
			panic(http.ErrAbortHandler)
		}
		w.Write(b)
	}))
	defer srv.Close()
	clock, log := newClock(), &logged{}
	req, _ := http.NewRequest("POST", srv.URL, strings.NewReader("again"))
	resp, err := testClient(clock, log, nil).Do(Idempotent(req))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "again" || hits.Load() != 2 || !strings.Contains(log.all(), "retrying (1)") {
		t.Fatalf("%q hits %d log %q", b, hits.Load(), log.all())
	}
}

// A POST that failed to connect is sent once it can, since none of it went out.
func TestPostRetriedAfterDialFailure(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		b, _ := io.ReadAll(r.Body)
		w.Write(b)
	}))
	defer srv.Close()
	var dials atomic.Int32
	base := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		if dials.Add(1) == 1 {
			return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("connection timed out")}
		}
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}
	clock, log := newClock(), &logged{}
	resp, err := testClient(clock, log, base).Post(srv.URL, "text/plain", strings.NewReader("body"))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "body" || hits.Load() != 1 || !strings.Contains(log.all(), "connection timed out, retrying (1) in 1s") {
		t.Fatalf("%q hits %d log %q", b, hits.Load(), log.all())
	}
}

// A body that breaks part-way resumes with a Range request, not from the start.
func TestRangeResume(t *testing.T) {
	data := []byte(strings.Repeat("abcdefghij", 10))
	var ranges []string
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		ranges = append(ranges, r.Header.Get("Range")+"|"+r.Header.Get("If-Range"))
		mu.Unlock()
		w.Header().Set("ETag", `"v1"`)
		if r.Header.Get("Range") == "" {
			w.Header().Set("Accept-Ranges", "bytes")
			w.Header().Set("Content-Length", "100")
			w.Write(data[:40])
			flush(w)
			panic(http.ErrAbortHandler)
		}
		http.ServeContent(w, r, "", time.Time{}, bytes.NewReader(data))
	}))
	defer srv.Close()
	clock, log := newClock(), &logged{}
	resp, err := testClient(clock, log, nil).Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || !bytes.Equal(got, data) {
		t.Fatalf("%d bytes, %v", len(got), err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(ranges) != 2 || ranges[1] != `bytes=40-|"v1"` || !strings.Contains(log.all(), "resuming at byte 40 (1)") {
		t.Fatalf("ranges %q log %q", ranges, log.all())
	}
}

// A host that never answers is given up on after GiveUp, the error naming it and how
// long it was tried.
func TestGivesUpAfterBudget(t *testing.T) {
	base := &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: network, Err: errors.New("no route to host")}
	}}
	clock, log := newClock(), &logged{}
	_, err := testClient(clock, log, base).Get("http://home.example:81/x")
	var gaveUp *GaveUpError
	if !errors.As(err, &gaveUp) || !strings.Contains(err.Error(), "gave up on home.example:81 after 10m") {
		t.Fatalf("%v", err)
	}
	pauses := clock.slept
	if len(pauses) < 20 || pauses[0] != time.Second || pauses[5] != DefaultMaxPause {
		t.Fatalf("pauses %v", pauses)
	}
}

// A 503 still there at the end is the caller's to read, after a giving-up line.
func TestGivesUpOn503WithTheAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusBadGateway)
	}))
	defer srv.Close()
	clock, log := newClock(), &logged{}
	c := New(Options{Idle: idle, GiveUp: 5 * time.Second, clock: clock, Log: log.add, jitter: func(d time.Duration) time.Duration { return d }})
	resp, err := c.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(log.all(), "giving up after 5s") {
		t.Fatalf("%d %q", resp.StatusCode, log.all())
	}
}

// A NoReplay PUT is not sent again once it went out.
func TestNoReplayPut(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		http.Error(w, "busy", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	clock, log := newClock(), &logged{}
	req, _ := http.NewRequest("PUT", srv.URL, strings.NewReader("v2"))
	resp, err := testClient(clock, log, nil).Do(NoReplay(req))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 503 || hits.Load() != 1 {
		t.Fatalf("%d hits %d", resp.StatusCode, hits.Load())
	}
}
