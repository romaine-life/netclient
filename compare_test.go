// The Rust crate's cancelling and per-request idle limit side by side with the Go
// (ATT-106): TestCompareCancel runs each scripted exchange through the Go client with a
// context, and writes the cases and the Go's answers into CMP_DIR, for the Rust crate's
// compare test (rust/src/compare.rs) to run the same exchanges and compare. Skipped
// unless CMP_DIR is set; README.md says how to run it.

package netclient

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// cmpStep is one thing the scripted server does on a connection, in order, after reading
// the request (unless the script is raw): send bytes, wait, or hold the connection open
// until the client closes it. A script's end closes the connection.
type cmpStep struct {
	Send cmpBytes `json:"send,omitempty"`
	Wait int      `json:"wait,omitempty"` // milliseconds
	Hang bool     `json:"hang,omitempty"`
}

// cmpBytes is bytes to send, written as hex: JSON would repair a byte that isn't UTF-8.
type cmpBytes string

func (b cmpBytes) MarshalJSON() ([]byte, error) { return json.Marshal(hex.EncodeToString([]byte(b))) }

// cmpScript is one connection's script; Raw reads nothing first, for a TLS handshake that
// never answers.
type cmpScript struct {
	Raw   bool      `json:"raw,omitempty"`
	Steps []cmpStep `json:"steps"`
}

// cmpCase is one exchange: the server's scripts (connection n takes script n, the last
// repeating), the request, the client's limits, and how the request is ended.
type cmpCase struct {
	Name    string      `json:"name"`
	Scripts []cmpScript `json:"scripts"`
	HTTPS   bool        `json:"https,omitempty"`
	Method  string      `json:"method"`
	Body    string      `json:"body,omitempty"`
	// The client's idle limit, or none for its default; the Rust sets it on the request.
	Idle       int  `json:"idle,omitempty"`
	FirstPause int  `json:"first_pause"`
	NoRetry    bool `json:"no_retry,omitempty"`
	// Ending: "" none, "before" cancelled before sending, "cancel" cancelled At ms after
	// sending, "deadline" a deadline At ms after, "parent" a child with a long deadline of
	// a parent cancelled At ms after.
	End string `json:"end,omitempty"`
	At  int    `json:"at,omitempty"`
}

// cmpAnswer is what the client gave: the call's error or the status, the body read and
// the error that ended it, each retry's line, and the request lines the server saw.
type cmpAnswer struct {
	Name     string   `json:"name"`
	Err      string   `json:"err"`
	Timeout  bool     `json:"timeout"`
	Status   string   `json:"status"`
	Body     string   `json:"body"`
	BodyErr  string   `json:"body_err"`
	Log      []string `json:"log"`
	Requests []string `json:"requests"`
}

var cmpAddr = regexp.MustCompile(`127\.0\.0\.1:[0-9]+`)

func cmpNormal(s string) string { return cmpAddr.ReplaceAllString(s, "ADDR") }

// cmpServe runs c's scripts on a local listener, recording each request's first line and
// Range header, until stop is closed.
func cmpServe(t *testing.T, c cmpCase) (addr string, requests func() []string, stop func()) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen []string
	var conns []net.Conn
	n := 0
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			mu.Lock()
			script := c.Scripts[min(n, len(c.Scripts)-1)]
			n++
			conns = append(conns, conn)
			mu.Unlock()
			go func() {
				defer conn.Close()
				r := bufio.NewReader(conn)
				if !script.Raw {
					line, _ := r.ReadString('\n')
					rng, length := "", 0
					for {
						h, err := r.ReadString('\n')
						if err != nil || h == "\r\n" {
							break
						}
						k, v, _ := strings.Cut(strings.TrimSpace(h), ":")
						switch strings.ToLower(k) {
						case "range":
							rng = " Range:" + strings.TrimSpace(v)
						case "content-length":
							length, _ = strconv.Atoi(strings.TrimSpace(v))
						}
					}
					io.CopyN(io.Discard, r, int64(length))
					mu.Lock()
					seen = append(seen, strings.TrimSpace(line)+rng)
					mu.Unlock()
				}
				for _, s := range script.Steps {
					switch {
					case s.Send != "":
						conn.Write([]byte(s.Send))
					case s.Wait > 0:
						time.Sleep(time.Duration(s.Wait) * time.Millisecond)
					case s.Hang:
						io.Copy(io.Discard, r)
					}
				}
			}()
		}
	}()
	return ln.Addr().String(), func() []string {
			mu.Lock()
			defer mu.Unlock()
			return append([]string{}, seen...)
		}, func() {
			ln.Close()
			mu.Lock()
			for _, c := range conns {
				c.Close()
			}
			mu.Unlock()
		}
}

func cmpRun(t *testing.T, c cmpCase) cmpAnswer {
	addr, requests, stop := cmpServe(t, c)
	defer stop()
	var mu sync.Mutex
	var log []string
	o := Options{
		Idle:       time.Duration(c.Idle) * time.Millisecond,
		FirstPause: time.Duration(c.FirstPause) * time.Millisecond,
		NoRetry:    c.NoRetry,
		Log:        func(line string) { mu.Lock(); log = append(log, cmpNormal(line)); mu.Unlock() },
		jitter:     func(d time.Duration) time.Duration { return d },
	}
	client := New(o)
	scheme := "http"
	if c.HTTPS {
		scheme = "https"
	}
	ctx := context.Background()
	at := time.Duration(c.At) * time.Millisecond
	switch c.End {
	case "before":
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		cancel()
	case "cancel":
		var cancel context.CancelFunc
		ctx, cancel = context.WithCancel(ctx)
		defer time.AfterFunc(at, cancel).Stop()
	case "deadline":
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, at)
		defer cancel()
	case "parent":
		parent, cancelParent := context.WithCancel(ctx)
		defer time.AfterFunc(at, cancelParent).Stop()
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(parent, time.Hour)
		defer cancel()
	}
	var body io.Reader
	if c.Body != "" {
		body = strings.NewReader(c.Body)
	}
	req, err := http.NewRequestWithContext(ctx, c.Method, scheme+"://"+addr+"/x", body)
	if err != nil {
		t.Fatal(err)
	}
	a := cmpAnswer{Name: c.Name}
	resp, err := client.Do(req)
	if err != nil {
		a.Err = cmpNormal(err.Error())
		if te, ok := err.(interface{ Timeout() bool }); ok {
			a.Timeout = te.Timeout()
		}
	} else {
		a.Status = resp.Status
		b, berr := io.ReadAll(resp.Body)
		resp.Body.Close()
		a.Body = string(b)
		if berr != nil {
			a.BodyErr = cmpNormal(berr.Error())
		}
	}
	mu.Lock()
	a.Log = append([]string{}, log...)
	mu.Unlock()
	a.Requests = requests()
	return a
}

// cmpHead is a 200's head with the given headers.
func cmpHead(headers ...string) string {
	return "HTTP/1.1 200 OK\r\n" + strings.Join(append(headers, ""), "\r\n") + "\r\n"
}

func cmpCases() []cmpCase {
	hang := cmpStep{Hang: true}
	send := func(s string) cmpStep { return cmpStep{Send: cmpBytes(s)} }
	wait := func(ms int) cmpStep { return cmpStep{Wait: ms} }
	one := func(steps ...cmpStep) []cmpScript { return []cmpScript{{Steps: append([]cmpStep{}, steps...)}} }
	ok := send(cmpHead("Content-Length: 5") + "hello")
	unavailable := send("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\nbusy")
	partial := send(cmpHead("Content-Length: 10") + "abc")
	ranged := send(cmpHead("Content-Length: 10", "Accept-Ranges: bytes", `ETag: "v1"`) + "abc")
	chunked := send(cmpHead("Transfer-Encoding: chunked") + "3\r\nabc\r\n")
	gzipped := send(cmpHead("Content-Encoding: gzip", "Content-Length: 40") + "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff")
	var cases []cmpCase
	add := func(c cmpCase) {
		if c.Method == "" {
			c.Method = "GET"
		}
		if c.FirstPause == 0 {
			c.FirstPause = 5000
		}
		cases = append(cases, c)
	}
	// Nothing ends it: the baseline each ending is read against.
	add(cmpCase{Name: "plain", Scripts: one(ok)})
	add(cmpCase{Name: "plain-cancelled-after", Scripts: one(ok), End: "cancel", At: 1500})
	for _, end := range []string{"before", "cancel", "deadline", "parent"} {
		at := 400
		if end == "before" {
			at = 0
		}
		for _, method := range []string{"GET", "POST"} {
			body := ""
			if method == "POST" {
				body = "payload"
			}
			sfx := "-" + end + "-" + strings.ToLower(method)
			// Before anything is sent.
			add(cmpCase{Name: "ok" + sfx, Scripts: one(ok), Method: method, Body: body, End: end, At: at})
			if end == "before" {
				continue
			}
			// While connecting: a TLS handshake that is never answered.
			add(cmpCase{Name: "tls-hang" + sfx, Scripts: []cmpScript{{Raw: true, Steps: []cmpStep{hang}}}, HTTPS: true, Method: method, Body: body, End: end, At: at})
			// Waiting for the headers.
			add(cmpCase{Name: "headers-hang" + sfx, Scripts: one(hang), Method: method, Body: body, End: end, At: at})
			// Part-way through a body: with a length, chunked, gzip.
			add(cmpCase{Name: "body-hang" + sfx, Scripts: one(partial, hang), Method: method, Body: body, End: end, At: at})
			add(cmpCase{Name: "chunked-hang" + sfx, Scripts: one(chunked, hang), Method: method, Body: body, End: end, At: at})
			add(cmpCase{Name: "gzip-hang" + sfx, Scripts: one(gzipped, hang), Method: method, Body: body, End: end, At: at})
			// A body still moving when it is ended.
			add(cmpCase{Name: "body-moving" + sfx, Scripts: one(chunked, wait(150), send("1\r\nd\r\n"), wait(150), send("1\r\ne\r\n"), wait(150), send("1\r\nf\r\n"), hang), Method: method, Body: body, End: end, At: at + 150})
			// During a retry's pause after a 503, and after a failed dial's retry.
			add(cmpCase{Name: "retry-pause" + sfx, Scripts: one(unavailable), Method: method, Body: body, End: end, At: at})
			add(cmpCase{Name: "retry-pause-no-retry" + sfx, Scripts: one(unavailable), Method: method, Body: body, End: end, At: at, NoRetry: true})
			// A connection closed with no answer, retried, ended in the pause.
			add(cmpCase{Name: "eof-pause" + sfx, Scripts: one(), Method: method, Body: body, End: end, At: at})
		}
		// During a resume's pause, and while the resumed answer's headers are awaited.
		add(cmpCase{Name: "resume-pause" + "-" + end, Scripts: one(ranged), End: end, At: at + 1, FirstPause: 5000})
		add(cmpCase{Name: "resume-headers-hang" + "-" + end, Scripts: []cmpScript{{Steps: []cmpStep{ranged}}, {Steps: []cmpStep{hang}}}, End: end, At: at + 300, FirstPause: 100})
		add(cmpCase{Name: "resume-body-hang" + "-" + end, Scripts: []cmpScript{{Steps: []cmpStep{ranged}}, {Steps: []cmpStep{send("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 3-9/10\r\nContent-Length: 7\r\n\r\nde"), hang}}}, End: end, At: at + 300, FirstPause: 100})
	}
	// The idle limit: a body quieter than it fails; one that keeps moving within it, or
	// is quiet under a longer one, doesn't; ended by a cancel while quiet under a long one.
	add(cmpCase{Name: "idle-stall", Scripts: one(chunked, hang), Idle: 500, NoRetry: true})
	add(cmpCase{Name: "idle-stall-retried", Scripts: one(chunked, hang), Idle: 500})
	add(cmpCase{Name: "idle-stall-resumed", Scripts: []cmpScript{{Steps: []cmpStep{ranged, hang}}, {Steps: []cmpStep{send("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 3-9/10\r\nContent-Length: 7\r\n\r\ndefghij")}}}, Idle: 500, FirstPause: 100})
	add(cmpCase{Name: "idle-moving", Scripts: one(chunked, wait(300), send("1\r\nd\r\n"), wait(300), send("1\r\ne\r\n"), wait(300), send("0\r\n\r\n")), Idle: 600})
	add(cmpCase{Name: "idle-quiet-under-long", Scripts: one(chunked, wait(1200), send("1\r\nd\r\n0\r\n\r\n")), Idle: 3000})
	add(cmpCase{Name: "idle-quiet-cancelled", Scripts: one(chunked, hang), Idle: 10000, End: "cancel", At: 800})
	add(cmpCase{Name: "idle-quiet-deadline", Scripts: one(chunked, hang), Idle: 10000, End: "deadline", At: 800})
	add(cmpCase{Name: "idle-headers-not-bounded", Scripts: one(wait(800), ok), Idle: 300})
	return cases
}

func TestCompareCancel(t *testing.T) {
	dir := os.Getenv("CMP_DIR")
	if dir == "" {
		t.Skip("CMP_DIR not set")
	}
	cases := cmpCases()
	answers := make([]cmpAnswer, len(cases))
	var wg sync.WaitGroup
	for i, c := range cases {
		wg.Add(1)
		go func() {
			defer wg.Done()
			answers[i] = cmpRun(t, c)
		}()
	}
	wg.Wait()
	write := func(name string, v any) {
		b, err := json.MarshalIndent(v, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("cases.json", cases)
	write("go.json", answers)
	t.Log(fmt.Sprintf("%d exchanges written to %s", len(cases), dir))
}
