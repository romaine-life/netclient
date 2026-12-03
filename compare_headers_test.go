package netclient

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// The headers a request sends and how they carry through redirects, side by side with the
// Rust crate (rust/src/compare_headers.rs). A raw TCP server answers each request with the
// case's next scripted reply and keeps the request's whole head: its request line, each
// header with its name in lower case and its value as sent (sorted), and its body. Run
// only with CMP_DIR; README.md, Testing.

type hdrCase struct {
	Name     string      `json:"name"`
	Method   string      `json:"method"`
	Body     string      `json:"body,omitempty"`
	Headers  [][2]string `json:"headers"`
	Replies  []string    `json:"replies"`
	Err      string      `json:"err"`
	Status   string      `json:"status"`
	Requests []string    `json:"requests"`
}

// hdrServe answers each connection's one request with the next reply, then closes it.
func hdrServe(t *testing.T, replies []string) (addr string, requests func() []string, stop func()) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var seen []string
	next := 0
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			br := bufio.NewReader(c)
			line, _ := br.ReadString('\n')
			var heads []string
			length := 0
			for {
				h, err := br.ReadString('\n')
				if err != nil || h == "\r\n" {
					break
				}
				h = strings.TrimSuffix(h, "\r\n")
				k, v, _ := strings.Cut(h, ":")
				v = strings.TrimLeft(v, " \t")
				if strings.EqualFold(k, "content-length") {
					length, _ = strconv.Atoi(v)
				}
				heads = append(heads, strings.ToLower(k)+": "+v)
			}
			body := make([]byte, length)
			io.ReadFull(br, body)
			slices.Sort(heads)
			mu.Lock()
			seen = append(seen, strings.TrimSuffix(line, "\r\n")+"\n"+strings.Join(heads, "\n")+"\n\n"+string(body))
			reply := "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
			if next < len(replies) {
				reply = replies[next]
			}
			next++
			mu.Unlock()
			c.Write([]byte(reply))
			c.Close()
		}
	}()
	return ln.Addr().String(), func() []string {
			mu.Lock()
			defer mu.Unlock()
			return slices.Clone(seen)
		}, func() {
			ln.Close()
			wg.Wait()
		}
}

func hdrRedirect(status, to string) string {
	return "HTTP/1.1 " + status + "\r\nLocation: " + to + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
}

func hdrCases() []hdrCase {
	var cases []hdrCase
	values := []string{"plain", "t" + string(rune(0xe9)), string(rune(0x65e5)) + string(rune(0x672c)), "a\tb", "x ", " y", "a\x01b", "a\x7fb", "a\r\nb", "", "Bearer tk_AbC-9"}
	for i, v := range values {
		cases = append(cases, hdrCase{Name: fmt.Sprint("value ", i), Method: "GET", Headers: [][2]string{{"X-Value", v}}})
		cases = append(cases, hdrCase{Name: fmt.Sprint("authorization ", i), Method: "POST", Body: "{}", Headers: [][2]string{{"Authorization", "Bearer " + v}, {"Content-Type", "application/json"}}})
	}
	for _, name := range []string{"x-lower", "X-UPPER", "content-type", "x_under"} {
		cases = append(cases, hdrCase{Name: "name " + name, Method: "GET", Headers: [][2]string{{name, "v"}}})
	}
	chains := [][]string{
		{"302", "307"}, {"307", "302"}, {"303"}, {"307"}, {"301", "308"}, {"302", "302"}, {"308", "303", "307"}, {"302", "307", "308"},
	}
	for _, method := range []string{"POST", "PUT", "GET"} {
		for _, chain := range chains {
			var replies []string
			for i, s := range chain {
				status := map[string]string{"301": "301 Moved Permanently", "302": "302 Found", "303": "303 See Other", "307": "307 Temporary Redirect", "308": "308 Permanent Redirect"}[s]
				replies = append(replies, hdrRedirect(status, fmt.Sprint("/r", i+1)))
			}
			body := "{\"a\":1}"
			if method == "GET" {
				body = ""
			}
			cases = append(cases, hdrCase{Name: method + " " + strings.Join(chain, " "), Method: method, Body: body, Replies: replies,
				Headers: [][2]string{{"Content-Type", "application/json"}, {"Content-Language", "en"}, {"Authorization", "Bearer x"}, {"X-Keep", "k"}}})
		}
	}
	return cases
}

// TestCompareHeaders writes the cases and the Go's answers into $CMP_DIR/go-headers.json.
func TestCompareHeaders(t *testing.T) {
	dir := os.Getenv("CMP_DIR")
	if dir == "" {
		t.Skip("CMP_DIR not set")
	}
	cases := hdrCases()
	for i := range cases {
		c := &cases[i]
		addr, requests, stop := hdrServe(t, c.Replies)
		var body io.Reader
		if c.Body != "" {
			body = strings.NewReader(c.Body)
		}
		req, err := http.NewRequest(c.Method, "http://"+addr+"/start", body)
		if err != nil {
			t.Fatal(err)
		}
		for _, h := range c.Headers {
			req.Header.Set(h[0], h[1])
		}
		resp, err := New(Options{NoRetry: true}).Do(req)
		if err != nil {
			c.Err = strings.ReplaceAll(err.Error(), addr, "ADDR")
		} else {
			c.Status = resp.Status
			io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
		}
		stop()
		for _, r := range requests() {
			c.Requests = append(c.Requests, strings.ReplaceAll(r, addr, "ADDR"))
		}
	}
	b, _ := json.Marshal(cases)
	if err := os.WriteFile(filepath.Join(dir, "go-headers.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("%d header cases", len(cases))
}
