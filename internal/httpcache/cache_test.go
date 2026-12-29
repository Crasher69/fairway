package httpcache

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func testStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}
func policy() Plan {
	return Plan{ID: "test", Name: "Test", Action: "cache", Key: "http://example.test/a", Headers: true}
}
func request() *http.Request { return httptest.NewRequest("GET", "http://example.test/a", nil) }
func reply(body string) *http.Response {
	return &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body))}
}
func record(t *testing.T, x *Exchange, r *http.Response, transfer error) {
	t.Helper()
	x.Record(r)
	_, err := io.Copy(io.Discard, r.Body)
	r.Body.Close()
	x.Finish(errors.Join(err, transfer))
}
func seed(t *testing.T, s *Store, p Plan, r *http.Request, resp *http.Response) *Exchange {
	t.Helper()
	x, hit := s.Begin(p, r)
	if hit != nil {
		hit.Body.Close()
		t.Fatal("unexpected hit", x.Info)
	}
	record(t, x, resp, nil)
	return x
}
func compressed(s string) string {
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	z.Write([]byte(s))
	z.Close()
	return buf.String()
}
func TestRejectBadResponses(t *testing.T) {
	for _, test := range []struct {
		name, body    string
		status        int
		header, value string
	}{
		{"empty", "", 200, "", ""}, {"chunked empty", "", 200, "", ""}, {"short", "partial", 200, "", ""},
		{"compressed empty", compressed(""), 200, "Content-Encoding", "gzip"},
		{"bad checksum", compressed("abc")[:16], 200, "Content-Encoding", "gzip"},
		{"not found", "not found", 404, "", ""}, {"server", "server error", 500, "", ""},
		{"redirect", "link", 302, "", ""}, {"partial", "ab", 206, "", ""},
		{"cookie", "one", 200, "Set-Cookie", "id=a"}, {"private", "secret", 200, "Cache-Control", "private"},
		{"no-store", "data", 200, "Cache-Control", "no-store"},
		{"star", "data", 200, "Vary", "*"}, {"challenge", "captcha", 200, "Cf-Mitigated", "challenge"},
		{"bad JSON", "{", 200, "Content-Type", "application/json"},
		{"api", `{"error":"unavailable"}`, 200, "Content-Type", "application/json"},
		{"cancelled", "abc", 200, "", ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			s := testStore(t)
			x, _ := s.Begin(policy(), request())
			resp := reply(test.body)
			resp.StatusCode = test.status
			if test.header != "" {
				resp.Header.Set(test.header, test.value)
			}
			if test.name == "chunked empty" {
				resp.ContentLength = -1
			}
			if test.name == "short" {
				resp.ContentLength++
			}
			var transfer error
			if test.name == "cancelled" {
				transfer = io.ErrClosedPipe
			}
			record(t, x, resp, transfer)
			if len(s.entries) > 0 || x.Info.State != "BYPASS" {
				t.Fatal(x.Info)
			}
			y, hit := s.Begin(policy(), request())
			if hit != nil {
				t.Fatal("bad hit")
			}
			y.Finish(nil)
		})
	}
}
func TestDiskTTLAndFallback(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := policy()
	p.File = "a/response.json"
	r := request()
	res := reply("good")
	res.Header.Set("X-Example", "one")
	x := seed(t, s, p, r, res)
	if x.Info.State != "MISS" {
		t.Fatal(x.Info)
	}
	s.Close()
	s, err = Open(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, e := range s.entries {
		e.Stored -= 86400
	}
	x, hit := s.Begin(p, r)
	if hit == nil || hit.Header.Get("X-Example") != "one" {
		t.Fatal(x.Info)
	}
	hit.Body.Close()
	p.TTL = 1
	p.Stale = true
	x, hit = s.Begin(p, r)
	if hit != nil || x.Info.State != "EXPIRED" {
		t.Fatal(x.Info)
	}
	stale := x.Fallback("origin unavailable")
	if stale == nil {
		t.Fatal(x.Info)
	}
	stale.Body.Close()
	x.Finish(nil)
	x = seed(t, s, p, r, reply(""))
	if x.Info.State != "BYPASS" {
		t.Fatal(x.Info)
	}
	b, err := s.root.ReadFile("objects/a/response.json")
	if err != nil || string(b) != "good" {
		t.Fatalf("old file: %q, %v", b, err)
	}
}
func TestSessionsVaryAndPurge(t *testing.T) {
	s := testStore(t)
	p := policy()
	r := request()
	r.Header.Set("Cookie", "id=a")
	x, _ := s.Begin(p, r)
	if x.Info.State != "BYPASS" {
		t.Fatal(x.Info)
	}
	p.Session = true
	for _, cookie := range []string{"id=a", "id=b"} {
		for _, lang := range []string{"ru", "en"} {
			r.Header.Set("Cookie", cookie)
			r.Header.Set("Accept-Language", lang)
			res := reply(cookie + lang)
			res.Header.Set("Vary", "Accept-Language")
			seed(t, s, p, r, res)
			x, hit := s.Begin(p, r)
			if hit == nil {
				t.Fatal(x.Info)
			}
			got, _ := io.ReadAll(hit.Body)
			hit.Body.Close()
			if string(got) != cookie+lang {
				t.Fatal(string(got))
			}
		}
	}
	if len(s.entries) != 4 {
		t.Fatal(len(s.entries))
	}
	if _, err := s.Command("purge", json.RawMessage(`{"rule":"test"}`)); err != nil || s.total != 0 {
		t.Fatal(err, s.total)
	}
}
func TestCoalesce(t *testing.T) {
	s := testStore(t)
	p := policy()
	x, _ := s.Begin(p, request())
	done := make(chan *http.Response, 1)
	go func() { _, hit := s.Begin(p, request()); done <- hit }()
	record(t, x, reply("version"), nil)
	select {
	case hit := <-done:
		if hit == nil {
			t.Fatal("second miss")
		}
		hit.Body.Close()
	case <-time.After(2 * time.Second):
		t.Fatal("blocked")
	}
}
func TestLargeObjectsAndInvalidJSON(t *testing.T) {
	s := testStore(t)
	p := policy()
	payload := strings.Repeat("x", 9<<20)
	seed(t, s, p, request(), reply(payload))
	x, hit := s.Begin(p, request())
	if hit == nil {
		t.Fatal(x.Info)
	}
	n, err := io.Copy(io.Discard, hit.Body)
	hit.Body.Close()
	if err != nil || n != int64(len(payload)) {
		t.Fatal(n, err)
	}
	for _, test := range []struct {
		body  string
		valid bool
	}{
		{`{"error":0,"errors":[],"success":true,"ok":true}`, true},
		{`{"error":null,"errors":{},"data":"` + payload[:100000] + `"}`, true},
		{`{"data":"` + payload[:100000] + `","ok":false}`, false},
		{`{"data":"` + payload[:100000] + `"`, false},
		{`{"ok":true} garbage`, false},
	} {
		if err := checkJSON(strings.NewReader(test.body)); (err == nil) != test.valid {
			t.Errorf("%s … valid=%v err=%v", test.body[:10], test.valid, err)
		}
	}
}

func TestRefreshAndFreeze(t *testing.T) {
	s := testStore(t)
	p := policy()
	x := seed(t, s, p, request(), reply("initial"))
	if x.Info.State != "MISS" {
		t.Fatal(x.Info)
	}
	var id string
	for k := range s.entries {
		id = k
	}
	command := func(method string, args map[string]any) {
		args["id"] = id
		raw, _ := json.Marshal(args)
		if _, err := s.Command(method, raw); err != nil {
			t.Fatal(method, err)
		}
	}
	command("edit", map[string]any{"data": []byte("new")})
	command("freeze", map[string]any{"frozen": true})
	req := request()
	req.Header.Set("Cache-Control", "no-cache")
	_, resp := s.Begin(p, req)
	if resp == nil {
		t.Fatal("not frozen")
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "new" {
		t.Fatal(string(b))
	}
	command("freeze", map[string]any{"frozen": false})
	command("refresh", map[string]any{})
	x = seed(t, s, p, request(), reply("updated"))
	if x.Info.State != "EXPIRED" {
		t.Fatal(x.Info)
	}
	x, hit := s.Begin(p, request())
	if hit == nil {
		t.Fatal(x.Info)
	}
	b, _ = io.ReadAll(hit.Body)
	hit.Body.Close()
	if string(b) != "updated" {
		t.Fatal(string(b))
	}
}

func TestLocalIsolation(t *testing.T) {
	s := testStore(t)
	for _, file := range []string{"../secret", "C:/cache/x", "/abs", "a/../b", "x\\y"} {
		if safe(file) {
			t.Fatal(file)
		}
	}
	if _, err := s.Command("upload", json.RawMessage(`{"file":"empty.js","data":""}`)); err != nil {
		t.Fatal(err)
	}
	p := policy()
	p.Action = "local"
	p.File = "empty.js"
	x, hit := s.Begin(p, request())
	if hit == nil || hit.ContentLength != 0 || x.Info.State != "LOCAL" {
		t.Fatal(x.Info)
	}
	hit.Body.Close()
}
