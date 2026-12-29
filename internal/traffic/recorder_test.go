package traffic

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSessionBoundaries(t *testing.T) {
	r := new(Recorder)
	req := httptest.NewRequest("GET", "http://app.test/", nil)
	if r.Begin(req, "app.test", "") != nil {
		t.Fatal("enabled by default")
	}
	on := Settings{Enabled: true}
	r.Configure(on)
	old := r.Begin(req, "app.test", "")
	r.Clear()
	old.Finish("", 0, 0, 0, nil)
	old = r.Begin(req, "app.test", "")
	r.Configure(Settings{})
	r.Configure(on)
	old.Finish("", 0, 0, 0, nil)
	if p := r.Search(t.Context(), Query{}); p.Count != 0 {
		t.Fatal("stale entries", p)
	}
	for i := range maxEntries + 2 {
		c := r.Begin(req, "app.test", "")
		c.Finish("", 0, 0, 0, nil)
		if i == 0 && r.Get(1) == nil {
			t.Fatal("missing first entry")
		}
	}
	p := r.Search(t.Context(), Query{})
	if !p.More || len(p.Items) != 100 || p.Count != maxEntries || r.Get(2) != nil {
		t.Fatal("eviction or pagination")
	}
	q := r.Search(t.Context(), Query{Before: p.Items[99].ID})
	if q.Items[0].ID != p.Items[99].ID-1 {
		t.Fatal("wrong cursor")
	}
	r.Configure(Settings{})
	if r.Get(3) == nil {
		t.Fatal("stopping must retain entries")
	}
	r.Clear()
	if r.Get(3) != nil {
		t.Fatal("clear")
	}
}

func TestIndependentFilters(t *testing.T) {
	r := new(Recorder)
	r.Configure(Settings{Enabled: true, Filter: Filter{Domain: "*.app.test, pay.test", Include: "товар", Exclude: "expired", Scope: "response"}})
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	io.WriteString(z, "Товар есть")
	z.Close()
	req := httptest.NewRequest("POST", "http://api.app.test/orders?q=5", strings.NewReader("request only"))
	req.Header.Add("X-Test", "first")
	req.Header.Add("X-Test", "second")
	if r.Begin(req, "other.test", "") != nil {
		t.Fatal("wrong domain captured")
	}
	c := r.Begin(req, "api.app.test", "")
	io.Copy(io.Discard, req.Body)
	resp := &http.Response{StatusCode: 201, Header: http.Header{"Content-Encoding": {"gzip"}, "Content-Type": {"application/json; charset=utf-8"}}, Body: io.NopCloser(bytes.NewReader(buf.Bytes()))}
	c.Response(resp)
	got, _ := io.ReadAll(resp.Body)
	c.Finish("NL", 0, 0, 0, nil)
	e := r.Get(1)
	if e == nil || !bytes.Equal(got, buf.Bytes()) || !bytes.Equal(got, e.Response.Body) || string(e.Response.Decoded) != "Товар есть" {
		t.Fatal("gzip")
	}
	for _, test := range []struct {
		f    Filter
		want int
	}{
		{Filter{Include: "товар, second orders", Exclude: "x-miss"}, 1},
		{Filter{Scope: "request", Include: "only"}, 1},
		{Filter{Scope: "headers", Include: "first,second"}, 1},
		{Filter{Scope: "url", Include: "orders"}, 1},
		{Filter{Scope: "response", Include: "orders"}, 0},
		{Filter{Status: "2", Method: "POST", Type: "JSON", Proxy: "NL"}, 1},
		{Filter{Exclude: "no, товар"}, 0},
		{Filter{Status: "error"}, 0},
	} {
		p := r.Search(t.Context(), Query{Filter: test.f})
		if len(p.Items) != test.want || p.Count != 1 {
			t.Errorf("%+v => %d", test.f, len(p.Items))
		}
	}
	c = r.Begin(httptest.NewRequest("GET", "http://pay.test", nil), "pay.test", "")
	c.Finish("", 0, 0, 0, nil)
	if r.Get(2) != nil {
		t.Fatal("recording filter was lost")
	}
}

func TestTruncationDoesNotLimitTransfer(t *testing.T) {
	r := new(Recorder)
	r.Configure(Settings{Enabled: true})
	body := strings.Repeat("x", BodyLimit*3)
	req := httptest.NewRequest("POST", "http://test/", strings.NewReader(body))
	c := r.Begin(req, "test", "")
	got, err := io.ReadAll(req.Body)
	if err != nil || string(got) != body {
		t.Fatal("request altered")
	}
	c.Finish("", 0, 0, 0, nil)
	if m := r.Get(1).Request; !m.Partial || len(m.Body) != BodyLimit {
		t.Fatal("expected marked prefix")
	}
}

func TestTunnelAndPendingLimit(t *testing.T) {
	r := new(Recorder)
	r.Configure(Settings{Enabled: true})
	req := httptest.NewRequest("CONNECT", "test:443", nil)
	c := r.Begin(req, "test", "")
	c.Finish("direct", 0, 0, 500, nil)
	if e := r.Get(1); e.Mode != "CONNECT" || e.Bytes != 500 || e.Request.Headers != nil || r.pending.Load() != 0 {
		t.Fatal("tunnel")
	}
	for range maxPending {
		if r.Begin(httptest.NewRequest("GET", "http://test/", nil), "test", "") == nil {
			t.Fatal("too early")
		}
	}
	if r.Begin(httptest.NewRequest("GET", "http://test/", nil), "test", "") != nil || r.Search(t.Context(), Query{}).Dropped != 1 {
		t.Fatal("pending limit")
	}
}
