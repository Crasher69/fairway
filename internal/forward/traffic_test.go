package forward

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"fairway/internal/traffic"
)

func TestTrafficTransparent(t *testing.T) {
	for _, mitm := range []bool{false, true} {
		mode := "HTTP"
		if mitm {
			mode = "MITM"
		}
		t.Run(mode, func(t *testing.T) {
			rec := new(traffic.Recorder)
			rec.Configure(traffic.Settings{Enabled: true})
			payload := bytes.Repeat([]byte{0, 1, 2, 255}, 4096)
			origin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				b, err := io.ReadAll(r.Body)
				if err != nil || !bytes.Equal(b, payload) || r.Header.Get("Authorization") != "Bearer test" {
					t.Error("changed request")
				}
				w.Header().Add("Set-Cookie", "one=1")
				w.Header().Add("Set-Cookie", "two=2")
				w.WriteHeader(201)
				w.Write(b)
			})
			var target string
			var client *http.Client
			if mitm {
				h := newMITMHarness(t, origin)
				h.srv.Traffic = rec
				target, client = h.target.URL, h.client
			} else {
				upstream, _ := ParseUpstream("direct")
				proxy := httptest.NewServer(&Server{Traffic: rec, Pick: func(string, []string) (*Route, error) { return &Route{Upstream: upstream, Name: "direct"}, nil }})
				defer proxy.Close()
				u, _ := url.Parse(proxy.URL)
				client = &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}}
				site := httptest.NewServer(origin)
				defer site.Close()
				target = site.URL
			}
			defer client.CloseIdleConnections()
			for i := 1; i <= 2; i++ {
				req, _ := http.NewRequest("POST", target+"/%2F?q=hello", bytes.NewReader(payload))
				req.Header.Set("Authorization", "Bearer test")
				resp, err := client.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				got, err := io.ReadAll(resp.Body)
				resp.Body.Close()
				if err != nil || !bytes.Equal(got, payload) || resp.StatusCode != 201 || len(resp.Cookies()) != 2 {
					t.Fatal("changed response")
				}
				waitFor(t, 3*time.Second, "missing exchange", func() bool { return rec.Get(uint64(i)) != nil })
				e := rec.Get(uint64(i))
				if e.TraceID == "" || i > 1 && e.TraceID == rec.Get(1).TraceID {
					t.Fatalf("missing or reused trace ID %q", e.TraceID)
				}
				if e.URL != req.URL.String() || e.Mode != mode || e.Request.Headers.Get("Authorization") != "Bearer test" || len(e.Response.Headers.Values("Set-Cookie")) != 2 ||
					!bytes.Equal(e.Request.Body, payload) || !bytes.Equal(e.Response.Body, payload) || e.Request.Partial || e.Response.Partial {
					t.Fatalf("bad entry: %+v", e.Summary)
				}
			}
		})
	}
}

func TestTrafficPluginReply(t *testing.T) {
	h := newMITMHarness(t, hookTarget)
	rec := new(traffic.Recorder)
	rec.Configure(traffic.Settings{Enabled: true})
	h.srv.Hooks = new(fakeHooks)
	local := make(chan Sample, 1)
	h.srv.ObserveLocal = func(s Sample) { local <- s }
	h.srv.Traffic = rec
	resp, err := h.client.Get(h.target.URL + "/answer")
	checkAnswered(t, resp, err)
	waitFor(t, 3*time.Second, "missing plugin exchange", func() bool { return rec.Get(1) != nil })
	e := rec.Get(1)
	select {
	case s := <-local:
		if !s.Local || s.TraceID == "" || s.TraceID != e.TraceID {
			t.Fatal(s)
		}
	case <-time.After(time.Second):
		t.Fatal("missing local event")
	}
	if !e.Modified || e.ResponseBefore != nil || len(e.Changes) != 1 || e.Changes[0].Fields[0] != "generated" {
		t.Fatal(e.Changes)
	}
	if e.Status != http.StatusTeapot || e.Proxy != "plugin" || string(e.Response.Body) != "from hook" {
		t.Fatal(e.Summary)
	}
}

func TestTrafficLargeMITMPost(t *testing.T) {
	payload := bytes.Repeat([]byte("abcd"), DefaultReplayBodyLimit/4+100)
	h := newMITMHarness(t, func(w http.ResponseWriter, req *http.Request) {
		got, err := io.ReadAll(req.Body)
		if err != nil || !bytes.Equal(got, payload) {
			t.Error("large request changed")
		}
		w.Write(got)
	})
	rec := new(traffic.Recorder)
	rec.Configure(traffic.Settings{Enabled: true})
	h.srv.Traffic = rec
	defer h.client.CloseIdleConnections()
	resp, err := h.client.Post(h.target.URL+"/upload", "application/octet-stream", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatal("large response changed")
	}
	waitFor(t, 3*time.Second, "missing large exchange", func() bool { return rec.Get(1) != nil })
	e := rec.Get(1)
	for _, m := range []traffic.Message{e.Request, e.Response} {
		if !m.Partial || !bytes.Equal(m.Body, payload[:traffic.BodyLimit]) {
			t.Fatal("invalid captured prefix")
		}
	}
}

func TestMITMTrafficVersions(t *testing.T) {
	h := newMITMHarness(t, hookTarget)
	rec := new(traffic.Recorder)
	rec.Configure(traffic.Settings{Enabled: true})
	h.srv.Hooks = new(fakeHooks)
	h.srv.Traffic = rec
	resp, err := h.client.Get(h.target.URL + "/page")
	checkHooked(t, resp, err)
	waitFor(t, 3*time.Second, "missing exchange", func() bool { return rec.Get(1) != nil })
	e := rec.Get(1)
	if e.RequestAfter == nil || e.RequestAfter.Headers.Get("X-Hook") != "request" || e.Request.Headers.Get("X-Hook") != "" || e.ResponseBefore == nil || string(e.ResponseBefore.Body) != "from target" || string(e.Response.Body) != "from hooked" {
		t.Fatalf("MITM versions: %+v", e)
	}
}
