package forward

import (
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"fairway/internal/httpcache"
	"fairway/internal/traffic"
)

type testCache struct{ *httpcache.Store }

func (c testCache) HasCache(string) bool { return true }
func (c testCache) BeginCache(_ string, r *http.Request) (*httpcache.Exchange, *http.Response) {
	return c.Begin(httpcache.Plan{ID: "r", Action: "cache", Key: r.URL.String(), Headers: true}, r)
}

type testEditors struct{}

func (testEditors) OnRequest(_ string, r *http.Request, _ *traffic.Capture) *http.Response {
	r.Header.Set("X-Input", "yes")
	return nil
}
func (testEditors) OnResponse(_ string, r *http.Request, w *http.Response, _ *traffic.Capture) {
	w.Header.Add("X-Edit", "one")
}

func TestCacheMITMBeforePick(t *testing.T) {
	var calls, leases atomic.Int32
	h := newMITMHarness(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Input") != "yes" {
			t.Error("request hook missing")
		}
		calls.Add(1)
		w.Write([]byte("exact"))
	})
	store, err := httpcache.Open(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer store.Close()
	h.srv.Cache = testCache{store}
	h.srv.Decrypt = func(string) bool { return true }
	h.srv.Hooks = testEditors{}
	rec := new(traffic.Recorder)
	rec.Configure(traffic.Settings{Enabled: true})
	h.srv.Traffic = rec
	pick := h.srv.Pick
	h.srv.Pick = func(d string, avoid []string) (*Route, error) {
		if leases.Add(1) > 1 {
			return nil, errors.New("no route")
		}
		return pick(d, avoid)
	}
	for i, state := range []string{"MISS", "HIT"} {
		resp, err := h.client.Get(h.target.URL + "/cached")
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		h.client.CloseIdleConnections()
		if err != nil || string(b) != "exact" || len(resp.Header.Values("X-Edit")) != 1 {
			t.Fatal(string(b), err, resp.Header)
		}
		id := uint64(i + 1)
		waitFor(t, 3*time.Second, "missing exchange", func() bool { return rec.Get(id) != nil })
		e := rec.Get(id)
		if e.Cache == nil || e.Cache.State != state || e.Bytes != 5 {
			t.Fatal(e.Cache, e.Bytes)
		}
	}
	if calls.Load() != 1 || leases.Load() != 1 {
		t.Fatal(calls.Load(), leases.Load())
	}
}
