package forward

import (
	"errors"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
)

func TestMITMRechecksManualBanOnKeepAlive(t *testing.T) {
	var hits atomic.Int32
	h := newMITMHarness(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, "ok")
	})
	direct, _ := ParseUpstream("direct")
	var excluded atomic.Int32
	h.srv.ManuallyBanned = func(domain, id string) bool {
		return id == "one" && excluded.Load() >= 1 || id == "two" && excluded.Load() >= 2
	}
	h.srv.Pick = func(_ string, avoid []string) (*Route, error) {
		if len(avoid) == 0 {
			return &Route{Upstream: direct, ID: "one", Name: "first", MITM: true}, nil
		}
		if avoid[0] == "one" {
			return &Route{Upstream: direct, ID: "two", Name: "second", MITM: true}, nil
		}
		return nil, errors.New("no available route")
	}
	for i, want := range []int{200, 200, 502} {
		excluded.Store(int32(i))
		resp, err := h.client.Get(h.target.URL)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("request %d: status %d, want %d", i, resp.StatusCode, want)
		}
	}
	samples := h.waitSamples(t, 2)
	if hits.Load() != 2 || samples[0].ProxyID != "one" || samples[1].ProxyID != "two" || samples[1].Reused {
		t.Fatal(hits.Load(), samples)
	}
}
