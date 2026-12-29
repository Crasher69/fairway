package admin

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"fairway/internal/traffic"
)

func TestTrafficAPI(t *testing.T) {
	rec := new(traffic.Recorder)
	handler := (&Server{Traffic: rec, Token: "demo"}).Handler()
	call := func(method, path, body string, auth bool, code int) string {
		t.Helper()
		req := httptest.NewRequest(method, "/api/traffic/"+path, strings.NewReader(body))
		if auth {
			req.Header.Set("Authorization", "Bearer demo")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != code {
			t.Fatalf("%s %s: %d %s", method, path, w.Code, w.Body.String())
		}
		if auth && w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("cacheable")
		}
		return w.Body.String()
	}
	for method, path := range map[string]string{"GET": "entries/1", "POST": "search", "PUT": "recording", "DELETE": "entries"} {
		call(method, path, "", false, 401)
	}
	call("GET", "stream", "", false, 401)
	call("PUT", "recording", `{"enabled":true,"filter":{"scope":"bad"}}`, true, 400)
	call("PUT", "recording", `{"enabled":true}`, true, 204)
	req := httptest.NewRequest("GET", "http://example.test/one", nil)
	req.Header.Set("X-Test", "value-in-detail")
	rec.Begin(req, "example.test", "").Finish("direct", 0, 0, 0, nil)
	result := call("POST", "search", `{"filter":{"include":"value-in-detail"}}`, true, 200)
	if !strings.Contains(result, "example.test/one") || strings.Contains(result, "value-in-detail") {
		t.Fatal(result)
	}
	if !strings.Contains(call("GET", "entries/1", "", true, 200), "value-in-detail") {
		t.Fatal("no headers")
	}
	req = httptest.NewRequest("DELETE", "/api/traffic/entries", nil)
	req.Header.Set("Authorization", "Bearer demo")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, req)
	if w.Code != http.StatusForbidden {
		t.Fatal("cross-site write")
	}
	call("DELETE", "entries", "", true, 204)
	call("GET", "entries/1", "", true, 404)
}
