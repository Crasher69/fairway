package admin

import (
	"net/http"
	"strings"
	"testing"

	"fairway/internal/plugin"
)

func TestPackageRoutesRequireAdmin(t *testing.T) {
	_, ts := newTestServer(t, "private")
	for path, method := range map[string]string{
		"catalog": "GET", "preview": "POST", "install": "POST", "sample": "DELETE",
	} {
		if status, _ := send(t, method, ts.URL+"/api/plugins/"+path, nil); status != http.StatusUnauthorized {
			t.Fatal(path, status)
		}
	}
}

func TestPackageRoutes(t *testing.T) {
	e := newEditable(t)
	withPlugins(t, e)
	waitPlugin(t, e.url, func(v pluginView) bool { return v.State == plugin.StateDisabled })
	base := e.url + "/api/plugins/"
	for _, tc := range []struct {
		method, path string
		body         any
		status       int
	}{
		{"POST", "preview", map[string]string{"url": "http://127.0.0.1:7771/plugin.zip"}, 422},
		{"POST", "preview", map[string]string{"rollback": ".."}, 422},
		{"POST", "install", map[string]string{"token": "expired"}, 409},
		{"POST", "install", map[string]string{"url": "file:///plugin.zip"}, 400},
		{"DELETE", "demo", map[string]string{"current": "other"}, 409},
	} {
		if code, body := send(t, tc.method, base+tc.path, tc.body); code != tc.status {
			t.Fatalf("%s: %d %s", tc.path, code, body)
		}
	}
	req, _ := http.NewRequest("DELETE", base+"demo", strings.NewReader(`{"current":"1.2.3"}`))
	req.Header.Set("Origin", "https://other.invalid")
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatal(resp.StatusCode)
	}
	if code, body := send(t, "DELETE", base+"demo", map[string]string{"current": "1.2.3"}); code != http.StatusOK {
		t.Fatal(code, body)
	}
	if len(getPlugins(t, e.url).Plugins) != 0 {
		t.Fatal("plugin still installed")
	}
}
