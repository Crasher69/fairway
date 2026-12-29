package mcpserver

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fairway/internal/forward"
	"fairway/internal/rating"
)

func TestBanProxy(t *testing.T) {
	p := panel(t)
	c := connect(t, p)
	for _, args := range []string{
		`{"domain":"example.com","proxy":"missing","duration":"2m","reason":"test"}`,
		`{"domain":"*.example.com","proxy":"a","duration":"2m","reason":"test"}`,
		`{"domain":"https://example.com/","proxy":"a","duration":"2m","reason":"test"}`,
		`{"domain":"example.com:443","proxy":"a","duration":"2m","reason":"test"}`,
		`{"domain":"example.com","proxy":"a","duration":"-1s","reason":"test"}`,
		`{"domain":"example.com","proxy":"a","duration":"0s","reason":"test"}`,
		`{"domain":"example.com","proxy":"a","duration":"1m","reason":"   "}`,
		`{"domain":"example.com","proxy":"a","duration":"1m"}`,
		`{"domain":"example.com","proxy":"a","duration":"1m","reason":"a\nb"}`,
	} {
		call(t, c, "ban_proxy", args, false)
	}
	if len(p.Ratings.Domains()) != 0 {
		t.Fatal("invalid input created ratings")
	}
	out := call(t, c, "ban_proxy", `{"domain":"EXAMPLE.COM.","proxy":"a","duration":"30m","reason":"Проверка"}`, true)
	if !strings.Contains(out, `"ban_source":"manual"`) || !strings.Contains(out, "Проверка") {
		t.Fatal(out)
	}
	d := p.Diagnostics()
	domain := d.Domain("example.com")
	if len(domain.Proxies) != 1 || domain.Proxies[0].Share != 0 || domain.Proxies[0].Fallback || time.Until(domain.Proxies[0].BannedUntil) < 29*time.Minute {
		t.Fatal(domain)
	}
	if !strings.Contains(call(t, c, "get_proxy", `{"proxy":"id-a"}`, true), `"ban_source":"manual"`) {
		t.Fatal("get_proxy")
	}
	p.Ratings.BanDuration = func(string) time.Duration { return time.Hour }
	p.Ratings.Observe(forward.Sample{Domain: "example.com", ProxyID: "id-a", Status: 407})
	if v := d.Domains()[0]; v.Banned != 1 || v.ManualBans != 1 || v.AutomaticBans != 1 {
		t.Fatal(v)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/domains/example.com/unban/id-a?source=manual", nil)
	req.Header.Set("Authorization", "Bearer "+p.Token)
	w := httptest.NewRecorder()
	p.Handler().ServeHTTP(w, req)
	if w.Code != 200 || d.Domain("example.com").Proxies[0].BanSource != rating.Automatic {
		t.Fatal(w.Body.String())
	}
	call(t, c, "ban_proxy", `{"domain":"example.com","proxy":"id-a","duration":"10m","reason":"again"}`, true)
	call(t, c, "unban_proxy", `{"domain":"example.com","proxy":"a","source":"automatic"}`, true)
	if !p.Ratings.ManuallyBanned("example.com", "id-a") {
		t.Fatal("manual ban lost")
	}
	call(t, c, "unban_proxy", `{"domain":"example.com","proxy":"id-a"}`, true)
	if d.Domain("example.com").Proxies[0].Banned {
		t.Fatal("unban failed")
	}
	call(t, c, "add_proxy", `{"name":"other","url":"http://127.0.0.1:8889"}`, true)
	call(t, c, "ban_proxy", `{"domain":"example.com","proxy":"other","duration":"10m","reason":"not in list"}`, false)
}
