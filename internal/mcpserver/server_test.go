package mcpserver

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"fairway/internal/admin"
	"fairway/internal/config"
	"fairway/internal/forward"
	"fairway/internal/proxypool"
	"fairway/internal/rating"
	"fairway/internal/stats"
	"fairway/internal/traffic"
)

const sampleConfig = `{
 "defaults":{"list":"main"},
 "proxies":[{"id":"id-a","name":"a","url":"http://127.0.0.1:8888"}],
 "lists":[{"name":"main","proxies":["id-a"]},{"name":"other","proxies":["id-a"]}],
 "domains":[{"pattern":"example.com","list":"main","mitm":true}]
}`

func panel(t *testing.T) *admin.Server {
	t.Helper()
	cfg, err := config.Parse([]byte(sampleConfig))
	if err != nil {
		t.Fatal(err)
	}
	pool, err := proxypool.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var live atomic.Pointer[config.Config]
	live.Store(cfg)
	editor := &config.Editor{Path: filepath.Join(t.TempDir(), "config.json"), Current: live.Load, Apply: func(c *config.Config) error {
		if err := pool.Apply(c); err != nil {
			return err
		}
		live.Store(c)
		return nil
	}}
	if err := cfg.Save(editor.Path); err != nil {
		t.Fatal(err)
	}
	return &admin.Server{Config: live.Load, Editor: editor, Pool: pool, Version: "test", Token: "not-shared", Started: time.Now(), Ratings: rating.NewRegistry(), Recorder: stats.New(10), Traffic: new(traffic.Recorder)}
}

func connect(t *testing.T, p *admin.Server) *mcp.ClientSession {
	t.Helper()
	ts := httptest.NewServer(Handler(p, nil))
	t.Cleanup(ts.Close)
	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1.0.0"}, nil)
	cs, err := c.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: ts.URL + "/mcp"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cs.Close() })
	return cs
}

func call(t *testing.T, c *mcp.ClientSession, name, args string, ok bool) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	r, err := c.CallTool(ctx, &mcp.CallToolParams{Name: name, Arguments: json.RawMessage(args)})
	if err != nil {
		if ok || ctx.Err() != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return err.Error()
	}
	if ok == r.IsError || ok && r.StructuredContent == nil {
		t.Fatalf("%s: %+v", name, r.Content[0])
	}
	b, err := json.Marshal(r.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestAdminTools(t *testing.T) {
	p := panel(t)
	c := connect(t, p)
	list, err := c.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	tools := map[string]bool{}
	for _, v := range list.Tools {
		tools[v.Name] = v.Annotations != nil && v.Annotations.ReadOnlyHint
	}
	if !tools["get_config"] || tools["save_list"] || !tools["get_request_trace"] {
		t.Fatal(tools)
	}
	for _, name := range []string{"save_domain", "delete_domain", "set_domain_list", "edit_config", "update_plugin", "call_plugin", "set_panel_password", "set_mcp", "set_mcp_enabled"} {
		if _, ok := tools[name]; ok {
			t.Fatal(name)
		}
	}
	for _, name := range []string{"fairway_overview", "get_config", "list_proxies", "list_domains", "list_plugins"} {
		if strings.Contains(call(t, c, name, "{}", true), p.Token) {
			t.Fatal("panel token leaked")
		}
	}
	call(t, c, "add_proxy", `{"name":"b","url":"http://localhost:9000"}`, true)
	call(t, c, "bulk_proxies", `{"names":["b"],"action":"add_to_list","list":"main"}`, true)
	call(t, c, "set_domain_options", `{"pattern":"example.com","options":{"mitm":false,"response_timeout":"12s"}}`, true)
	call(t, c, "set_defaults", `{"options":{"max_conns_per_proxy":3}}`, true)
	call(t, c, "get_domain", `{"domain":"example.com"}`, true)
	call(t, c, "get_proxy", `{"proxy":"a"}`, true)
	call(t, c, "update_plugin", `{"name":"demo","enabled":false,"settings":{"flag":true}}`, false)
	call(t, c, "set_proxy_auth", `{"enabled":true,"users":[{"login":"test","password":"demo"}]}`, true)
	call(t, c, "import_proxies", `{"text":"http://127.0.0.1:8001","prefix":"demo"}`, true)
	if !p.Config().ProxyAuth.Enabled || len(p.Config().Plugins) != 0 || len(p.Config().Proxies) != 3 {
		t.Fatal("admin tool changes missing")
	}
	cfg := p.Config()
	if len(cfg.Lists[0].Proxies) != 2 || cfg.Domains[0].MITM == nil || *cfg.Domains[0].MITM || cfg.Domains[0].ResponseTimeout.Duration() != 12*time.Second || cfg.Defaults.MaxConnsPerProxy != 3 {
		t.Fatal(cfg)
	}
	call(t, c, "update_list", `{"name":"other","list":{"name":"spare","proxies":["id-a"]}}`, true)
	call(t, c, "reload_config", "{}", true)
	before, _ := os.ReadFile(p.Editor.Path)
	call(t, c, "set_domain_options", `{"pattern":"example.com","list":"spare"}`, false)
	call(t, c, "set_domain_options", `{"pattern":"example.com","options":{"list":"spare"}}`, false)
	call(t, c, "set_defaults", `{"list":"spare"}`, false)
	call(t, c, "update_list", `{"name":"main","list":{"name":"renamed","proxies":["id-a"]}}`, false)
	call(t, c, "delete_list", `{"name":"main"}`, false)
	after, _ := os.ReadFile(p.Editor.Path)
	if string(before) != string(after) {
		t.Fatal("blocked edits changed file")
	}
	altered := strings.ReplaceAll(sampleConfig, `"list":"main"`, `"list":"other"`)
	if err := os.WriteFile(p.Editor.Path, []byte(altered), 0600); err != nil {
		t.Fatal(err)
	}
	call(t, c, "reload_config", "{}", false)
	if p.Config().Domains[0].List != "main" || p.Config().Defaults.List != "main" {
		t.Fatal("binding changed")
	}
}

func TestTraceAndTraffic(t *testing.T) {
	p := panel(t)
	c := connect(t, p)
	sample := forward.Sample{Domain: "example.com", TraceID: "xyz", Attempt: 1, Upstream: "a", ProxyID: "id-a", Status: 403}
	p.Recorder.Observe(sample)
	p.Ratings.BanDuration = func(string) time.Duration { return time.Minute }
	for range 3 {
		p.Ratings.Observe(sample)
	}
	if out := call(t, c, "get_proxy", `{"proxy":"a"}`, true); !strings.Contains(out, `"banned":true`) {
		t.Fatal(out)
	}
	if out := call(t, c, "unban_proxy", `{"proxy":"a","domain":"EXAMPLE.COM."}`, true); !strings.Contains(out, `"banned":false`) {
		t.Fatal(out)
	}
	call(t, c, "get_timeline", `{"domain":"example.com"}`, true)
	call(t, c, "get_request_trace", `{"trace_id":"xyz"}`, true)
	call(t, c, "set_recording", `{"enabled":true,"filter":{"domain":"example.com"}}`, true)
	req := httptest.NewRequest("GET", "http://example.com/abc", nil)
	capture := p.Traffic.Begin(req, "example.com", "example.com:80")
	capture.SetTraceID("xyz")
	req.Header.Set("X-Rule", "after")
	capture.Changed("header-rules", "request", "headers")
	capture.AfterRequest(req)
	resp := &http.Response{StatusCode: 200, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("привет")), ContentLength: 12}
	resp.Header.Set("X-Origin", "before")
	capture.BeforeResponse(resp)
	resp.Header.Del("X-Origin")
	capture.Changed("header-rules", "response", "headers")
	capture.Response(resp)
	io.ReadAll(resp.Body)
	go func() {
		time.Sleep(50 * time.Millisecond)
		capture.Finish("b", 0, 0, 12, nil)
	}()
	if out := call(t, c, "search_traffic", `{"wait_seconds":2,"filter":{"scope":"trace_id","include":"xyz"}}`, true); !strings.Contains(out, `"trace_id":"xyz"`) {
		t.Fatal(out)
	}
	sample.Attempt = 2
	sample.Status = 200
	p.Recorder.Observe(sample)
	for _, tc := range []struct{ name, input, contains string }{
		{"get_request_trace", `{"trace_id":"xyz"}`, `"exchange"`},
		{"search_traffic", `{"filter":{"include":"привет","trace_id":"xyz"},"since":"1m"}`, `"trace_id":"xyz"`},
		{"search_traffic", `{"filter":{"exclude":"привет"}}`, `"items":[]`},
		{"search_traffic", `{"after":1}`, `"items":[]`},
		{"get_exchange", `{"id":1,"parts":["response.body"],"limit":5}`, `"next_offset":4`},
		{"get_exchange", `{"id":1,"raw":true}`, `"encoding":"base64"`},
		{"get_exchange", `{"id":1}`, `"plugin":"header-rules"`},
		{"get_exchange", `{"id":1,"parts":["request_after.headers"]}`, `"X-Rule":["after"]`},
		{"get_exchange", `{"id":1,"parts":["response_before.headers"]}`, `"X-Origin":["before"]`},
		{"get_exchange", `{"id":1,"parts":["response_before.body"],"limit":5}`, `"next_offset":4`},
		{"search_traffic", `{"filter":{"plugin":"header-rules","scope":"headers","include":"after before"}}`, `"modified":true`},
		{"search_traffic", `{"filter":{"plugin":"other"}}`, `"items":[]`},
	} {
		if out := call(t, c, tc.name, tc.input, true); !strings.Contains(out, tc.contains) {
			t.Fatalf("%s: %s", tc.name, out)
		}
	}
	tr, err := p.Diagnostics().Trace(t.Context(), "xyz")
	if err != nil || len(tr.Attempts) != 2 || tr.Attempts[0].Attempt != 1 || tr.Attempts[1].Attempt != 2 || tr.MissingStart {
		t.Fatal(tr, err)
	}
	call(t, c, "clear_traffic", "{}", true)
	call(t, c, "get_exchange", `{"id":1}`, false)
	call(t, c, "get_request_trace", `{"trace_id":"xyz"}`, true)
}

func TestNetworkBoundary(t *testing.T) {
	h := Handler(panel(t), nil)
	for _, tc := range []struct {
		peer, origin, path string
		want               int
	}{
		{"203.0.113.1:101", "", "/mcp", 403}, {"127.0.0.1:102", "https://example.com", "/mcp", 403}, {"192.168.1.1:103", "", "/api/config", 404},
	} {
		r := httptest.NewRequest("POST", tc.path, nil)
		r.RemoteAddr = tc.peer
		if tc.origin != "" {
			r.Header.Set("Origin", tc.origin)
		}
		r.Header.Set("X-Forwarded-For", "127.0.0.1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Fatal(w.Code)
		}
	}
}
