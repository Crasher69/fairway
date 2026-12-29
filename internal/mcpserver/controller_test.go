package mcpserver

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"fairway/internal/config"
)

func TestPanelControlsMCP(t *testing.T) {
	p := panel(t)
	dir := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	ctl := Attach(t.Context(), p, logger, dir, "")
	api := p.Handler()
	put := func(body string, auth bool, origin string, want int) {
		t.Helper()
		req := httptest.NewRequest("PUT", "http://localhost/api/mcp", strings.NewReader(body))
		if auth {
			req.Header.Set("Authorization", "Bearer "+p.Token)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		out := httptest.NewRecorder()
		api.ServeHTTP(out, req)
		if out.Code != want {
			t.Fatalf("status %d: %s", out.Code, out.Body.String())
		}
	}
	const enable = `{"enabled":true,"address":"127.0.0.1:0"}`
	put(enable, false, "", 401)
	put(enable, true, "https://other.example", 403)
	put(`{"enabled":true,"address":"203.0.113.1:7772"}`, true, "", 400)
	if ctl.Status().Enabled {
		t.Fatal("MCP should be off")
	}
	put(enable, true, "", 200)
	addr := ctl.Status().Address
	if !ctl.Status().Enabled || p.Diagnostics().Overview().MCPAddr != addr {
		t.Fatal(ctl.Status())
	}
	client := &http.Client{Timeout: 2 * time.Second}
	defer client.CloseIdleConnections()
	res, err := client.Get("http://" + addr + "/api/mcp")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 404 {
		t.Fatal("MCP listener exposed panel route")
	}
	for _, command := range []string{"plugin_update", "plugin_call", "panel_password", "mcp"} {
		if _, err := p.Commands().Run(t.Context(), command, "demo", nil); err == nil {
			t.Fatalf("unexpected command %s", command)
		}
	}
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	if err := ctl.Set(true, busy.Addr().String()); err == nil || ctl.Status().Address != addr || !ctl.Status().Enabled {
		t.Fatal("failed bind disrupted running server")
	}
	put(`{"enabled":false}`, true, "", 200)
	if ctl.Status().Enabled || p.Diagnostics().Overview().MCPAddr != "" {
		t.Fatal(ctl.Status())
	}
	if resp, err := client.Get("http://" + addr + "/mcp"); err == nil {
		resp.Body.Close()
		t.Fatal("listener survived shutdown")
	}
	// Повторный запуск со старым флагом не должен отменять отключение.
	restarted := Attach(t.Context(), panel(t), logger, dir, "127.0.0.1:0")
	if st := restarted.Status(); st.Enabled || st.Address != addr || st.Error != "" {
		t.Fatal(st)
	}
	if err := restarted.Set(true, ""); err != nil {
		t.Fatal(err)
	}
	if !restarted.Status().Enabled || restarted.Status().Address != addr {
		t.Fatal(restarted.Status())
	}
	locked := Attach(t.Context(), panel(t), logger, dir, "off")
	if !locked.Status().Locked || locked.Set(true, "127.0.0.1:0") == nil {
		t.Fatal("startup lock ignored")
	}
}

func TestMCPRestartAndCancellation(t *testing.T) {
	dir := t.TempDir()
	logger := log.New(io.Discard, "", 0)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	first := Attach(ctx, panel(t), logger, dir, "")
	if err := first.Set(true, "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	addr := first.Status().Address
	cancel()
	deadline := time.Now().Add(2 * time.Second)
	for first.Status().Enabled && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	second := Attach(t.Context(), panel(t), logger, dir, "")
	if st := second.Status(); !st.Enabled || st.Address != addr {
		t.Fatal(st)
	}
}

func TestRestrictedReload(t *testing.T) {
	p := panel(t)
	c := connect(t, p)
	for _, change := range []func(*config.Config){
		func(cfg *config.Config) { cfg.AdminPassword = "modified" },
		func(cfg *config.Config) { cfg.Plugins = []config.Plugin{{Name: "demo", Enabled: true}} },
	} {
		next := p.Config().Clone()
		change(next)
		if err := next.Save(p.Editor.Path); err != nil {
			t.Fatal(err)
		}
		call(t, c, "reload_config", "{}", false)
		if p.Config().AdminPassword != "" || len(p.Config().Plugins) != 0 {
			t.Fatal("protected changes applied")
		}
	}
}
