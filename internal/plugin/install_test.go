package plugin

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"fairway/internal/config"
)

func packageZip(t *testing.T, version, extra string, mode os.FileMode) []byte {
	t.Helper()
	buf := new(bytes.Buffer)
	z := zip.NewWriter(buf)
	for _, file := range []struct{ name, data string }{
		{"sample/", ""}, {"sample/manifest.json", fmt.Sprintf(`{"name":"sample","version":%q,"kind":"base"}`, version)},
		{"sample/plugin.wasm", "dummy"}, {"sample/ui/", ""}, {extra, "test"},
	} {
		if file.name == "" {
			continue
		}
		h := &zip.FileHeader{Name: file.name}
		if file.name == extra {
			h.SetMode(mode)
		}
		w, err := z.CreateHeader(h)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = w.Write([]byte(file.data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestPackageLimits(t *testing.T) {
	for _, path := range []string{"../plugin.wasm", "sample/../file", "sample/extra", "sample/plugin.wasm", "other/ui/index.html", "sample/..\\manifest.json", "/etc/passwd"} {
		if _, err := unpack(packageZip(t, "1.0.0", path, 0600)); err == nil {
			t.Error(path)
		}
	}
	if _, err := unpack(packageZip(t, "1.0.0", "sample/ui/index.html", os.ModeSymlink)); err == nil {
		t.Fatal("symlink accepted")
	}
	if _, err := readLimited(strings.NewReader("1234"), 3); err == nil {
		t.Fatal("read limit")
	}
	if _, err := unpack(packageZip(t, "bad", "", 0)); err == nil {
		t.Fatal("version")
	}
	if _, err := unpack(packageZip(t, "1.0.0", "sample/ui/index.html", 0600)); err != nil {
		t.Fatal(err)
	}
}

func TestRegistry(t *testing.T) {
	for _, raw := range []string{"https://localhost/a/b/releases/download/x/y.zip", "http://github.com/x/y/releases/download/a/b.zip", "https://github.com/a/b/releases/download/../x.zip", "https://github.com/a/b/releases/download/v1/p.zip?x", "https://github.com@other.test/a/b/releases/download/v/a.zip"} {
		if _, _, _, err := parseLink(raw); err == nil {
			t.Fatal(raw)
		}
	}
	for _, raw := range []string{"http://github.com", "https://github.com:9000", "https://github.com.example.com", "https://user@github.com", "https://127.0.0.1"} {
		u, _ := url.Parse(raw)
		if allowedDownload(u) {
			t.Fatal(raw)
		}
	}
	g := NewRegistry()
	archive := packageZip(t, "1.10.0", "sample/ui/index.html", 0600)
	asset := func(v string) string {
		return fmt.Sprintf(`{"tag_name":"sample-v%[1]s","assets":[{"name":"sample-%[1]s.zip","browser_download_url":"https://github.com/Crasher69/fairway-plugins/releases/download/sample-v%[1]s/sample-%[1]s.zip","digest":"sha256:%[2]x","size":%[3]d}]}`, v, sha256.Sum256(archive), len(archive))
	}
	calls := 0
	current := asset("1.10.0")
	g.fetch = func(_ context.Context, link string, n int64) ([]byte, error) {
		switch {
		case strings.Contains(link, "?per_page="):
			calls++
			return []byte("[" + asset("1.9.9") + "," + current + "," + strings.Replace(asset("2.0.0"), "{", `{"prerelease":true,`, 1) + "]"), nil
		case strings.Contains(link, "/releases/tags/"):
			return []byte(current), nil
		case strings.HasPrefix(link, "https://raw."):
			return []byte(`{"name":"sample","version":"1.10.0","title":"Sample"}`), nil
		default:
			return archive, nil
		}
	}
	for _, refresh := range []bool{false, false, true} {
		c := g.Catalog(t.Context(), []Status{{Name: "sample", Version: "1.9.9"}}, refresh)
		if len(c.Items) != 1 || !c.Items[0].Update || c.Items[0].Title != "Sample" || c.Items[0].Version != "1.10.0" {
			t.Fatal(c)
		}
	}
	if calls != 2 {
		t.Fatal(calls)
	}
	link := "https://github.com/Crasher69/fairway-plugins/releases/download/sample-v1.10.0/sample-1.10.0.zip"
	if pkg, err := g.Download(t.Context(), link); err != nil || pkg.Name != "sample" {
		t.Fatal(err)
	}
	archive[0] ^= 1
	if _, err := g.Download(t.Context(), link); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Fatal(err)
	}
}

func testPackage(t *testing.T, version string) *Package {
	t.Helper()
	wasm, err := os.ReadFile(testWasm)
	if err != nil {
		t.Fatal(err)
	}
	mf := Manifest{Name: "sample", Version: version, Kind: KindBase, Permissions: []Permission{ConfigRead}}
	data, _ := json.Marshal(mf)
	src := &Source{Repo: official, URL: "https://github.com/" + official + "/releases/download/sample-v" + version + "/sample-" + version + ".zip"}
	return &Package{Manifest: mf, Source: src, files: map[string][]byte{ModuleFile: wasm, ManifestFile: data, UIFile: []byte(version)}}
}

func TestPackageLifecycle(t *testing.T) {
	e := newEnv(t)
	m := e.manager
	change := func(version string, p *Package, enable, approve bool) error {
		return m.ChangePackage(t.Context(), e.editor, PackageChange{Name: "sample", Current: version, Package: p, Enable: enable, Approve: approve})
	}
	first := testPackage(t, "1.0.0")
	if err := m.CheckPackage(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	if err := change("", first, true, false); err == nil {
		t.Fatal("unapproved permissions")
	}
	if err := change("", first, true, true); err != nil {
		t.Fatal(err)
	}
	e.setPlugins(config.Plugin{Name: "sample", Enabled: true, Granted: []string{"config.read"}, Settings: settings(map[string]any{"greeting": "saved"})})
	e.waitLog("hello saved")
	second := testPackage(t, "2.0.0")
	if err := change("1.0.0", second, true, true); err != nil {
		t.Fatal(err)
	}
	check := func(want, previous string) {
		t.Helper()
		st := e.waitState("sample", StateRunning)
		if st.Version != want || st.Previous != previous || st.Source == nil || st.Source.Repo != official {
			t.Fatal(st)
		}
		ui, err := m.UI("sample")
		if err != nil || string(ui) != want {
			t.Fatal(string(ui), err)
		}
		cfg, err := config.Load(e.editor.Path)
		if err != nil || len(cfg.Plugins) != 1 || !strings.Contains(string(cfg.Plugins[0].Settings), "saved") || !cfg.Plugins[0].Enabled || len(cfg.Plugins[0].Granted) != 1 {
			t.Fatal("lost plugin settings", err)
		}
	}
	check("2.0.0", "1.0.0")
	if err := change("1.0.0", second, true, true); err == nil {
		t.Fatal("stale confirmation")
	}
	third := testPackage(t, "3.0.0")
	third.Source.Repo = "different/repo"
	if err := change("2.0.0", third, true, true); err == nil {
		t.Fatal("source replaced")
	}
	third.Source.Repo = official
	third.files[ModuleFile] = []byte("invalid")
	if err := m.CheckPackage(t.Context(), third); err == nil {
		t.Fatal("invalid module accepted")
	}
	if err := change("2.0.0", third, true, true); err == nil || !strings.Contains(err.Error(), "restored") {
		t.Fatal(err)
	}
	check("2.0.0", "1.0.0")
	prev, err := m.Backup("sample")
	if err != nil {
		t.Fatal(err)
	}
	if err = change("2.0.0", prev, true, true); err != nil {
		t.Fatal(err)
	}
	check("1.0.0", "2.0.0")
	e.editor.Write = func(func() error) error { return errors.New("disk full") }
	if err = change("1.0.0", nil, false, false); err == nil {
		t.Fatal("delete must fail")
	}
	e.editor.Write = nil
	check("1.0.0", "2.0.0")
	if err = change("1.0.0", nil, false, false); err != nil {
		t.Fatal(err)
	}
	if len(m.Plugins()) != 0 || len(m.Host.Config().Plugins) != 0 {
		t.Fatal(m.Plugins())
	}
	for _, dir := range []string{filepath.Join(m.Dir, "sample"), m.backupPath("sample")} {
		if _, err := os.Stat(dir); !os.IsNotExist(err) {
			t.Fatal(dir, err)
		}
	}
}

func TestPackageProtectsExistingFiles(t *testing.T) {
	e := newEnv(t)
	e.install("sample", manifest("sample", nil))
	extra := filepath.Join(e.dir, "sample", "notes.txt")
	if err := os.WriteFile(extra, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"sample", "..", "../sample", ".fairway"} {
		if err := e.manager.ChangePackage(t.Context(), e.editor, PackageChange{Name: name, Current: "1.0.0"}); err == nil {
			t.Fatal(name)
		}
	}
	if _, err := os.Stat(extra); err != nil {
		t.Fatal(err)
	}
}

// Обе версии проходят проверку WASM. У новой нет разрешения schedule,
// поэтому init не сможет применить старые настройки таймера.
func TestPackageRestoresRunningPluginOnInitError(t *testing.T) {
	e := newEnv(t)
	e.install("sample", manifest("sample", []Permission{Schedule}))
	e.setPlugins(config.Plugin{Name: "sample", Enabled: true, Granted: []string{"schedule"}, Settings: settings(map[string]string{"tick": "10m"})})
	e.waitState("sample", StateRunning)
	next := testPackage(t, "2.0.0")
	if err := e.manager.CheckPackage(t.Context(), next); err != nil {
		t.Fatal(err)
	}
	err := e.manager.ChangePackage(t.Context(), e.editor, PackageChange{Name: "sample", Package: next, Current: "1.0.0", Enable: true, Approve: true})
	if err == nil || !strings.Contains(err.Error(), "schedule.every") || !strings.Contains(err.Error(), "restored") {
		t.Fatal(err)
	}
	st := e.waitState("sample", StateRunning)
	if st.Version != "1.0.0" || st.Previous != "" || st.Source != nil {
		t.Fatal(st)
	}
	cfg, err := config.Load(e.editor.Path)
	if err != nil || len(cfg.Plugins) != 1 || len(cfg.Plugins[0].Granted) != 1 || cfg.Plugins[0].Granted[0] != "schedule" {
		t.Fatal(cfg, err)
	}
}
