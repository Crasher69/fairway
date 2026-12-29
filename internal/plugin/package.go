package plugin

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/tetratelabs/wazero"
	"golang.org/x/mod/semver"
)

const (
	workDir    = ".fairway"
	sourceFile = ".fairway-source.json"
)

type Package struct {
	Manifest
	Source   *Source `json:"source,omitempty"`
	files    map[string][]byte
	rollback bool
}

func validName(s string) bool { return namePattern.MatchString(s) && filepath.IsLocal(s) }

func fileLimit(name string) int64 {
	switch name {
	case ManifestFile:
		return 256 << 10
	case ModuleFile:
		return 32 << 20
	case UIFile:
		return 2 << 20
	}
	return 0
}

// Из архива не извлекаются имена путей. Только три фиксированных файла
// внутри одного каталога, с ограничением как заявленного, так и реального размера.
func unpack(data []byte) (*Package, error) {
	if len(data) > maxArchive {
		return nil, errors.New("ZIP exceeds 16 MiB")
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, err
	}
	if len(zr.File) > 5 {
		return nil, errors.New("unexpected number of ZIP entries")
	}
	files := map[string][]byte{}
	folder := ""
	for _, z := range zr.File {
		root, path, ok := strings.Cut(z.Name, "/")
		if !ok || !validName(root) || folder != "" && folder != root {
			return nil, fmt.Errorf("invalid plugin directory %q", root)
		}
		folder = root
		if z.Mode().IsDir() && (path == "" || path == "ui/") && z.UncompressedSize64 == 0 {
			continue
		}
		limit := fileLimit(path)
		if !z.Mode().IsRegular() || limit == 0 || files[path] != nil || z.UncompressedSize64 > uint64(limit) {
			return nil, fmt.Errorf("unexpected, duplicate or oversized file %q", z.Name)
		}
		f, err := z.Open()
		if err != nil {
			return nil, err
		}
		b, err := readLimited(f, limit)
		f.Close()
		if err != nil {
			return nil, err
		}
		files[path] = b
	}
	p := &Package{files: files}
	if err := json.Unmarshal(files[ManifestFile], &p.Manifest); err != nil {
		return nil, fmt.Errorf("manifest.json: %w", err)
	}
	if err := p.Manifest.validate(); err != nil {
		return nil, err
	}
	if folder != p.Name || !semver.IsValid("v"+p.Version) || len(files[ModuleFile]) == 0 {
		return nil, errors.New("expected matching plugin directory, semantic version and plugin.wasm")
	}
	return p, nil
}

// Проверка ABI не запускает код до согласия администратора.
func (m *Manager) CheckPackage(ctx context.Context, p *Package) error {
	cfg := wazero.NewRuntimeConfig().WithMemoryLimitPages(memoryLimitPages).WithCloseOnContextDone(true)
	if m.Cache != nil {
		cfg = cfg.WithCompilationCache(m.Cache)
	}
	runtime := wazero.NewRuntimeWithConfig(ctx, cfg)
	defer runtime.Close(context.Background())
	compiled, err := runtime.CompileModule(ctx, p.files[ModuleFile])
	if err != nil {
		return fmt.Errorf("plugin.wasm: %w", err)
	}
	return checkExports(compiled)
}

func (p *Package) write(dir string) error {
	if err := os.Mkdir(dir, 0700); err != nil {
		return err
	}
	for _, name := range []string{ModuleFile, ManifestFile, UIFile} {
		b, ok := p.files[name]
		if !ok {
			continue
		}
		if name == UIFile {
			if err := os.Mkdir(filepath.Join(dir, "ui"), 0700); err != nil {
				return err
			}
		}
		if err := os.WriteFile(filepath.Join(dir, name), b, 0600); err != nil {
			return err
		}
	}
	if p.Source != nil {
		raw, err := json.Marshal(p.Source)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dir, sourceFile), raw, 0600)
	}
	return nil
}

func sourceOf(dir string) *Source {
	f, err := os.Open(filepath.Join(dir, sourceFile))
	if err != nil {
		return nil
	}
	defer f.Close()
	raw, err := readLimited(f, 4096)
	var src Source
	if err != nil || json.Unmarshal(raw, &src) != nil {
		return nil
	}
	repo, _, _, err := parseLink(src.URL)
	if err != nil || repo != src.Repo {
		return nil
	}
	return &src
}

// Не удаляем чужие файлы, если каталог установлен вручную и хранит ещё что-то.
func checkFolder(dir string) error {
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() && (rel == "." || rel == "ui") {
			return nil
		}
		if d.Type().IsRegular() && (fileLimit(rel) > 0 || rel == sourceFile) {
			return nil
		}
		return fmt.Errorf("unexpected file %q, manage this installation manually", rel)
	})
}

func (m *Manager) backupPath(name string) string {
	return filepath.Join(m.Dir, workDir, "previous", name)
}

func (m *Manager) Backup(name string) (*Package, error) {
	if !validName(name) {
		return nil, errors.New("invalid plugin name")
	}
	dir := m.backupPath(name)
	if err := checkFolder(dir); err != nil {
		return nil, err
	}
	mf, err := LoadManifest(dir)
	if err != nil {
		return nil, err
	}
	p := &Package{Manifest: *mf, Source: sourceOf(dir), rollback: true, files: map[string][]byte{}}
	for _, key := range []string{ManifestFile, ModuleFile, UIFile} {
		f, err := os.Open(filepath.Join(dir, key))
		if key == UIFile && errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		b, err := readLimited(f, fileLimit(key))
		f.Close()
		if err != nil {
			return nil, err
		}
		p.files[key] = b
	}
	return p, nil
}
