package plugin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"fairway/internal/config"
)

// Пустой Package — удаление. Current связывает подтверждение с версией,
// которую администратор видел до замены.
type PackageChange struct {
	Name    string
	Current string
	Package *Package
	Enable  bool
	Approve bool
}
type packageJob struct {
	PackageChange
	editor *config.Editor
	done   chan error
}

// Смена файлов выполняется в том же цикле, что и сканирование каталога.
// После начала операции разрыв соединения с панелью не обрывает откат.
func (m *Manager) ChangePackage(ctx context.Context, editor *config.Editor, c PackageChange) error {
	if editor == nil || editor.Path == "" {
		return config.ErrNoEditor
	}
	job := packageJob{PackageChange: c, editor: editor, done: make(chan error, 1)}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case m.packages <- job:
	}
	return <-job.done
}

func (m *Manager) stopPlugin(name string) {
	m.mu.Lock()
	r := m.running[name]
	delete(m.running, name)
	m.publishHooks()
	m.mu.Unlock()
	if r != nil {
		r.stop()
	}
}

func (m *Manager) waitStarted(ctx context.Context, name string) error {
	m.mu.Lock()
	r := m.running[name]
	m.mu.Unlock()
	if r == nil {
		return errors.New("plugin not started")
	}
	timer := time.NewTimer(75 * time.Second)
	defer timer.Stop()
	poll := time.NewTicker(30 * time.Millisecond)
	defer poll.Stop()
	for {
		st := r.inst.snapshot()
		switch st.State {
		case StateRunning:
			if r.hooks == nil || r.hooks.ready() {
				return nil
			}
		case StateFailed:
			return errors.New(st.Error)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-timer.C:
			return errors.New("plugin startup timed out")
		case <-poll.C:
		}
	}
}

func pluginEntry(cfg *config.Config, name string) *config.Plugin {
	for i := range cfg.Plugins {
		if cfg.Plugins[i].Name == name {
			return &cfg.Plugins[i]
		}
	}
	return nil
}

func replaceEntry(editor *config.Editor, name string, expected, next *config.Plugin) error {
	_, err := editor.Edit(func(cfg *config.Config) error {
		current := pluginEntry(cfg, name)
		a, _ := json.Marshal(current)
		b, _ := json.Marshal(expected)
		if string(a) != string(b) {
			return errors.New("plugin settings changed, refresh and retry")
		}
		switch {
		case next == nil:
			cfg.Plugins = slices.DeleteFunc(cfg.Plugins, func(p config.Plugin) bool { return p.Name == name })
		case current == nil:
			cfg.Plugins = append(cfg.Plugins, *next)
		default:
			*current = *next
		}
		return nil
	})
	return err
}

// Служебные каталоги — на том же диске для Rename. Не следуем ссылкам.
func ensureFolder(path string) error {
	if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, fs.ErrExist) {
		return err
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("expected directory %s", path)
	}
	return nil
}

// CheckTarget вызывается до показа прав и повторно при установке.
func (p *Package) CheckTarget(current string, src *Source) error {
	if p.rollback {
		return nil
	}
	if p.Source == nil {
		return errors.New("missing package source")
	}
	if current != "" && !newer(p.Version, current) {
		return errors.New("select a newer version or use rollback")
	}
	if src != nil && !strings.EqualFold(src.Repo, p.Source.Repo) {
		return errors.New("plugin belongs to another repository")
	}
	return nil
}

func (m *Manager) changePackage(ctx context.Context, j packageJob) (err error) {
	name, p := j.Name, j.Package
	if !validName(name) || p != nil && p.Name != name {
		return errors.New("invalid plugin name")
	}
	if err = os.MkdirAll(m.Dir, 0700); err != nil {
		return err
	}
	work := filepath.Join(m.Dir, workDir)
	if err = ensureFolder(work); err != nil {
		return err
	}
	if err = ensureFolder(filepath.Join(work, "previous")); err != nil {
		return err
	}
	live, backup := filepath.Join(m.Dir, name), m.backupPath(name)
	old := pluginEntry(m.Host.Config(), name)
	_, statErr := os.Lstat(live)
	exists := statErr == nil
	if !exists && !errors.Is(statErr, fs.ErrNotExist) {
		return statErr
	}
	if exists {
		if err = checkFolder(live); err != nil {
			return err
		}
		mf, loadErr := LoadManifest(live)
		if loadErr != nil {
			if p != nil || j.Current != "" {
				return loadErr
			}
			if _, err = os.Lstat(filepath.Join(live, ManifestFile)); err != nil {
				return err
			}
		} else if mf.Version != j.Current {
			return errors.New("installed version changed, refresh and retry")
		}
	} else if j.Current != "" || p == nil && old == nil || p != nil && p.rollback {
		return errors.New("plugin is not installed")
	}
	var next *config.Plugin
	if p != nil {
		if err = p.CheckTarget(j.Current, sourceOf(live)); err != nil {
			return err
		}
		next = &config.Plugin{Name: name}
		if old != nil {
			*next = *old
		}
		next.Enabled = j.Enable
		if j.Enable && len(p.Permissions) > 0 && !j.Approve {
			return errors.New("confirm plugin permissions")
		}
		// Не переносим неиспользуемые разрешения на будущие версии.
		next.Granted = nil
		for _, perm := range p.Permissions {
			if j.Approve || old != nil && slices.Contains(old.Granted, string(perm)) {
				next.Granted = append(next.Granted, string(perm))
			}
		}
	}
	tmp, err := os.MkdirTemp(work, "transaction-")
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			if e := os.RemoveAll(tmp); e != nil {
				m.logf("plugin cleanup: %v", e)
			}
		}
	}()
	candidate := filepath.Join(tmp, "new")
	if p != nil {
		if err = p.write(candidate); err != nil {
			return err
		}
	}
	retired := filepath.Join(tmp, "previous")
	if _, e := os.Lstat(backup); e == nil {
		if err = checkFolder(backup); err != nil {
			return err
		}
		if err = os.Rename(backup, retired); err != nil {
			return err
		}
	} else if !errors.Is(e, fs.ErrNotExist) {
		return e
	}

	m.mu.Lock()
	wasRunning := m.running[name] != nil && m.running[name].inst.snapshot().State == StateRunning
	m.mu.Unlock()
	m.stopPlugin(name)
	moved, placed, edited := false, false, false
	defer func() {
		if err == nil {
			return
		}
		m.stopPlugin(name)
		// Не уничтожаем старый пакет, даже если восстановлению мешает ошибка диска.
		restore := func() error {
			if placed {
				if e := os.Rename(live, candidate); e != nil {
					return e
				}
			}
			if moved {
				if e := os.Rename(backup, live); e != nil {
					return e
				}
			}
			if _, e := os.Lstat(retired); e == nil {
				if e = os.Rename(retired, backup); e != nil {
					return e
				}
			}
			if edited {
				return replaceEntry(j.editor, name, next, old)
			}
			return nil
		}
		if e := restore(); e != nil {
			cleanup = false
			err = fmt.Errorf("%w; restore failed: %v (%s)", err, e, tmp)
			m.logf("%v", err)
			return
		}
		m.reconcile(ctx, m.Host.Config())
		if wasRunning && ctx.Err() == nil {
			if restartErr := m.waitStarted(ctx, name); restartErr != nil {
				err = fmt.Errorf("previous files restored, restart failed (%v): %w", restartErr, err)
				return
			}
		}
		if moved {
			err = fmt.Errorf("previous package restored: %w", err)
		}
	}()
	if exists {
		if err = os.Rename(live, backup); err != nil {
			return err
		}
		moved = true
	}
	if p != nil {
		if err = os.Rename(candidate, live); err != nil {
			return err
		}
		placed = true
	}
	if err = replaceEntry(j.editor, name, old, next); err != nil {
		return err
	}
	edited = true
	m.reconcile(ctx, m.Host.Config())
	if p == nil {
		if moved {
			if err = os.Rename(backup, filepath.Join(tmp, "removed")); err != nil {
				return err
			}
		}
		m.mu.Lock()
		delete(m.journals, name)
		m.mu.Unlock()
		return nil
	}
	if next.Enabled {
		return m.waitStarted(ctx, name)
	}
	return nil
}
