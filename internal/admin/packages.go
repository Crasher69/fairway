package admin

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"sync"
	"time"

	"fairway/internal/config"
	"fairway/internal/plugin"
)

type pendingPackage struct {
	change  plugin.PackageChange
	expires time.Time
}

// Непрозрачный одноразовый идентификатор связывает подтверждение с уже
// проверенными байтами. Между просмотром и установкой загрузка не повторяется.
type packagePanel struct {
	*Server
	registry  *plugin.Registry
	preparing sync.Mutex
	mu        sync.Mutex
	pending   map[string]pendingPackage
}

func (s *Server) packageRoutes(mux *http.ServeMux) {
	p := &packagePanel{Server: s, registry: plugin.NewRegistry(), pending: map[string]pendingPackage{}}
	guard := http.NewCrossOriginProtection()
	for pattern, fn := range map[string]http.HandlerFunc{
		"GET /api/plugins/catalog":   p.catalog,
		"POST /api/plugins/preview":  p.preview,
		"POST /api/plugins/install":  p.install,
		"DELETE /api/plugins/{name}": p.remove,
	} {
		mux.Handle(pattern, guard.Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			if s.Plugins == nil || s.Editor == nil || s.Editor.Path == "" {
				http.Error(w, config.ErrNoEditor.Error(), http.StatusNotImplemented)
				return
			}
			fn(w, r)
		})))
	}
}

func (p *packagePanel) catalog(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	writeJSON(w, p.registry.Catalog(ctx, p.Plugins.Plugins(), r.URL.Query().Get("refresh") == "1"))
}

func (p *packagePanel) preview(w http.ResponseWriter, r *http.Request) {
	var in struct {
		URL      string `json:"url"`
		Rollback string `json:"rollback"`
		Expected string `json:"expected"`
	}
	if !decode(w, r, &in) {
		return
	}
	if (in.URL == "") == (in.Rollback == "") {
		http.Error(w, "specify url or rollback", 400)
		return
	}
	if !p.preparing.TryLock() {
		http.Error(w, "another preview is in progress", 409)
		return
	}
	defer p.preparing.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	var pack *plugin.Package
	var err error
	if in.Rollback != "" {
		if !p.pluginEdits.TryLock() {
			http.Error(w, "another plugin operation is in progress", 409)
			return
		}
		pack, err = p.Plugins.Backup(in.Rollback)
		p.pluginEdits.Unlock()
	} else {
		pack, err = p.registry.Download(ctx, in.URL)
	}
	if err == nil && in.Expected != "" && pack.Name != in.Expected {
		err = errors.New("unexpected plugin name")
	}
	if err == nil {
		err = p.Plugins.CheckPackage(ctx, pack)
	}
	if err != nil {
		http.Error(w, err.Error(), 422)
		return
	}
	change := plugin.PackageChange{Name: pack.Name, Package: pack}
	for _, st := range p.Plugins.Plugins() {
		if st.Name != pack.Name {
			continue
		}
		if err := pack.CheckTarget(st.Version, st.Source); err != nil {
			http.Error(w, err.Error(), 409)
			return
		}
		change.Current = st.Version
		change.Enable = st.Enabled && st.Version != ""
	}
	key := rand.Text()
	p.mu.Lock()
	if len(p.pending) >= 3 {
		oldest := ""
		for k, v := range p.pending {
			if oldest == "" || v.expires.Before(p.pending[oldest].expires) {
				oldest = k
			}
		}
		delete(p.pending, oldest)
	}
	p.pending[key] = pendingPackage{change, time.Now().Add(5 * time.Minute)}
	p.mu.Unlock()
	time.AfterFunc(5*time.Minute, func() { p.mu.Lock(); delete(p.pending, key); p.mu.Unlock() })
	writeJSON(w, map[string]any{"token": key, "package": pack, "current": change.Current, "enabled": change.Enable, "rollback": in.Rollback != ""})
}

func (p *packagePanel) install(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token   string `json:"token"`
		Enable  bool   `json:"enable"`
		Approve bool   `json:"approve_permissions"`
	}
	if !decode(w, r, &in) {
		return
	}
	p.mu.Lock()
	entry, ok := p.pending[in.Token]
	delete(p.pending, in.Token)
	p.mu.Unlock()
	if !ok || time.Now().After(entry.expires) {
		http.Error(w, "preview expired, check package again", 409)
		return
	}
	change := entry.change
	change.Enable, change.Approve = in.Enable, in.Approve
	p.apply(w, r, change)
}

func (p *packagePanel) remove(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Current string `json:"current"`
	}
	if !decode(w, r, &in) {
		return
	}
	p.apply(w, r, plugin.PackageChange{Name: r.PathValue("name"), Current: in.Current})
}

func (p *packagePanel) apply(w http.ResponseWriter, r *http.Request, change plugin.PackageChange) {
	if !p.pluginEdits.TryLock() {
		http.Error(w, "another plugin operation is in progress", 409)
		return
	}
	defer p.pluginEdits.Unlock()
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()
	if err := p.Plugins.ChangePackage(ctx, p.Editor, change); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	writeJSON(w, p.pluginViews())
}
