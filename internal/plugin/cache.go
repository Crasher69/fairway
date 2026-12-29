package plugin

import (
	"encoding/json"
	"errors"
	"net/http"
	"path/filepath"

	"fairway/internal/httpcache"
)

func (m *Manager) HasCache(domain string) bool {
	for _, p := range m.matching(domain, func(h *Hooks) bool { return h.Cache }) {
		if p.ready() {
			return true
		}
	}
	return false
}

// Cache policy runs after all request editors, regardless of plugin name.
func (m *Manager) BeginCache(domain string, r *http.Request) (*httpcache.Exchange, *http.Response) {
	var skipped *httpcache.Exchange
	for _, p := range m.matching(domain, func(h *Hooks) bool { return h.Cache }) {
		skipped = &httpcache.Exchange{Info: httpcache.Info{State: "BYPASS", Reason: "no matching rule"}}
		params, _ := json.Marshal(map[string]string{"url": displayURL(r.URL), "method": r.Method})
		reply, err := p.invoke(guestMessage{Type: messageCall, Method: "cache.plan", Params: params})
		if err != nil {
			skipped.Info.Reason = "policy unavailable"
			p.noteError("cache.plan", err)
			continue
		}
		if reply == nil || reply.Cache == nil {
			continue
		}
		store, err := m.store(p.name)
		if err != nil {
			skipped.Info.Reason = "disk unavailable"
			p.noteError("cache", err)
			continue
		}
		return store.Begin(*reply.Cache, r)
	}
	return skipped, nil
}

// Reuse the same index and in-flight locks across plugin settings reloads.
func (m *Manager) store(name string) (*httpcache.Store, error) {
	m.storeMu.Lock()
	defer m.storeMu.Unlock()
	if m.CacheDir == "" {
		return nil, errors.New("no cache directory configured")
	}
	if m.stores == nil {
		m.stores = make(map[string]*httpcache.Store)
	}
	if s := m.stores[name]; s != nil {
		return s, nil
	}
	s, err := httpcache.Open(filepath.Join(m.CacheDir, name), m.Host.SelfClient)
	if err == nil {
		m.stores[name] = s
	}
	return s, err
}
