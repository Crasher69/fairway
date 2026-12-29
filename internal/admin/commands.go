// Команды MCP используют те же валидаторы, редактор и побочные действия,
// что и панель. Клиент не может выбирать URL, метод HTTP или произвольную
// ручку панели. Здесь нет сетевых запросов и токена администратора.
package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
)

type Commands struct {
	actions map[string]http.HandlerFunc
}

func (s *Server) Commands() *Commands {
	// Сессии и блокировки Server нельзя копировать. Для операций конфигурации
	// даём отдельное представление с ограниченным редактором.
	scoped := &Server{Config: s.Config, Editor: s.Editor.ForMCP()}
	return &Commands{actions: map[string]http.HandlerFunc{
		"config": s.config, "reload": scoped.reload,
		"proxy_add": scoped.addProxy, "proxy_update": scoped.updateProxy, "proxy_delete": scoped.deleteProxy,
		"proxy_import": scoped.importProxies, "proxy_bulk": scoped.bulkProxies,
		"list_save": scoped.saveList, "list_update": scoped.updateList, "list_delete": scoped.deleteList,
		"language": scoped.saveLanguage, "proxy_auth": scoped.saveProxyAuth,
		"ca": s.caInfo, "ca_install": s.caInstall, "ca_uninstall": s.caUninstall,
		"plugins":    s.plugins,
		"plugin_log": s.pluginLog, "plugin_ui": s.pluginUI,
	}}
}

type reply struct {
	bytes.Buffer
	header http.Header
	status int
}

func (r *reply) Header() http.Header  { return r.header }
func (r *reply) WriteHeader(code int) { r.status = code }

// Run не отдаёт полную конфигурацию вместе с результатом каждой правки.
func (a *Commands) Run(ctx context.Context, action, name string, body any) (any, error) {
	fn := a.actions[action]
	if fn == nil {
		return nil, fmt.Errorf("unknown command %q", action)
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "/", bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.SetPathValue("name", name)
	w := &reply{header: make(http.Header), status: 200}
	fn(w, req)
	if w.status >= 400 {
		return nil, fmt.Errorf("%s: %s", action, strings.TrimSpace(w.String()))
	}
	switch action {
	case "plugin_ui":
		return map[string]string{"html": w.String()}, nil
	case "proxy_import":
		var result map[string]json.RawMessage
		if err := json.Unmarshal(w.Bytes(), &result); err != nil {
			return nil, err
		}
		delete(result, "config")
		return result, nil
	case "config", "ca", "ca_install", "ca_uninstall", "plugins", "plugin_log":
		return map[string]any{"result": json.RawMessage(w.Bytes())}, nil
	default:
		return map[string]any{"applied": true}, nil
	}
}
