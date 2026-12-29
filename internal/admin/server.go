// Package admin — веб-интерфейс и REST API поверх того же процесса.
//
// Слушает отдельный адрес, по умолчанию только 127.0.0.1: панель управления
// прокси не должна торчать в интернет. Доступ закрыт токеном или паролем
// из конфига (см. auth.go).
package admin

import (
	"encoding/json"
	"net"
	"net/http"
	"strconv"
	"time"

	"fairway/internal/config"
	"fairway/internal/diagnostics"
	"fairway/internal/i18n"
	"fairway/internal/mitmca"
	"fairway/internal/plugin"
	"fairway/internal/proxypool"
	"fairway/internal/rating"
	"fairway/internal/stats"
	"fairway/internal/traffic"
)

// Server отдаёт API и статику админки.
type Server struct {
	Pool     *proxypool.Pool
	Ratings  *rating.Registry
	Recorder *stats.Recorder
	Traffic  *traffic.Recorder
	Issuer   *mitmca.Issuer
	CA       *mitmca.CA
	// Config отдаёт актуальный конфиг: он меняется на лету, поэтому функция,
	// а не снимок.
	Config func() *config.Config
	// Editor разрешает правку конфига из панели. nil — панель только читает.
	Editor *config.Editor
	// Plugins — менеджер плагинов. nil — плагинов нет.
	Plugins *plugin.Manager
	Token   string
	Version string
	Started time.Time
	// ProxyAddr — адрес, на котором слушает сам прокси. Панель показывает
	// его в подсказке «как начать»: без него человек, впервые открывший
	// панель, не знает, что прописать в настройках браузера.
	ProxyAddr string
	MCP       MCPControl

	sessions sessions // входы по паролю
	logins   throttle // защита от подбора пароля
}

// Handler собирает маршруты админки.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/overview", s.overview)
	mux.HandleFunc("GET /api/domains", s.domains)
	mux.HandleFunc("GET /api/domains/{domain}", s.domain)
	mux.HandleFunc("GET /api/proxies", s.proxies)
	mux.HandleFunc("GET /api/events", s.events)
	mux.HandleFunc("GET /api/stream", s.stream)
	inspector := s.trafficHandler()
	for _, method := range []string{"GET", "POST", "PUT", "DELETE"} {
		mux.Handle(method+" /api/traffic/", inspector)
	}
	mux.HandleFunc("GET /api/config", s.config)
	mux.HandleFunc("POST /api/config/reload", s.reload)
	mux.HandleFunc("POST /api/proxies", s.addProxy)
	mux.HandleFunc("POST /api/proxies/import", s.importProxies)
	mux.HandleFunc("PUT /api/proxies/{name}", s.updateProxy)
	mux.HandleFunc("DELETE /api/proxies/{name}", s.deleteProxy)
	mux.HandleFunc("POST /api/proxies/bulk", s.bulkProxies)
	mux.HandleFunc("PUT /api/lists", s.saveList)
	mux.HandleFunc("PUT /api/lists/{name}", s.updateList)
	mux.HandleFunc("DELETE /api/lists/{name}", s.deleteList)
	mux.HandleFunc("POST /api/domains/{domain}/unban/{proxy}", s.unban)
	mux.HandleFunc("PUT /api/domains", s.saveDomain)
	mux.HandleFunc("DELETE /api/domains/{pattern}", s.deleteDomain)
	mux.HandleFunc("PUT /api/defaults", s.saveDefaults)
	mux.HandleFunc("PUT /api/language", s.saveLanguage)
	mux.HandleFunc("PUT /api/password", s.savePassword)
	mux.Handle("PUT /api/mcp", http.NewCrossOriginProtection().Handler(http.HandlerFunc(s.saveMCP)))
	mux.HandleFunc("PUT /api/proxy-auth", s.saveProxyAuth)
	mux.HandleFunc("GET /api/ca", s.caInfo)
	mux.HandleFunc("POST /api/ca/install", s.caInstall)
	mux.HandleFunc("POST /api/ca/uninstall", s.caUninstall)
	mux.HandleFunc("GET /api/plugins", s.plugins)
	mux.HandleFunc("PUT /api/plugins/{name}", s.savePlugin)
	mux.HandleFunc("POST /api/plugins/{name}/call", s.pluginCall)
	mux.HandleFunc("GET /api/plugins/{name}/log", s.pluginLog)
	mux.HandleFunc("GET /api/plugins/{name}/ui", s.pluginUI)
	mux.HandleFunc("GET /ca", s.downloadCA)
	mux.Handle("GET /", staticHandler())

	// Эти три ручки стоят перед проверкой доступа, и каждая по своей
	// причине. Проба живости — Docker и systemd взять токен неоткуда,
	// а данных она не раскрывает. Форма входа и разметка панели — иначе
	// вводить пароль было бы негде: пустая страница с 401 вместо поля.
	// Данных в статике нет, только оболочка.
	root := http.NewServeMux()
	root.HandleFunc("GET /healthz", s.healthz)
	root.HandleFunc("GET /api/auth", s.authMode)
	root.HandleFunc("POST /api/login", s.login)
	root.HandleFunc("POST /api/logout", s.logout)
	root.Handle("/", s.staticOrAuthorized(mux))
	return root
}

// staticOrAuthorized пускает к файлам панели без проверки, а ко всему
// остальному — только по токену или сессии.
func (s *Server) staticOrAuthorized(next http.Handler) http.Handler {
	static := staticHandler()
	guarded := s.authorized(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && isStaticPath(r.URL.Path) {
			// Токен из ссылки разбирается и здесь: страница отдаётся без
			// проверки, и иначе cookie не появилась бы вовсе.
			s.acceptToken(w, r)
			static.ServeHTTP(w, r)
			return
		}
		guarded.ServeHTTP(w, r)
	})
}

// Diagnostics использует те же источники живого состояния, что и панель.
func (s *Server) Diagnostics() *diagnostics.Service {
	return &diagnostics.Service{
		Pool:      s.Pool,
		Ratings:   s.Ratings,
		Recorder:  s.Recorder,
		Traffic:   s.Traffic,
		Issuer:    s.Issuer,
		CA:        s.CA,
		Config:    s.Config,
		Editor:    s.Editor,
		Version:   s.Version,
		Started:   s.Started,
		ProxyAddr: s.ProxyAddr,
		MCP:       s.MCP,
	}
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.Diagnostics().Overview())
}

func (s *Server) domains(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.Diagnostics().Domains())
}

func (s *Server) domain(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.Diagnostics().Domain(r.PathValue("domain")))
}

func (s *Server) proxies(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, s.Diagnostics().Proxies())
}

// unban снимает бан с прокси для домена — руками, из панели. Бан ставится
// автоматически и сам истечёт, но ждать пять минут, когда точно знаешь,
// что 403 был разовым, незачем. Прокси указывается по id; имя тоже
// понимается — так удобнее звать API руками.
func (s *Server) unban(w http.ResponseWriter, r *http.Request) {
	domain, proxy := r.PathValue("domain"), r.PathValue("proxy")
	if !s.Diagnostics().Unban(domain, proxy) {
		http.Error(w, i18n.Sprintf("proxy %s is not banned for %s", proxy, domain), http.StatusNotFound)
		return
	}
	s.domain(w, r)
}

func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	writeJSON(w, s.Recorder.Recent(r.URL.Query().Get("domain"), limit))
}

// stream — поток событий через SSE. Выбран вместо WebSocket намеренно:
// однонаправленный поток, переподключение браузер делает сам, отладить можно
// обычным curl.
func (s *Server) stream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		http.Error(w, i18n.T("streaming is not supported"), http.StatusInternalServerError)
		return
	}
	domain := r.URL.Query().Get("domain")

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)
	flusher.Flush()

	events, unsubscribe := s.Recorder.Subscribe()
	defer unsubscribe()

	// Пинг не даёт прокси и браузеру закрыть простаивающее соединение.
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()

	encoder := json.NewEncoder(w)
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			if _, err := w.Write([]byte(": ping\n\n")); err != nil {
				return
			}
			flusher.Flush()
		case event, alive := <-events:
			if !alive {
				return
			}
			if domain != "" && event.Domain != domain {
				continue
			}
			if _, err := w.Write([]byte("data: ")); err != nil {
				return
			}
			if err := encoder.Encode(event); err != nil {
				return
			}
			if _, err := w.Write([]byte("\n")); err != nil {
				return
			}
			flusher.Flush()
		}
	}
}

// downloadCA отдаёт корневой сертификат — самый простой способ раскатать его
// на машину, с которой уже открыта панель.
func (s *Server) downloadCA(w http.ResponseWriter, r *http.Request) {
	if s.CA == nil {
		http.Error(w, i18n.T("root certificate is unavailable"), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="fairway-ca.crt"`)
	w.Write(s.CA.CertPEM())
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// IsLoopback сообщает, слушает ли админка только локальный интерфейс.
// Используется, чтобы предупредить при запуске.
func IsLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "" {
		return false // пустой хост означает все интерфейсы
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// healthz — проба живости для Docker и systemd. Намеренно без токена:
// пробе неоткуда его взять, а никаких данных эндпоинт не раскрывает.
func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte("ok\n"))
}
