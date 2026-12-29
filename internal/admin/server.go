// Package admin — веб-интерфейс и REST API поверх того же процесса.
//
// Слушает отдельный адрес, по умолчанию только 127.0.0.1: панель управления
// прокси не должна торчать в интернет. Доступ закрыт токеном или паролем
// из конфига (см. auth.go).
package admin

import (
	"encoding/json"
	"math"
	"net"
	"net/http"
	"runtime"
	"sort"
	"strconv"
	"time"

	"fairway/internal/config"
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

type overviewResponse struct {
	Version    string    `json:"version"`
	Started    time.Time `json:"started"`
	UptimeSec  float64   `json:"uptime_sec"`
	Requests   uint64    `json:"requests"`
	Proxies    int       `json:"proxies"`
	Lists      int       `json:"lists"`
	Domains    int       `json:"domains"`
	CASubject  string    `json:"ca_subject"`
	CAExpires  time.Time `json:"ca_expires"`
	ConfigPath string    `json:"config_path"`
	ProxyAddr  string    `json:"proxy_addr"`
	Editable   bool      `json:"editable"`
	Recording  bool      `json:"recording"`
	// DefaultList и AllowDirect — для подсказки «как начать»: панель должна
	// понимать, дойдёт ли трафик до прокси без единого правила.
	DefaultList string `json:"default_list"`
	AllowDirect bool   `json:"allow_direct"`
	// Language — действующий язык процесса; панель подстраивается под него.
	Language   string   `json:"language"`
	Languages  []string `json:"languages"`
	CertsCache int      `json:"certs_cached"`
	Watchers   int      `json:"watchers"`
	// Рантайм пригождается в проде: по числу горутин видно утечку соединений,
	// по куче — не пора ли поднимать лимиты.
	Goroutines int     `json:"goroutines"`
	HeapMB     float64 `json:"heap_mb"`
}

func (s *Server) overview(w http.ResponseWriter, r *http.Request) {
	cfg := s.Config()
	resp := overviewResponse{
		Version:     s.Version,
		Started:     s.Started,
		UptimeSec:   time.Since(s.Started).Seconds(),
		Requests:    s.Recorder.Total(),
		Proxies:     len(s.Pool.Proxies()),
		Lists:       len(cfg.Lists),
		Domains:     len(cfg.Domains),
		Watchers:    s.Recorder.Subscribers(),
		Recording:   s.Traffic.Enabled(),
		ProxyAddr:   s.ProxyAddr,
		DefaultList: cfg.Defaults.List,
		AllowDirect: cfg.Defaults.AllowDirect,
		Language:    string(i18n.Current()),
	}
	for _, l := range i18n.Supported() {
		resp.Languages = append(resp.Languages, string(l))
	}
	if s.Editor != nil {
		resp.ConfigPath = s.Editor.Path
		resp.Editable = s.Editor.Path != ""
	}

	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	resp.Goroutines = runtime.NumGoroutine()
	resp.HeapMB = float64(mem.HeapAlloc) / (1024 * 1024)
	if s.CA != nil {
		resp.CASubject = s.CA.Subject()
		resp.CAExpires = s.CA.NotAfter()
	}
	if s.Issuer != nil {
		resp.CertsCache = s.Issuer.CachedCount()
	}
	writeJSON(w, resp)
}

type domainRow struct {
	Domain   string  `json:"domain"`
	Pattern  string  `json:"pattern"`
	List     string  `json:"list"`
	MITM     bool    `json:"mitm"`
	Proxies  int     `json:"proxies"`
	Banned   int     `json:"banned"`
	Requests int64   `json:"requests"`
	Errors   int64   `json:"errors"`
	BestCost float64 `json:"best_cost"`
}

// listMembers — id прокси, среди которых Select выбирает для домена:
// члены листа его правила. nil — правила нет, фильтровать не по чему.
func (s *Server) listMembers(domain string) map[string]bool {
	rule, ok := s.Pool.Rule(domain)
	if !ok {
		return nil
	}
	out := map[string]bool{}
	for _, id := range s.Pool.ListMembers(rule.List) {
		out[id] = true
	}
	return out
}

// domains перечисляет домены, по которым реально шёл трафик: правило может
// быть wildcard, а знать надо, какие живые домены под него попали.
func (s *Server) domains(w http.ResponseWriter, r *http.Request) {
	now := time.Now()
	rows := make([]domainRow, 0, 32)
	for _, domain := range s.Ratings.Domains() {
		row := domainRow{Domain: domain, BestCost: -1}
		if rule, ok := s.Pool.Rule(domain); ok {
			row.Pattern = rule.Pattern
			row.List = rule.List
			row.MITM = rule.MITM
		}
		inList := s.listMembers(domain)
		snap := s.Ratings.Snapshot(domain)
		for id, st := range snap.Proxies {
			// Запросы и ошибки домена — вся его история; число прокси,
			// баны и лучшая цена — только по тем, кто сейчас в листе.
			row.Requests += st.Requests
			row.Errors += st.Errors
			if inList != nil && !inList[id] {
				continue
			}
			row.Proxies++
			if now.Before(st.BannedUntil) {
				row.Banned++
				continue
			}
			if row.BestCost < 0 || st.Cost < row.BestCost {
				row.BestCost = st.Cost
			}
		}
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Requests > rows[j].Requests })
	writeJSON(w, rows)
}

type proxyState struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Upstream    string    `json:"upstream"`
	Active      int64     `json:"active"`
	Samples     int       `json:"samples"`
	Requests    int64     `json:"requests"`
	Errors      int64     `json:"errors"`
	ConnectMS   float64   `json:"connect_ms"`
	TTFBMS      float64   `json:"ttfb_ms"`
	Throughput  float64   `json:"throughput"`
	ErrorRate   float64   `json:"error_rate"`
	Cost        float64   `json:"cost"`
	Share       float64   `json:"share"`
	Banned      bool      `json:"banned"`
	BannedUntil time.Time `json:"banned_until,omitempty"`
	BanReason   string    `json:"ban_reason,omitempty"`
	// BanStrikes — сколько банов подряд без успеха: от него растёт срок.
	BanStrikes int    `json:"ban_strikes,omitempty"`
	Status     string `json:"status"`
}

type domainResponse struct {
	Domain  string       `json:"domain"`
	Rule    ruleView     `json:"rule"`
	Proxies []proxyState `json:"proxies"`
}

type ruleView struct {
	Pattern            string `json:"pattern"`
	List               string `json:"list"`
	MITM               bool   `json:"mitm"`
	MaxParallelProxies int    `json:"max_parallel_proxies"`
	MaxConnsPerProxy   int    `json:"max_conns_per_proxy"`
	BanDuration        string `json:"ban_duration"`
	// MaxBanDuration — потолок растущего бана; пусто, если срок не растёт.
	MaxBanDuration  string `json:"max_ban_duration,omitempty"`
	ConnectTimeout  string `json:"connect_timeout"`
	ResponseTimeout string `json:"response_timeout"`
	TLSFingerprint  string `json:"tls_fingerprint,omitempty"`
	Known           bool   `json:"known"`
}

// domain — то, ради чего админка и нужна: что творится с прокси конкретного
// домена прямо сейчас.
func (s *Server) domain(w http.ResponseWriter, r *http.Request) {
	domain := r.PathValue("domain")
	now := time.Now()

	resp := domainResponse{Domain: domain}
	if rule, ok := s.Pool.Rule(domain); ok {
		resp.Rule = ruleView{
			Pattern:            rule.Pattern,
			List:               rule.List,
			MITM:               rule.MITM,
			MaxParallelProxies: rule.MaxParallelProxies,
			MaxConnsPerProxy:   rule.MaxConnsPerProxy,
			BanDuration:        rule.BanDuration.String(),
			ConnectTimeout:     rule.ConnectTimeout.String(),
			ResponseTimeout:    rule.ResponseTimeout.String(),
			TLSFingerprint:     rule.TLSFingerprint,
			Known:              true,
		}
		if rule.MaxBanDuration > rule.BanDuration && rule.BanDuration > 0 {
			resp.Rule.MaxBanDuration = rule.MaxBanDuration.String()
		}
	}

	// Рейтинг и счётчики пула держатся по id, человеку же нужно имя.
	names := map[string]string{}
	active := map[string]int64{}
	upstreams := map[string]string{}
	for _, p := range s.Pool.Proxies() {
		names[p.ID] = p.Name
		active[p.ID] = p.Active()
		upstreams[p.ID] = p.Upstream.Name
	}

	// Замеры по убранным из листа прокси в рейтинге остаются, но в
	// таблицу и в долю трафика им попадать нельзя: Select их уже не
	// выбирает, а без замеров они висели бы сверху как «не проверен» и
	// забирали всю долю у настоящих.
	snap := s.Ratings.Snapshot(domain)
	if inList := s.listMembers(domain); inList != nil {
		for id := range snap.Proxies {
			if !inList[id] {
				delete(snap.Proxies, id)
			}
		}
	}
	// Доля трафика повторяет арифметику выбора целиком, вместе с разведкой:
	// без неё лидер на локальном стенде показывал бы 99.99%, хотя каждый
	// десятый запрос уходит случайному прокси. Таблица должна показывать то,
	// что произойдёт, а не идеализированную лотерею.
	epsilon := s.Ratings.EffectiveEpsilon()
	sharpness := s.Ratings.EffectiveSharpness()
	inFlight := s.Pool.InFlight(domain)
	var weightSum float64
	var alive, probing int
	weights := make(map[string]float64, len(snap.Proxies))
	busy := "" // вышел из бана, проба висит: запросов ему не дают
	for id, st := range snap.Proxies {
		if now.Before(st.BannedUntil) {
			continue
		}
		if st.Probation && inFlight[id] > 0 {
			busy = id
			continue
		}
		alive++
		if st.Probation {
			// Вышел из бана и ждёт пробы — получит следующий запрос вне
			// очереди, как непроверенный.
			probing++
			continue
		}
		if st.Samples < rating.MinSamples {
			// Непроверенный без висящих соединений получит следующий
			// запрос вне очереди; с висящими — только через разведку.
			// Цены у него нет, в лотерее он не участвует.
			if inFlight[id] == 0 {
				probing++
			}
			continue
		}
		if st.Cost <= 0 {
			continue
		}
		wgt := math.Pow(1/st.Cost, sharpness)
		weights[id] = wgt
		weightSum += wgt
	}
	// Забанены все — Select отдаёт весь трафик тому, чей бан кончится
	// раньше; таблица должна показывать то же.
	fallback := ""
	if alive == 0 && busy != "" {
		fallback = busy
	} else if alive == 0 {
		var soonest time.Time
		for id, st := range snap.Proxies {
			if fallback == "" || st.BannedUntil.Before(soonest) {
				fallback, soonest = id, st.BannedUntil
			}
		}
	}

	for id, st := range snap.Proxies {
		name, ok := names[id]
		if !ok {
			name = id // прокси уже нет в пуле, а замеры ещё не вычищены
		}
		row := proxyState{
			ID:          id,
			Name:        name,
			Upstream:    upstreams[id],
			Active:      active[id],
			Samples:     st.Samples,
			Requests:    st.Requests,
			Errors:      st.Errors,
			ConnectMS:   st.ConnectMS,
			TTFBMS:      st.TTFBMS,
			Throughput:  st.Throughput,
			ErrorRate:   st.ErrorRate,
			Cost:        st.Cost,
			BannedUntil: st.BannedUntil,
			BanReason:   st.BanReason,
			BanStrikes:  st.Strikes,
		}
		onProbation := st.Probation && !now.Before(st.BannedUntil)
		switch {
		case now.Before(st.BannedUntil):
			row.Banned = true
			row.Status = "banned"
			if id == fallback {
				row.Share = 1
			}
		case id == fallback:
			row.Share = 1
		case onProbation && inFlight[id] > 0:
			// Проба висит — до её исхода прокси не получает ничего.
		case probing > 0:
			// Следующий запрос уйдёт одному из непроверенных или вышедших
			// из бана — ровно так делает Select, остальным в этот момент не
			// достаётся ничего.
			if (onProbation || st.Samples < rating.MinSamples) && inFlight[id] == 0 {
				row.Share = 1 / float64(probing)
			}
		case alive > 0:
			// Разведка раздаёт epsilon поровну, остальное — по весу.
			row.Share = epsilon / float64(alive)
			if weightSum > 0 {
				row.Share += (1 - epsilon) * weights[id] / weightSum
			}
		}
		if !row.Banned {
			row.Status = statusOf(st)
			if onProbation {
				row.Status = "probation"
			}
		}
		resp.Proxies = append(resp.Proxies, row)
	}
	sort.Slice(resp.Proxies, func(i, j int) bool {
		a, b := resp.Proxies[i], resp.Proxies[j]
		if a.Banned != b.Banned {
			return !a.Banned
		}
		return a.Cost < b.Cost
	})
	writeJSON(w, resp)
}

// unban снимает бан с прокси для домена — руками, из панели. Бан ставится
// автоматически и сам истечёт, но ждать пять минут, когда точно знаешь,
// что 403 был разовым, незачем. Прокси указывается по id; имя тоже
// понимается — так удобнее звать API руками.
func (s *Server) unban(w http.ResponseWriter, r *http.Request) {
	domain, proxy := r.PathValue("domain"), r.PathValue("proxy")
	id := proxy
	for _, p := range s.Pool.Proxies() {
		if p.ID == proxy {
			id = p.ID
			break
		}
		if p.Name == proxy {
			id = p.ID
		}
	}
	if !s.Ratings.Unban(domain, id) {
		http.Error(w, i18n.Sprintf("proxy %s is not banned for %s", proxy, domain), http.StatusNotFound)
		return
	}
	s.domain(w, r)
}

// statusOf переводит цифры в слово, которое видно в таблице без вчитывания.
func statusOf(st rating.Snapshot) string {
	switch {
	case st.Samples == 0:
		return "untested"
	case st.ErrorRate > 0.25:
		return "degraded"
	case st.Samples < 3:
		return "probing"
	default:
		return "ok"
	}
}

func (s *Server) proxies(w http.ResponseWriter, r *http.Request) {
	rows := make([]proxyState, 0, 16)
	for _, p := range s.Pool.Proxies() {
		rows = append(rows, proxyState{
			ID:       p.ID,
			Name:     p.Name,
			Upstream: p.Upstream.Name,
			Active:   p.Active(),
		})
	}
	writeJSON(w, rows)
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
