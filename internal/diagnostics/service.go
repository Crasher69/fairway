// Package diagnostics формирует единые снимки состояния для панели и MCP.
// Снимки не запрашивают аренду прокси и не меняют рейтинг.
package diagnostics

import (
	"math"
	"runtime"
	"sort"
	"strings"
	"time"

	"fairway/internal/config"
	"fairway/internal/i18n"
	"fairway/internal/mitmca"
	"fairway/internal/proxypool"
	"fairway/internal/rating"
	"fairway/internal/stats"
	"fairway/internal/traffic"
)

type Service struct {
	Pool      *proxypool.Pool
	Ratings   *rating.Registry
	Recorder  *stats.Recorder
	Traffic   *traffic.Recorder
	Issuer    *mitmca.Issuer
	CA        *mitmca.CA
	Config    func() *config.Config
	Editor    *config.Editor
	Version   string
	Started   time.Time
	ProxyAddr string
	MCP       interface{ Status() MCPStatus }
}

type MCPStatus struct {
	Enabled bool   `json:"enabled"`
	Address string `json:"address"`
	Locked  bool   `json:"locked,omitempty"`
	Error   string `json:"error,omitempty"`
}

type Overview struct {
	MCP        *MCPStatus `json:"mcp,omitempty"`
	MCPAddr    string     `json:"mcp_addr,omitempty"`
	Version    string     `json:"version"`
	Started    time.Time  `json:"started"`
	UptimeSec  float64    `json:"uptime_sec"`
	Requests   uint64     `json:"requests"`
	Proxies    int        `json:"proxies"`
	Lists      int        `json:"lists"`
	Domains    int        `json:"domains"`
	CASubject  string     `json:"ca_subject"`
	CAExpires  time.Time  `json:"ca_expires"`
	ConfigPath string     `json:"config_path"`
	ProxyAddr  string     `json:"proxy_addr"`
	Editable   bool       `json:"editable"`
	Recording  bool       `json:"recording"`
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

func (s *Service) Overview() Overview {
	cfg := s.Config()
	resp := Overview{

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
	if s.MCP != nil {
		status := s.MCP.Status()
		resp.MCP = &status
		if status.Enabled {
			resp.MCPAddr = status.Address
		}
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
	return resp
}

type DomainRow struct {
	Domain        string  `json:"domain"`
	Pattern       string  `json:"pattern"`
	List          string  `json:"list"`
	MITM          bool    `json:"mitm"`
	Proxies       int     `json:"proxies"`
	Banned        int     `json:"banned"`
	ManualBans    int     `json:"manual_bans"`
	AutomaticBans int     `json:"automatic_bans"`
	Requests      int64   `json:"requests"`
	Errors        int64   `json:"errors"`
	BestCost      float64 `json:"best_cost"`
}

// listMembers — id прокси, среди которых Select выбирает для домена:
// члены листа его правила. nil — правила нет, фильтровать не по чему.
func (s *Service) listMembers(domain string) map[string]bool {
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
func (s *Service) Domains() []DomainRow {
	now := time.Now()
	rows := make([]DomainRow, 0, 32)
	for _, domain := range s.Ratings.Domains() {
		row := DomainRow{Domain: domain, BestCost: -1}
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
			if st.Banned(now) {
				if now.Before(st.ManualBan.Until) {
					row.ManualBans++
				}
				if now.Before(st.BannedUntil) {
					row.AutomaticBans++
				}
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
	return rows
}

type ProxyState struct {
	ProxyInfo
	ProxyHistory
	AtLimit       bool    `json:"at_limit"`
	ParallelLimit bool    `json:"parallel_limit"`
	Fallback      bool    `json:"fallback"`
	Share         float64 `json:"share"`
}

type ProxyInfo struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Upstream string `json:"upstream"`
	Active   int64  `json:"active"`
}

type ProxyHistory struct {
	InFlight    int          `json:"in_flight"`
	Samples     int          `json:"samples"`
	Requests    int64        `json:"requests"`
	Errors      int64        `json:"errors"`
	ConnectMS   float64      `json:"connect_ms"`
	TTFBMS      float64      `json:"ttfb_ms"`
	Throughput  float64      `json:"throughput"`
	ErrorRate   float64      `json:"error_rate"`
	Cost        float64      `json:"cost"`
	Banned      bool         `json:"banned"`
	BannedUntil time.Time    `json:"banned_until,omitempty"`
	BanReason   string       `json:"ban_reason,omitempty"`
	BanSource   string       `json:"ban_source,omitempty"`
	ActiveBans  []rating.Ban `json:"active_bans,omitempty"`
	// BanStrikes — сколько банов подряд без успеха: от него растёт срок.
	BanStrikes int    `json:"ban_strikes,omitempty"`
	Status     string `json:"status"`
}

type Domain struct {
	MemberIDs []string     `json:"member_ids,omitempty"`
	Route     string       `json:"route"`
	Domain    string       `json:"domain"`
	Rule      RuleView     `json:"rule"`
	Proxies   []ProxyState `json:"proxies"`
}

type RuleView struct {
	UserAgent          string `json:"user_agent,omitempty"`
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
func (s *Service) Domain(domain string) Domain {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	now := time.Now()

	resp := Domain{Domain: domain, Route: "refused", Proxies: []ProxyState{}}
	if defaults := s.Config().Defaults; defaults.AllowDirect {
		resp.Route = "direct"
		resp.Rule.ConnectTimeout = defaults.ConnectTimeout.String()
		resp.Rule.ResponseTimeout = defaults.ResponseTimeout.String()
	}
	if rule, ok := s.Pool.Rule(domain); ok {
		resp.Route = "list"
		resp.MemberIDs = s.Pool.ListMembers(rule.List)
		resp.Rule = RuleView{
			UserAgent:          rule.UserAgent,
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
	inUse := 0
	for _, id := range resp.MemberIDs {
		if inFlight[id] > 0 {
			inUse++
		}
	}
	atLimit := func(id string) bool {
		return resp.Rule.MaxConnsPerProxy > 0 && active[id] >= int64(resp.Rule.MaxConnsPerProxy)
	}
	outsideSet := func(id string) bool {
		return resp.Rule.MaxParallelProxies > 0 && inUse >= resp.Rule.MaxParallelProxies && inFlight[id] == 0
	}
	var weightSum float64
	var alive, probing int
	weights := make(map[string]float64, len(snap.Proxies))
	busy := "" // вышел из бана, проба висит: запросов ему не дают
	for id, st := range snap.Proxies {
		if atLimit(id) || outsideSet(id) || st.Banned(now) {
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
	// Новый участник без статистики получит пробу до резервного выбора.
	// Ручной запрет не участвует в резервном выборе вообще.
	if alive == 0 {
		for _, id := range resp.MemberIDs {
			if _, known := snap.Proxies[id]; !known && !atLimit(id) && !outsideSet(id) {
				alive++
				break
			}
		}
	}
	fallback := ""
	if alive == 0 && busy != "" {
		fallback = busy
	} else if alive == 0 {
		var soonest time.Time
		for id, st := range snap.Proxies {
			if atLimit(id) || outsideSet(id) || now.Before(st.ManualBan.Until) {
				continue
			}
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
		row := ProxyState{
			ProxyHistory:  ProxyHistory{InFlight: inFlight[id]},
			AtLimit:       atLimit(id),
			ParallelLimit: outsideSet(id),
			Fallback:      id == fallback,
			ProxyInfo:     ProxyInfo{ID: id, Name: name, Upstream: upstreams[id], Active: active[id]},
		}
		row.measurements(st, now)
		onProbation := st.Probation && !row.Banned
		switch {
		case row.AtLimit || row.ParallelLimit:
			// Пул отсеет этот прокси до вызова стратегии.
		case row.Banned:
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
		resp.Proxies = append(resp.Proxies, row)
	}
	sort.Slice(resp.Proxies, func(i, j int) bool {
		a, b := resp.Proxies[i], resp.Proxies[j]
		if a.Banned != b.Banned {
			return !a.Banned
		}
		return a.Cost < b.Cost
	})
	return resp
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

func (s *Service) Proxies() []ProxyInfo {
	rows := make([]ProxyInfo, 0, 16)
	for _, p := range s.Pool.Proxies() {
		rows = append(rows, ProxyInfo{
			ID:       p.ID,
			Name:     p.Name,
			Upstream: p.Upstream.Name,
			Active:   p.Active(),
		})
	}
	return rows
}

func (p *ProxyHistory) measurements(st rating.Snapshot, now time.Time) {
	p.Samples, p.Requests, p.Errors = st.Samples, st.Requests, st.Errors
	p.ConnectMS, p.TTFBMS, p.Throughput = st.ConnectMS, st.TTFBMS, st.Throughput
	p.ErrorRate, p.Cost = st.ErrorRate, st.Cost
	p.BanStrikes = st.Strikes
	p.ActiveBans = st.ActiveBans(now)
	p.Banned = len(p.ActiveBans) > 0
	if p.Banned {
		ban := p.ActiveBans[0]
		p.BannedUntil, p.BanReason, p.BanSource = ban.Until, ban.Reason, ban.Source
	}
	switch {
	case p.Banned:
		p.Status = "banned"
	case st.Probation:
		p.Status = "probation"
	default:
		p.Status = statusOf(st)
	}
}
