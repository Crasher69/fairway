// Command fairway — адаптивный прокси-балансировщик с опциональным MITM.
//
// Иконка приложения (rsrc_windows_*.syso рядом) генерируется из
// internal/brand — см. cmd/mkicon.
//
//go:generate go run ../mkicon -root ../..
package main

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/tetratelabs/wazero"

	"fairway/internal/admin"
	"fairway/internal/config"
	"fairway/internal/events"
	"fairway/internal/fingerprint"
	"fairway/internal/forward"
	"fairway/internal/i18n"
	"fairway/internal/mcpserver"
	"fairway/internal/mitmca"
	"fairway/internal/plugin"
	"fairway/internal/proxypool"
	"fairway/internal/rating"
	"fairway/internal/stats"
	"fairway/internal/traffic"
)

var version = "dev"

// upstreamList — повторяемый флаг -upstream.
type upstreamList []string

func (l *upstreamList) String() string { return strings.Join(*l, ",") }
func (l *upstreamList) Set(v string) error {
	*l = append(*l, v)
	return nil
}

func main() {
	var upstreams upstreamList
	var (
		proxyAddr      = flag.String("proxy", ":7770", "proxy listen address")
		adminAddr      = flag.String("admin", "127.0.0.1:7771", "admin panel address (loopback only by default)")
		mcpAddr        = flag.String("mcp", "", "initial MCP address, e.g. 127.0.0.1:7772 (no authentication); off locks MCP off")
		configPath     = flag.String("config", "config.json", "config file; created if missing")
		dataDir        = flag.String("data", "./data", "directory for the CA and rating snapshots")
		responseCache  = flag.String("http-cache", "", "HTTP response cache root; empty — <data>/http-cache")
		pluginsDir     = flag.String("plugins", "", "plugins directory; empty — <data>/plugins")
		dialTimeout    = flag.Duration("dial-timeout", 15*time.Second, "connect timeout when the config sets none (defaults.connect_timeout and a domain's connect_timeout take precedence)")
		tunnelIdle     = flag.Duration("tunnel-idle", forward.DefaultIdleTimeout, "close a tunnel with no traffic in either direction, or a decrypted (MITM) connection with no new request, after this long; 0 disables")
		replayBody     = flag.Int64("replay-body", forward.DefaultReplayBodyLimit, "buffer request bodies up to this size (bytes) in MITM mode so they can be replayed; -1 disables")
		pollInterval   = flag.Duration("config-poll", config.DefaultPollInterval, "how often to re-read the config")
		ratingSave     = flag.Duration("ratings-save", 30*time.Second, "how often to save ratings to disk")
		exportCA       = flag.String("export-ca", "", "write the root certificate to this file and exit")
		adminTokenFlag = flag.String("admin-token", "", "admin panel access token; empty — generate a random one")
		historySize    = flag.Int("history", stats.DefaultCapacity, "how many recent requests to keep for the panel")
		verbose        = flag.Bool("v", false, "log every request")
		insecureOrigin = flag.Bool("insecure-origin", false, "MITM: do not verify target certificates (lab stands only — a spoofed target goes unnoticed)")
	)
	flag.Var(&upstreams, "upstream", "upstream scheme://user:pass@host:port bypassing the config; repeatable")
	flag.Parse()

	logger := log.New(os.Stderr, "", log.LstdFlags|log.Lmsgprefix)

	// CA поднимаем первым: -export-ca должен работать и до того, как заведён
	// хоть один прокси, — сертификат раскатывают по машинам заранее.
	ca, err := mitmca.LoadOrCreate(*dataDir)
	if err != nil {
		logger.Fatalf(i18n.T("root certificate: %v"), err)
	}
	if *exportCA != "" {
		if err := ca.Export(*exportCA); err != nil {
			logger.Fatalf(i18n.T("exporting root certificate: %v"), err)
		}
		logger.Printf(i18n.T("root certificate saved to %s"), *exportCA)
		logger.Print(i18n.T("import it into \"Trusted Root Certification Authorities\" on the machines of your network"))
		return
	}
	logger.Printf(i18n.T("root CA: %s (valid until %s)"), ca.Subject(), ca.NotAfter().Format("2006-01-02"))

	cfg, err := loadConfig(logger, *configPath, upstreams)
	if err != nil {
		logger.Fatal(err)
	}
	pool, err := proxypool.New(cfg)
	if err != nil {
		logger.Fatal(err)
	}
	// Язык — из конфига, и переключается вместе с ним: панель меняет поле,
	// конфиг применяется, и лог с этой строки идёт на новом языке.
	i18n.Set(cfg.Lang())
	currentConfig.Store(cfg)
	describe(logger, cfg, pool)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Шина событий о состоянии: применённый конфиг, баны. Её читают
	// подписчики вроде плагинов; на путь запроса она не влияет.
	bus := &events.Bus{}

	ratings := rating.NewRegistry()
	ratings.BanDuration = func(domain string) time.Duration {
		if rule, ok := pool.Rule(domain); ok {
			return rule.BanDuration
		}
		return 0
	}
	ratings.MaxBanDuration = func(domain string) time.Duration {
		if rule, ok := pool.Rule(domain); ok {
			return rule.MaxBanDuration
		}
		return 0
	}
	ratings.OnBan = func(domain, proxy string, ban rating.Ban) {
		bus.Publish(events.ProxyBanned, events.ProxyBannedData{
			Domain: domain, Proxy: proxy, Source: ban.Source, Reason: ban.Reason, Until: ban.Until,
		})
		// Рейтинг знает прокси по id, а в логе нужно имя.
		if p, ok := currentConfig.Load().(*config.Config).ProxyByID(proxy); ok {
			proxy = p.Name
		}
		logger.Printf(i18n.T("%s ban: %s for %s (%s) until %s"), i18n.T(ban.Source), proxy, domain, ban.Reason, ban.Until.Format("2006-01-02 15:04:05"))
	}
	pool.Select = ratings.Select

	ratingsPath := filepath.Join(*dataDir, "ratings.json")
	if err := ratings.Load(ratingsPath); err != nil {
		logger.Printf(i18n.T("ratings not loaded: %v"), err)
	}
	// Прежние версии сохраняли рейтинг по именам прокси — переносим его на
	// id, чтобы накопленное не пропало.
	ratings.Rekey(namesToIDs(cfg))
	ratings.Retain(proxyIDs(cfg))
	// Дожидаемся финального сохранения, чтобы перезапуск сразу после
	// ручного бана или его снятия не вернул предыдущее состояние.
	ratingsSaved := make(chan struct{})
	go func() {
		defer close(ratingsSaved)
		ratings.Autosave(ctx, ratingsPath, *ratingSave,
			func(err error) { logger.Printf(i18n.T("ratings not saved: %v"), err) })
	}()

	issuer := mitmca.NewIssuer(ca)
	recorder := stats.New(*historySize)
	inspector := &traffic.Recorder{}

	srv := &forward.Server{
		ObserveLocal:    recorder.Observe,
		Traffic:         inspector,
		Pick:            router(pool),
		ManuallyBanned:  ratings.ManuallyBanned,
		Issuer:          issuer,
		DialTimeout:     *dialTimeout,
		IdleTimeout:     idleTimeout(*tunnelIdle),
		ReplayBodyLimit: *replayBody,
		Logger:          logger,
		// Конфиг читается на каждое соединение: включение входа из панели
		// или правкой файла действует сразу, без перезапуска.
		Authorize: func(login, password string, ok bool) bool {
			auth := currentConfig.Load().(*config.Config).ProxyAuth
			return !auth.Enabled || (ok && auth.Allows(login, password))
		},
		Observe: func(s forward.Sample) {
			ratings.Observe(s)
			recorder.Observe(s)
			if *verbose {
				logSample(logger, s)
			}
		},
	}
	// Без проверки сертификата цели MITM превращается в слепое доверие
	// любому, кто встанет между прокси и сайтом. Только для стендов с
	// самоподписанными целями, и с предупреждением в логе.
	if *insecureOrigin {
		srv.OriginTLS = &tls.Config{InsecureSkipVerify: true}
		logger.Print(i18n.T("WARNING: -insecure-origin is set — target certificates are not verified in MITM mode"))
	}

	readConfig := func() *config.Config { return currentConfig.Load().(*config.Config) }

	if *pluginsDir == "" {
		*pluginsDir = filepath.Join(*dataDir, "plugins")
	}
	plugins := plugin.NewManager(*pluginsDir, plugin.Host{
		Config: readConfig,
		Bus:    bus,
		SelfClient: plugin.SelfClient(*proxyAddr,
			func() config.ProxyAuth { return readConfig().ProxyAuth }, ca.CertPEM()),
	}, logger)
	if *responseCache == "" {
		*responseCache = filepath.Join(*dataDir, "http-cache")
	}
	plugins.CacheDir = *responseCache
	srv.Cache = plugins
	srv.Decrypt = func(domain string) bool { rule, ok := pool.Rule(domain); return ok && rule.MITM }
	srv.Hooks = plugins
	// Скомпилированные модули кешируются на диске: иначе каждый запуск
	// fairway платил бы секундами компиляции за каждый плагин.
	if cache, err := wazero.NewCompilationCacheWithDir(filepath.Join(*dataDir, "plugin-cache")); err == nil {
		plugins.Cache = cache
	} else {
		logger.Printf(i18n.T("plugin cache disabled: %v"), err)
	}
	apply := func(updated *config.Config, scanPlugins bool) error {
		if err := pool.Apply(updated); err != nil {
			return err
		}
		// Прокси, которого больше нет в конфиге, не должен оставаться в
		// таблицах доменов со своими замерами и баном. Здесь, а не в
		// обработчике удаления: прокси убирают и правкой файла руками.
		ratings.Retain(proxyIDs(updated))
		if updated.Lang() != i18n.Current() {
			i18n.Set(updated.Lang())
			logger.Printf(i18n.T("language: %s"), updated.Lang())
		}
		currentConfig.Store(updated)
		describe(logger, updated, pool)
		if scanPlugins {
			plugins.Apply(updated)
		}
		bus.Publish(events.ConfigApplied, events.ConfigAppliedData{
			Proxies: len(updated.Proxies),
			Lists:   len(updated.Lists),
			Domains: len(updated.Domains),
		})
		return nil
	}

	applyConfig := func(updated *config.Config) error { return apply(updated, true) }
	adminSrv := &admin.Server{
		Pool:      pool,
		Ratings:   ratings,
		Recorder:  recorder,
		Traffic:   inspector,
		Issuer:    issuer,
		CA:        ca,
		Config:    readConfig,
		Token:     adminToken(logger, *adminTokenFlag),
		Version:   version,
		Started:   time.Now(),
		ProxyAddr: displayAddr(*proxyAddr),
	}
	// Правка из панели и слежение за файлом имеют смысл только когда конфиг
	// живёт в файле: при -upstream он собран из флагов и сохранять его некуда.
	if len(upstreams) == 0 {
		watcher := config.NewWatcher(*configPath, *pollInterval)
		adminSrv.Editor = &config.Editor{
			Path:                   *configPath,
			Current:                readConfig,
			Apply:                  applyConfig,
			ApplyWithoutPluginScan: func(updated *config.Config) error { return apply(updated, false) },
			// Панель сохраняет и применяет сама — сторожу незачем
			// применять ту же версию второй раз. Запись идёт под его
			// замком, иначе опрос мог поймать файл до отметки.
			Write: watcher.Write,
		}
		go watcher.Run(ctx,
			func(updated *config.Config) {
				if err := applyConfig(updated); err != nil {
					logger.Printf(i18n.T("config not applied: %v"), err)
					return
				}
				logger.Print(i18n.T("config reloaded"))
			},
			func(err error) { logger.Printf(i18n.T("config not reloaded: %v"), err) },
		)
	}
	// Плагинам достаётся тот же редактор, что и панели: без файла конфига
	// (-upstream) менять им нечего, и config.edit ответит ошибкой.
	adminSrv.Plugins = plugins
	plugins.Apply(cfg)
	mcpControl := mcpserver.Attach(ctx, adminSrv, logger, *dataDir, *mcpAddr)
	plugins.Host.Editor = adminSrv.Editor.RestrictWhile(func() bool { return mcpControl.Status().Enabled })
	go plugins.Run(ctx)
	startAdmin(ctx, logger, *adminAddr, adminSrv)

	logger.Printf(i18n.T("fairway %s: proxy on %s, config %s, data in %s"),
		version, *proxyAddr, *configPath, *dataDir)

	httpSrv := &http.Server{
		Addr:              *proxyAddr,
		Handler:           srv,
		ReadHeaderTimeout: 30 * time.Second,
	}
	go func() {
		<-ctx.Done()
		logger.Print(i18n.T("shutting down"))
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()
	if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		logger.Fatal(err)
	}
	stop()
	<-ratingsSaved
}

// idleTimeout переводит флаг в поле сервера: у флага «0 — выключено»,
// у сервера ноль означает «по умолчанию», а выключает отрицательное.
func idleTimeout(flagValue time.Duration) time.Duration {
	if flagValue <= 0 {
		return -1
	}
	return flagValue
}

// router связывает пул с прокси-сервером: на каждый запрос берётся lease,
// который освобождается по завершении обработки.
func router(pool *proxypool.Pool) func(string, []string) (*forward.Route, error) {
	return func(domain string, avoid []string) (*forward.Route, error) {
		lease, err := pool.Acquire(domain, avoid...)
		if err != nil {
			return nil, err
		}
		route := &forward.Route{
			Upstream: lease.Proxy.Upstream,
			Name:     lease.Proxy.Name,
			ID:       lease.Proxy.ID,
			MITM:     lease.Rule.MITM,
			// Таймауты из правила домена; ноль — умолчания сервера.
			ConnectTimeout:  lease.Rule.ConnectTimeout,
			ResponseTimeout: lease.Rule.ResponseTimeout,
			UserAgent:       lease.Rule.UserAgent,
			Release:         lease.Release,
		}
		// Имя проверено при загрузке конфига.
		route.Fingerprint, _ = fingerprint.Lookup(lease.Rule.TLSFingerprint)
		return route, nil
	}
}

// proxyIDs — id всех прокси конфига.
func proxyIDs(cfg *config.Config) []string {
	ids := make([]string, 0, len(cfg.Proxies))
	for _, p := range cfg.Proxies {
		ids = append(ids, p.ID)
	}
	return ids
}

// namesToIDs — имя прокси -> его id, для переноса рейтинга со старых ключей.
// Имя, совпавшее с чьим-то id, пропускается: такой ключ уже и есть id.
func namesToIDs(cfg *config.Config) map[string]string {
	ids := make(map[string]bool, len(cfg.Proxies))
	for _, p := range cfg.Proxies {
		ids[p.ID] = true
	}
	out := make(map[string]string, len(cfg.Proxies))
	for _, p := range cfg.Proxies {
		if !ids[p.Name] {
			out[p.Name] = p.ID
		}
	}
	return out
}

func logSample(logger *log.Logger, s forward.Sample) {
	if s.Err != nil {
		logger.Printf(i18n.T("%s via %s: ERROR %v (connect %s)"), s.Domain, s.Upstream, s.Err, round(s.Connect))
		return
	}
	captcha := ""
	if s.Challenge != "" {
		captcha = " " + i18n.T("CAPTCHA") + " " + s.Challenge + ","
	}
	logger.Printf(i18n.T("%s via %s: status %d,%s connect %s, ttfb %s, %d B, %.0f B/s, total %s"),
		s.Domain, s.Upstream, s.Status, captcha, round(s.Connect), round(s.TTFB),
		s.Bytes, s.Throughput(), round(s.Duration))
}

// loadConfig берёт конфиг с диска, а при флагах -upstream собирает временный
// конфиг из них: удобно для быстрой проверки, файл при этом не трогается.
func loadConfig(logger *log.Logger, path string, upstreams []string) (*config.Config, error) {
	if len(upstreams) > 0 {
		logger.Printf(i18n.T("-upstream given (%d) — config %s is ignored"), len(upstreams), path)
		return configFromFlags(upstreams)
	}
	cfg, err := config.Load(path)
	if err == nil {
		return cfg, nil
	}
	if !os.IsNotExist(err) {
		return nil, err
	}
	example := config.Example()
	if err := example.Save(path); err != nil {
		return nil, i18n.Errorf("cannot create %s: %w", path, err)
	}
	logger.Printf(i18n.T("no config found — created %s (empty for now, running direct)"), path)
	return example, nil
}

func configFromFlags(upstreams []string) (*config.Config, error) {
	cfg := config.Example()
	cfg.Defaults.List = "cli"
	list := config.List{Name: "cli"}
	for i, raw := range upstreams {
		name := fmt.Sprintf("cli-%d", i+1)
		cfg.Proxies = append(cfg.Proxies, config.Proxy{Name: name, URL: raw})
		list.Proxies = append(list.Proxies, name)
	}
	cfg.Lists = append(cfg.Lists, list)
	return cfg, cfg.Validate()
}

// describe печатает, с чем сервер реально работает: это первое, что смотришь,
// когда запрос ушёл не через тот прокси, через который ожидал.
func describe(logger *log.Logger, cfg *config.Config, pool *proxypool.Pool) {
	proxies := pool.Proxies()
	logger.Printf(i18n.T("proxies: %d, lists: %d, domain rules: %d"), len(proxies), len(cfg.Lists), len(cfg.Domains))
	for _, p := range proxies {
		logger.Printf(i18n.T("  proxy %s -> %s"), p.Name, p.Upstream.Name)
	}
	for _, d := range cfg.Domains {
		logger.Printf(i18n.T("  domain %s -> list %s"), d.Pattern, d.List)
	}
	if cfg.ProxyAuth.Enabled {
		logger.Printf(i18n.T("  proxy authorization: on, users: %d"), len(cfg.ProxyAuth.Users))
	} else {
		logger.Print(i18n.T("  proxy authorization: off — anyone who reaches the proxy port can use it"))
	}
	switch {
	case cfg.Defaults.List != "":
		logger.Printf(i18n.T("  default -> list %s"), cfg.Defaults.List)
	case cfg.Defaults.AllowDirect:
		logger.Print(i18n.T("  default -> DIRECT: domains without a rule will go out from the real IP"))
	default:
		logger.Print(i18n.T("  default -> refuse: domains without a rule will get 503"))
	}
}

func round(d time.Duration) time.Duration { return d.Round(time.Millisecond) }

// currentConfig хранит конфиг, применённый последним: админка должна
// показывать то, что реально работает, а не то, что было при запуске.
var currentConfig atomic.Value

// adminToken возвращает токен доступа, генерируя случайный, если не задан.
// Пустой токен разрешён только явным -admin-token="" и сопровождается
// предупреждением: панель управления прокси без пароля — плохая идея.
func adminToken(logger *log.Logger, given string) string {
	if given != "" {
		return given
	}
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		logger.Fatalf(i18n.T("cannot generate admin token: %v"), err)
	}
	return hex.EncodeToString(buf)
}

// startAdmin поднимает панель управления на отдельном порту.
func startAdmin(ctx context.Context, logger *log.Logger, addr string, srv *admin.Server) {
	if !admin.IsLoopback(addr) {
		logger.Printf(i18n.T("WARNING: admin panel listens on %s, not loopback — it will be reachable from the network"), addr)
	}
	httpSrv := &http.Server{
		Addr:              addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 30 * time.Second,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
	}()
	go func() {
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Printf(i18n.T("admin panel failed to start: %v"), err)
		}
	}()
	logger.Printf(i18n.T("admin panel: http://%s/?token=%s"), displayAddr(addr), srv.Token)
	// Про пароль стоит сказать отдельно: с ним ссылка с токеном нужна
	// только в первый раз, и в логе видно, что вход настроен.
	if cfg := srv.Config(); cfg != nil && cfg.AdminPassword != "" {
		logger.Printf(i18n.T("admin panel: password login is on (http://%s/)"), displayAddr(addr))
	}
}

// displayAddr делает адрес кликабельным: ":7771" сам по себе в браузер не
// вставишь, нужен хост.
func displayAddr(addr string) string {
	if strings.HasPrefix(addr, ":") {
		return "127.0.0.1" + addr
	}
	return addr
}
