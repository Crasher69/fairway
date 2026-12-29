// Package config — модель конфигурации: прокси, листы, правила доменов.
// Формат — JSON на диске, перечитывается на лету (см. watch.go).
package config

import (
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"fairway/internal/fingerprint"
	"fairway/internal/forward"
	"fairway/internal/i18n"
)

// Config — всё дерево настроек.
type Config struct {
	// Language — язык логов, ошибок и панели: en (по умолчанию) или ru.
	// Хранится в конфиге, а не во флаге, чтобы переключаться из панели
	// и переживать перезапуск.
	Language string `json:"language,omitempty"`
	// AdminPassword — пароль входа в панель, когда ссылки с токеном под
	// рукой нет. Панель записывает сюда хеш PBKDF2; вписанный руками
	// открытый текст тоже работает (см. internal/admin/auth.go).
	AdminPassword string `json:"admin_password,omitempty"`
	// ProxyAuth — вход на сам прокси. По умолчанию выключен: прокси открыт
	// всем, кто достучался до порта.
	ProxyAuth ProxyAuth `json:"proxy_auth"`
	Defaults  Defaults  `json:"defaults"`
	Proxies   []Proxy   `json:"proxies"`
	Lists     []List    `json:"lists"`
	Domains   []Domain  `json:"domains"`
	// Plugins — какие плагины включены, какие права им выданы и их
	// настройки. Сами плагины лежат в каталоге плагинов (см. internal/plugin).
	Plugins []Plugin `json:"plugins,omitempty"`

	// migrated — Validate дописал прокси id или перевёл ссылки листов
	// с имён на id. Load по нему сохраняет файл обратно, чтобы id не
	// выдумывались заново при каждом чтении.
	migrated bool
}

// ProxyAuth — проверка клиентов прокси по заголовку Proxy-Authorization
// (Basic). Нужна, когда порт прокси виден из сети шире, чем круг своих:
// иначе через ваши апстримы ходит любой, кто его нашёл.
//
// Пароли лежат открытым текстом, как и пароли апстримов в этом же файле:
// их сверяют на каждом соединении, и медленный хеш здесь бил бы по
// скорости, а быстрый ничего бы не защитил.
type ProxyAuth struct {
	Enabled bool        `json:"enabled"`
	Users   []ProxyUser `json:"users,omitempty"`
}

// ProxyUser — одна пара логин/пароль для клиентов прокси.
type ProxyUser struct {
	Login    string `json:"login"`
	Password string `json:"password"`
}

// Allows сообщает, пускать ли клиента с такими логином и паролем. При
// выключенной проверке пускает всех. Сверяются все пары до конца и за
// постоянное время: иначе по времени ответа подбирается и логин, и пароль.
func (a ProxyAuth) Allows(login, password string) bool {
	if !a.Enabled {
		return true
	}
	matched := 0
	for _, u := range a.Users {
		loginOK := subtle.ConstantTimeCompare([]byte(u.Login), []byte(login))
		passwordOK := subtle.ConstantTimeCompare([]byte(u.Password), []byte(password))
		matched |= loginOK & passwordOK
	}
	return matched == 1
}

func (a ProxyAuth) validate() error {
	if a.Enabled && len(a.Users) == 0 {
		return i18n.Errorf("proxy_auth: enabled, but there are no users — nobody could use the proxy")
	}
	logins := make(map[string]bool, len(a.Users))
	for i, u := range a.Users {
		switch {
		case u.Login == "":
			return i18n.Errorf("proxy_auth.users[%d]: empty login", i)
		case strings.Contains(u.Login, ":"):
			// Basic склеивает логин и пароль через двоеточие — логин с ним
			// не разобрать обратно.
			return i18n.Errorf("proxy_auth.users[%d] (%s): a login cannot contain \":\"", i, u.Login)
		case u.Password == "":
			return i18n.Errorf("proxy_auth.users[%d] (%s): empty password", i, u.Login)
		case logins[u.Login]:
			return i18n.Errorf("proxy_auth.users[%d]: login %q is already taken", i, u.Login)
		}
		logins[u.Login] = true
	}
	return nil
}

// Plugin — запись о плагине в конфиге. Плагин, которого здесь нет, считается
// выключенным.
type Plugin struct {
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	// Granted — права, которые админ выдал плагину. Плагин запускается,
	// только если здесь есть всё, что он просит в манифесте: новая версия
	// с новыми правами не получит их молча.
	Granted []string `json:"granted,omitempty"`
	// Settings — настройки плагина как есть: их схему знает только плагин.
	Settings json.RawMessage `json:"settings,omitempty"`
}

func validatePlugins(plugins []Plugin) error {
	names := make(map[string]bool, len(plugins))
	for i, p := range plugins {
		switch {
		case p.Name == "":
			return i18n.Errorf("plugins[%d]: empty name", i)
		case names[p.Name]:
			return i18n.Errorf("plugins[%d]: plugin %q is listed twice", i, p.Name)
		}
		names[p.Name] = true
		if len(p.Settings) > 0 {
			var object map[string]json.RawMessage
			if err := json.Unmarshal(p.Settings, &object); err != nil {
				return i18n.Errorf("plugins[%d] (%s): settings must be a JSON object", i, p.Name)
			}
		}
	}
	return nil
}

// Defaults — правило для доменов, которые не попали ни под один паттерн.
type Defaults struct {
	// List — лист по умолчанию. Пусто означает «правила нет».
	List string `json:"list"`
	// AllowDirect разрешает ходить напрямую, когда лист не подобран.
	// ВНИМАНИЕ: при этом наружу светится реальный IP машины.
	AllowDirect        bool     `json:"allow_direct"`
	MaxParallelProxies int      `json:"max_parallel_proxies"`
	MaxConnsPerProxy   int      `json:"max_conns_per_proxy"`
	MITM               bool     `json:"mitm"`
	BanDuration        Duration `json:"ban_duration"`
	// MaxBanDuration — потолок, до которого растёт срок бана. Каждый бан
	// подряд без единого успешного ответа между ними вдвое дольше
	// предыдущего: прокси, мёртвый для сайта надолго, не должен каждые
	// ban_duration проваливать новые запросы. Не больше ban_duration —
	// срок не растёт.
	MaxBanDuration Duration `json:"max_ban_duration"`
	// ConnectTimeout — сколько ждать соединения с сайтом через прокси.
	// Не уложился — прокси для этого домена считается неудачным, и запрос
	// уходит через другой.
	ConnectTimeout Duration `json:"connect_timeout"`
	// ResponseTimeout — сколько ждать от сайта первого байта ответа после
	// того, как соединение есть. Тело ответа может идти сколько угодно.
	ResponseTimeout Duration `json:"response_timeout"`
}

// Таймауты, которые подставляются в defaults, если там пусто.
const (
	DefaultConnectTimeout  = 15 * time.Second
	DefaultResponseTimeout = 60 * time.Second
	// DefaultMaxBanDuration — потолок растущего бана: 5 → 10 → 20 → 40 → 60
	// минут при ban_duration 5m.
	DefaultMaxBanDuration = time.Hour
)

// Proxy — один апстрим-прокси.
//
// Поля разложены по отдельности: так их удобно править в панели и так же
// прокси обычно и продают — «ip:port:логин:пароль». Строку целиком тоже можно
// вставить в URL: при загрузке она разбирается на поля и из файла исчезает.
type Proxy struct {
	// ID — постоянный идентификатор (UUID), по нему прокси состоит в листах.
	// Имя можно менять как угодно, привязки от этого не страдают. Прокси без
	// id получает его при загрузке конфига.
	ID   string `json:"id,omitempty"`
	Name string `json:"name"`
	// Scheme — http, https или socks5. Пусто означает http.
	Scheme   string `json:"scheme,omitempty"`
	Host     string `json:"host,omitempty"`
	Port     int    `json:"port,omitempty"`
	Login    string `json:"login,omitempty"`
	Password string `json:"password,omitempty"`
	// Country и Comment ни на что не влияют, но без них список из полусотни
	// прокси превращается в кашу из адресов.
	Country string `json:"country,omitempty"`
	Comment string `json:"comment,omitempty"`
	// URL — способ задать всё одной строкой: scheme://user:pass@host:port.
	// После разбора поле очищается, в файле остаётся разложенный вид.
	URL string `json:"url,omitempty"`
}

// Normalize разбирает URL в отдельные поля и подставляет умолчания.
func (p *Proxy) Normalize() error {
	if p.URL != "" {
		up, err := forward.ParseUpstream(p.URL)
		if err != nil {
			return err
		}
		if up.Scheme == "direct" {
			p.Scheme, p.Host, p.Port = "direct", "", 0
		} else {
			host, port, err := net.SplitHostPort(up.Addr)
			if err != nil {
				return i18n.Errorf("address %q: %w", up.Addr, err)
			}
			number, err := strconv.Atoi(port)
			if err != nil {
				return i18n.Errorf("port %q: %w", port, err)
			}
			p.Scheme, p.Host, p.Port = up.Scheme, host, number
			p.Login, p.Password = up.User, up.Pass
		}
		p.URL = ""
	}
	if p.Scheme == "" {
		p.Scheme = "http"
	}
	return nil
}

// ConnectURL собирает строку подключения для forward.ParseUpstream.
func (p Proxy) ConnectURL() string {
	if p.Scheme == "direct" {
		return "direct"
	}
	scheme := p.Scheme
	if scheme == "" {
		scheme = "http"
	}
	address := p.Host
	if p.Port > 0 {
		address = net.JoinHostPort(p.Host, strconv.Itoa(p.Port))
	}
	if p.Login == "" && p.Password == "" {
		return scheme + "://" + address
	}
	return scheme + "://" + url.UserPassword(p.Login, p.Password).String() + "@" + address
}

// List — именованный набор прокси.
type List struct {
	Name string `json:"name"`
	// Proxies — id прокси. Имена здесь тоже понимаются (так были устроены
	// конфиги до появления id): при загрузке они заменяются на id.
	Proxies []string `json:"proxies"`
}

// NewID выдаёт случайный UUID версии 4.
func NewID() string {
	var b [16]byte
	rand.Read(b[:]) // с Go 1.24 не возвращает ошибку
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// idNamespace — пространство имён для id, выведенных из имени прокси
// (UUID версии 5): случайное, но постоянное, чтобы одно и то же имя давало
// один и тот же id в любой установке fairway.
var idNamespace = [16]byte{0x6b, 0x2f, 0x0e, 0x91, 0x3c, 0x57, 0x4a, 0xd8, 0x9e, 0x14, 0x27, 0xb0, 0x5d, 0x86, 0xc3, 0x1f}

// IDForName выводит id из имени прокси (UUID версии 5). Нужен там, где id
// в файле нет: конфиг из времён до id, прокси, дописанный руками. Случайный
// id был бы новым при каждом чтении, если файл не удаётся перезаписать
// (только для чтения, как в Docker с config.json:ro), и рейтинг, сохранённый
// по прошлому id, стирался бы на каждом старте и каждой перезагрузке.
func IDForName(name string) string {
	h := sha1.New()
	h.Write(idNamespace[:])
	h.Write([]byte(name))
	var b [16]byte
	copy(b[:], h.Sum(nil))
	b[6] = b[6]&0x0f | 0x50
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// ProxyByID ищет прокси по id.
func (c *Config) ProxyByID(id string) (Proxy, bool) {
	for _, p := range c.Proxies {
		if p.ID == id {
			return p, true
		}
	}
	return Proxy{}, false
}

// Migrated сообщает, что при проверке конфиг был дополнен: прокси получили
// id или ссылки листов переведены с имён на id. Такой конфиг стоит
// сохранить, иначе id будут другими при следующем чтении файла.
func (c *Config) Migrated() bool { return c.migrated }

// Domain — правило для домена: какой лист использовать и как ротировать.
type Domain struct {
	// Pattern — "example.com", "*.example.com" или "*" (все домены).
	Pattern string `json:"pattern"`
	List    string `json:"list"`
	// MaxParallelProxies — сколько РАЗНЫХ прокси листа могут работать
	// на этот домен одновременно. 0 — взять из defaults, -1 — без ограничения.
	MaxParallelProxies int `json:"max_parallel_proxies,omitempty"`
	// MaxConnsPerProxy — лимит одновременных соединений на один прокси.
	// Не даёт задушить лидера рейтинга. 0 — взять из defaults, -1 — без ограничения.
	MaxConnsPerProxy int `json:"max_conns_per_proxy,omitempty"`
	// MITM — расшифровывать TLS или пробрасывать туннель как есть.
	// Не задано (null или поля нет) — наследуется из defaults.
	MITM *bool `json:"mitm,omitempty"`
	// BanDuration — на сколько исключать прокси из ротации после бана.
	// Ноль не пишем в файл: он значит «наследовать», а явный "0s" читался бы
	// как «баны выключены».
	BanDuration Duration `json:"ban_duration,omitempty"`
	// MaxBanDuration — потолок растущего бана, как в defaults; пусто — оттуда.
	MaxBanDuration Duration `json:"max_ban_duration,omitempty"`
	// ConnectTimeout и ResponseTimeout — как в defaults; пусто — оттуда.
	ConnectTimeout  Duration `json:"connect_timeout,omitempty"`
	ResponseTimeout Duration `json:"response_timeout,omitempty"`
	// TLSFingerprint — под какой браузер подделывать TLS-рукопожатие с
	// сайтом ("chrome_133", "firefox_120"…). Работает только с MITM: без
	// расшифровки рукопожатие делает сам клиент. Пусто — рукопожатие Go.
	TLSFingerprint string `json:"tls_fingerprint,omitempty"`
	// UserAgent — что ставить в User-Agent запроса к сайту: пусто — как
	// прислал клиент, "profile" — UA и client hints браузера из
	// tls_fingerprint, иначе — сама строка. Без tls_fingerprint не действует.
	UserAgent string `json:"user_agent,omitempty"`
}

// Duration — time.Duration, записанный в JSON строкой: "5m", "1h30m".
type Duration time.Duration

func (d Duration) String() string          { return time.Duration(d).String() }
func (d Duration) Duration() time.Duration { return time.Duration(d) }

func (d Duration) MarshalJSON() ([]byte, error) {
	return json.Marshal(time.Duration(d).String())
}

func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return i18n.Errorf("duration must be a string like \"5m\": %w", err)
	}
	if s == "" {
		*d = 0
		return nil
	}
	parsed, err := time.ParseDuration(s)
	if err != nil {
		return i18n.Errorf("duration %q: %w", s, err)
	}
	*d = Duration(parsed)
	return nil
}

// Lang — язык из конфига; пустое поле означает язык по умолчанию.
// Конфиг уже прошёл Validate, поэтому ошибка невозможна.
func (c *Config) Lang() i18n.Lang {
	l, _ := i18n.Parse(c.Language)
	return l
}

// Load читает и проверяет конфиг. Если пришлось выдать прокси id или
// перевести листы с имён на id, файл тут же перезаписывается: иначе при
// каждом чтении id были бы новыми. Не вышло записать (файл только для
// чтения) — не беда, конфиг всё равно рабочий.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg, err := Parse(raw)
	if err != nil {
		return nil, err
	}
	if cfg.migrated {
		_ = cfg.Save(path)
	}
	return cfg, nil
}

// Parse разбирает и проверяет конфиг из памяти.
func Parse(raw []byte) (*Config, error) {
	var cfg Config
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields() // опечатка в имени поля не должна молча игнорироваться
	if err := dec.Decode(&cfg); err != nil {
		return nil, i18n.Errorf("parsing config: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// Validate проверяет ссылочную целостность: имена уникальны, листы и прокси
// существуют, URL разбираются. Конфиг с ошибкой не должен применяться.
func (c *Config) Validate() error {
	if _, err := i18n.Parse(c.Language); err != nil {
		return err
	}
	if err := c.ProxyAuth.validate(); err != nil {
		return err
	}
	if err := validatePlugins(c.Plugins); err != nil {
		return err
	}
	proxyNames := make(map[string]string, len(c.Proxies)) // имя -> id
	proxyIDs := make(map[string]bool, len(c.Proxies))
	for i := range c.Proxies {
		p := &c.Proxies[i]
		switch {
		case p.Name == "":
			return i18n.Errorf("proxies[%d]: empty name", i)
		case proxyNames[p.Name] != "":
			return i18n.Errorf("proxies[%d]: name %q is already taken", i, p.Name)
		}
		if p.ID == "" {
			p.ID = IDForName(p.Name)
			c.migrated = true
		}
		if proxyIDs[p.ID] {
			// Так бывает, когда прокси копируют в файле целиком вместе с id.
			return i18n.Errorf("proxies[%d] (%s): id %q is already taken", i, p.Name, p.ID)
		}
		proxyIDs[p.ID] = true
		// Разбираем здесь, а не при загрузке: так одна форма приходит и из
		// файла, и из панели, и проверяется одинаково.
		if err := p.Normalize(); err != nil {
			return fmt.Errorf("proxies[%d] (%s): %w", i, p.Name, err)
		}
		if p.Scheme != "direct" {
			switch {
			case p.Host == "":
				return i18n.Errorf("proxies[%d] (%s): no address", i, p.Name)
			case p.Port <= 0 || p.Port > 65535:
				return i18n.Errorf("proxies[%d] (%s): port %d out of range", i, p.Name, p.Port)
			}
		}
		if _, err := forward.ParseUpstream(p.ConnectURL()); err != nil {
			return fmt.Errorf("proxies[%d] (%s): %w", i, p.Name, err)
		}
		proxyNames[p.Name] = p.ID
	}

	listNames := make(map[string]bool, len(c.Lists))
	for i, l := range c.Lists {
		switch {
		case l.Name == "":
			return i18n.Errorf("lists[%d]: empty name", i)
		case listNames[l.Name]:
			return i18n.Errorf("lists[%d]: name %q is already taken", i, l.Name)
		case len(l.Proxies) == 0:
			return i18n.Errorf("lists[%d] (%s): empty list", i, l.Name)
		}
		for j, ref := range l.Proxies {
			if proxyIDs[ref] {
				continue
			}
			// Старая привязка по имени: переводим на id, не теряя её.
			id, ok := proxyNames[ref]
			if !ok {
				return i18n.Errorf("lists[%d] (%s): no proxy with id or name %q", i, l.Name, ref)
			}
			c.Lists[i].Proxies[j] = id
			c.migrated = true
		}
		listNames[l.Name] = true
	}

	patterns := make(map[string]bool, len(c.Domains))
	for i, d := range c.Domains {
		switch {
		case d.Pattern == "":
			return i18n.Errorf("domains[%d]: empty pattern", i)
		case patterns[d.Pattern]:
			return i18n.Errorf("domains[%d]: pattern %q is already defined", i, d.Pattern)
		case d.List == "":
			return i18n.Errorf("domains[%d] (%s): no list", i, d.Pattern)
		case !listNames[d.List]:
			return i18n.Errorf("domains[%d] (%s): no list named %q", i, d.Pattern, d.List)
		case d.MaxParallelProxies < -1 || d.MaxConnsPerProxy < -1:
			return i18n.Errorf("domains[%d] (%s): a limit below -1 makes no sense (0 — inherit, -1 — unlimited)", i, d.Pattern)
		case d.ConnectTimeout < 0 || d.ResponseTimeout < 0:
			return i18n.Errorf("domains[%d] (%s): a timeout cannot be negative", i, d.Pattern)
		case d.BanDuration < 0 || d.MaxBanDuration < 0:
			return i18n.Errorf("domains[%d] (%s): a ban duration cannot be negative", i, d.Pattern)
		case d.TLSFingerprint != "" && !fingerprintKnown(d.TLSFingerprint):
			return i18n.Errorf("domains[%d] (%s): unknown TLS fingerprint %q, available: %s", i, d.Pattern, d.TLSFingerprint, strings.Join(fingerprint.Names(), ", "))
		case d.UserAgent != "" && d.TLSFingerprint == "":
			return i18n.Errorf("domains[%d] (%s): user_agent works only together with tls_fingerprint", i, d.Pattern)
		}
		if err := validatePattern(d.Pattern); err != nil {
			return fmt.Errorf("domains[%d]: %w", i, err)
		}
		patterns[d.Pattern] = true
	}

	if c.Defaults.List != "" && !listNames[c.Defaults.List] {
		return i18n.Errorf("defaults: no list named %q", c.Defaults.List)
	}
	// -1 в defaults означает то же, что и в правиле домена: без ограничения.
	// Ноль там значит ровно это же, но запрещать -1 было бы неожиданно.
	if c.Defaults.MaxParallelProxies < -1 || c.Defaults.MaxConnsPerProxy < -1 {
		return i18n.Errorf("defaults: a limit below -1 makes no sense (0 and -1 — unlimited)")
	}
	if c.Defaults.ConnectTimeout < 0 || c.Defaults.ResponseTimeout < 0 {
		return i18n.Errorf("defaults: a timeout cannot be negative")
	}
	if c.Defaults.BanDuration < 0 || c.Defaults.MaxBanDuration < 0 {
		return i18n.Errorf("defaults: a ban duration cannot be negative")
	}
	// Пустые таймауты заполняются, и файл переписывается: значения должны
	// быть видны в конфиге, чтобы было ясно, что менять.
	if c.Defaults.ConnectTimeout == 0 {
		c.Defaults.ConnectTimeout = Duration(DefaultConnectTimeout)
		c.migrated = true
	}
	if c.Defaults.ResponseTimeout == 0 {
		c.Defaults.ResponseTimeout = Duration(DefaultResponseTimeout)
		c.migrated = true
	}
	if c.Defaults.MaxBanDuration == 0 {
		c.Defaults.MaxBanDuration = Duration(DefaultMaxBanDuration)
		c.migrated = true
	}
	return nil
}

// validatePattern не пускает формы, которые matcher не поддерживает.
func validatePattern(p string) error {
	if p == "*" || !strings.Contains(p, "*") {
		return nil
	}
	if strings.HasPrefix(p, "*.") && !strings.Contains(p[2:], "*") {
		return nil
	}
	return i18n.Errorf("pattern %q: only \"example.com\", \"*.example.com\" and \"*\" are supported", p)
}

// Example — конфиг, который создаётся при первом запуске.
func Example() *Config {
	return &Config{
		Language: string(i18n.Default),
		Defaults: Defaults{
			AllowDirect:      true,
			MaxConnsPerProxy: 32,
			BanDuration:      Duration(5 * time.Minute),
			MaxBanDuration:   Duration(DefaultMaxBanDuration),
			ConnectTimeout:   Duration(DefaultConnectTimeout),
			ResponseTimeout:  Duration(DefaultResponseTimeout),
		},
		Proxies: []Proxy{},
		Lists:   []List{},
		Domains: []Domain{},
	}
}

// Save записывает конфиг в файл в читаемом виде.
func (c *Config) Save(path string) error {
	raw, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	// Конфиг может быть ссылкой (например, в каталог с бэкапами) —
	// пишем в сам файл, а не заменяем ссылку обычным файлом.
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	return writeFileAtomic(path, append(raw, '\n'))
}

// writeFileAtomic заменяет файл целиком: пишет рядом во временный, сбрасывает
// на диск и переименовывает поверх. Простая запись сначала обрезает файл, и
// сбой посреди неё (питание, полный диск) оставлял пустой конфиг — с ним
// fairway не запускается, а прокси и пароль пропадают.
//
// Два случая, где замена невозможна, но и прежняя запись на месте ничем не
// хуже: каталог закрыт на запись (файл отдан сервису, а каталог — нет) и
// файл смонтирован в контейнер отдельно (docker -v config.json:...), когда
// rename поверх точки монтирования запрещён. Там пишем как раньше. Ошибка
// самой записи (места нет) обратно не откатывается: старый файл цел.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".*.tmp")
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return os.WriteFile(path, data, 0o600)
		}
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // после rename файла уже нет, ошибка не важна

	// Права у заменённого файла должны остаться прежними.
	if fi, err := os.Stat(path); err == nil {
		_ = tmp.Chmod(fi.Mode().Perm())
	}
	_, err = tmp.Write(data)
	if err == nil {
		err = tmp.Sync()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return os.WriteFile(path, data, 0o600)
	}
	// Запись о переименовании тоже должна дойти до диска. На Windows
	// каталог так не синхронизировать — там это молча пропускается.
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

// fingerprintKnown — есть ли такой профиль TLS-отпечатка.
func fingerprintKnown(name string) bool {
	_, ok := fingerprint.Lookup(name)
	return ok
}
