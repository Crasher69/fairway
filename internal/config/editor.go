package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"sync"
)

// Editor меняет конфиг на диске и применяет его на лету.
//
// Им пользуются все, кто правит конфиг программно: панель, а дальше и
// плагины. Дисциплина у всех одна: правки идут по очереди (mutex), каждая
// проверяется целиком до записи, и файл на диске остаётся единственным
// источником правды — сторож перечитает его и применит теми же путями, что
// и ручную правку.
type Editor struct {
	Path string
	// Current отдаёт конфиг, применённый последним.
	Current func() *Config
	// Apply применяет новый конфиг к живому пулу.
	Apply func(*Config) error
	// Для ограниченных правок не запускаем переобнаружение плагинов.
	ApplyWithoutPluginScan func(*Config) error
	// Write, если задан, выполняет запись файла. Это сторож конфига
	// (Watcher.Write): он пишет под своим замком и отмечает запись
	// применённой, чтобы не принять её за чужую правку и не применить
	// второй раз. Может быть nil.
	Write func(save func() error) error

	mu sync.Mutex
	// Ограниченное представление делегирует работу исходному редактору:
	// блокировка, сохранение и применение общие с панелью.
	parent   *Editor
	restrict func() bool
}

var ErrBindings = errors.New("MCP cannot add, remove or change domain-to-list bindings, including the default list")

// ForMCP выдаёт представление с ограниченными правами, без доступа
// к настройкам плагинов, паролю панели и привязкам доменов.
func (e *Editor) ForMCP() *Editor {
	return e.RestrictWhile(func() bool { return true })
}

// RestrictWhile используется в том числе для асинхронных правок из плагинов.
func (e *Editor) RestrictWhile(active func() bool) *Editor {
	if e == nil || e.parent != nil {
		return e
	}
	return &Editor{parent: e, restrict: active}
}

func bindings(c *Config) map[string]string {
	out := make(map[string]string, len(c.Domains)+1)
	out[""] = c.Defaults.List
	for _, d := range c.Domains {
		out[d.Pattern] = d.List
	}
	return out
}

// Сравниваем сериализованные настройки. Пробелы в RawMessage после
// сохранения с отступами не считаются изменением.
func checkMCPChanges(before, after *Config) error {
	if !maps.Equal(bindings(before), bindings(after)) {
		return ErrBindings
	}
	if before.AdminPassword != after.AdminPassword {
		return errors.New("MCP cannot change the panel password")
	}
	a, err := json.Marshal(before.Plugins)
	if err != nil {
		return err
	}
	b, err := json.Marshal(after.Plugins)
	if err != nil {
		return err
	}
	if !bytes.Equal(a, b) && (len(before.Plugins) != 0 || len(after.Plugins) != 0) {
		return errors.New("MCP cannot change plugin settings, permissions or state")
	}
	return nil
}

// ErrNoEditor означает, что запись не настроена (например, конфиг задан
// флагами -upstream и файла нет).
var ErrNoEditor = errors.New("config editing is unavailable")

// Edit применяет изменение к копии конфига, проверяет и сохраняет. Ошибка
// из change прерывает правку: файл не трогается, пул тоже.
func (e *Editor) Edit(change func(*Config) error) (*Config, error) {
	var restrict func() bool
	if e != nil && e.parent != nil {
		restrict = e.restrict
		e = e.parent
	}
	if e == nil || e.Path == "" {
		return nil, ErrNoEditor
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	before := e.Current()
	next := before.Clone()
	if err := change(next); err != nil {
		return nil, err
	}
	// Проверяем до записи: битый конфиг не должен попасть на диск даже
	// на мгновение — его подхватит сторож и начнёт ругаться.
	if err := next.Validate(); err != nil {
		return nil, err
	}
	apply := e.Apply
	if restrict != nil && restrict() {
		if err := checkMCPChanges(before, next); err != nil {
			return nil, err
		}
		if e.ApplyWithoutPluginScan != nil {
			apply = e.ApplyWithoutPluginScan
		}
	}
	save := func() error { return next.Save(e.Path) }
	if e.Write != nil {
		if err := e.Write(save); err != nil {
			return nil, err
		}
	} else if err := save(); err != nil {
		return nil, err
	}
	if err := apply(next); err != nil {
		return nil, err
	}
	return next, nil
}

// Reload перечитывает конфиг с диска и применяет его. Нужен, когда файл
// правили руками и ждать опроса сторожа не хочется. Ошибки чтения и
// применения различаются, чтобы вызывающий мог объяснить, что случилось.
func (e *Editor) Reload() (*Config, error) {
	fixed := e != nil && e.parent != nil && e.restrict()
	if e != nil && e.parent != nil {
		e = e.parent
	}
	if e == nil || e.Path == "" {
		return nil, ErrNoEditor
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	var cfg *Config
	var err error
	if fixed {
		// Parse без побочного сохранения миграции до проверки привязок.
		var raw []byte
		raw, err = os.ReadFile(e.Path)
		if err == nil {
			cfg, err = Parse(raw)
		}
		if err == nil {
			if err := checkMCPChanges(e.Current(), cfg); err != nil {
				return nil, err
			}
		}
	} else {
		cfg, err = Load(e.Path)
	}
	if err != nil {
		return nil, &ReloadError{Err: err}
	}
	apply := e.Apply
	if fixed && e.ApplyWithoutPluginScan != nil {
		apply = e.ApplyWithoutPluginScan
	}
	if err := apply(cfg); err != nil {
		return nil, &ReloadError{Err: err, Applying: true}
	}
	return cfg, nil
}

// ReloadError — ошибка Reload: при чтении файла или при применении.
type ReloadError struct {
	Err      error
	Applying bool
}

func (e *ReloadError) Error() string { return e.Err.Error() }
func (e *ReloadError) Unwrap() error { return e.Err }

// Clone делает глубокую копию: менять живой конфиг на месте нельзя, его
// в этот момент читают обработчики запросов.
func (c *Config) Clone() *Config {
	dst := &Config{
		Defaults: c.Defaults,
		Language: c.Language,
		// Пароль панели копируется вместе с остальным: иначе любая правка
		// из панели молча снимала бы его.
		AdminPassword: c.AdminPassword,
		ProxyAuth:     c.ProxyAuth,
	}
	dst.ProxyAuth.Users = append([]ProxyUser(nil), c.ProxyAuth.Users...)
	dst.Proxies = append([]Proxy(nil), c.Proxies...)
	dst.Lists = append([]List(nil), c.Lists...)
	for i, l := range c.Lists {
		dst.Lists[i].Proxies = append([]string(nil), l.Proxies...)
	}
	dst.Domains = append([]Domain(nil), c.Domains...)
	for i, d := range c.Domains {
		if d.MITM != nil {
			mitm := *d.MITM
			dst.Domains[i].MITM = &mitm
		}
	}
	dst.Plugins = append([]Plugin(nil), c.Plugins...)
	for i, p := range c.Plugins {
		dst.Plugins[i].Granted = append([]string(nil), p.Granted...)
		dst.Plugins[i].Settings = append(json.RawMessage(nil), p.Settings...)
	}
	return dst
}
