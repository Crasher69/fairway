package rating

import (
	"errors"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	Manual    = "manual"
	Automatic = "automatic"
)

type Ban struct {
	Source string    `json:"source"`
	Until  time.Time `json:"until"`
	Reason string    `json:"reason"`
}

// ActiveBans возвращает ручной запрет первым. Поля автоматического
// бана в файле рейтингов сохраняют формат предыдущих версий.
func (s Snapshot) ActiveBans(now time.Time) []Ban {
	var out []Ban
	if now.Before(s.ManualBan.Until) {
		out = append(out, s.ManualBan)
	}
	if now.Before(s.BannedUntil) {
		out = append(out, Ban{Source: Automatic, Until: s.BannedUntil, Reason: s.BanReason})
	}
	return out
}

func (s Snapshot) Banned(now time.Time) bool {
	return now.Before(s.ManualBan.Until) || now.Before(s.BannedUntil)
}

// BanProxy назначает или заменяет только ручной бан. Не создаёт замеров,
// не меняет счётчики отказов, срок автобана или статус проверки.
func (r *Registry) BanProxy(domain, id string, duration time.Duration, reason string) error {
	reason = strings.TrimSpace(reason)
	if domain == "" || id == "" {
		return errors.New("domain and proxy are required")
	}
	if duration <= 0 {
		return errors.New("duration must be positive")
	}
	if reason == "" || utf8.RuneCountInString(reason) > 512 || strings.IndexFunc(reason, unicode.IsControl) >= 0 {
		return errors.New("reason must be a single line of 1 to 512 characters")
	}
	s := r.Stats(domain, id)
	s.mu.Lock()
	now := r.now()
	ban := Ban{Source: Manual, Until: now.Add(duration), Reason: reason}
	s.manual = ban
	s.lastUsed = now
	s.mu.Unlock()
	if r.OnBan != nil {
		r.OnBan(domain, id, ban)
	}
	return nil
}

// ManuallyBanned проверяет уже выданный маршрут без создания статистики.
func (r *Registry) ManuallyBanned(domain, id string) bool {
	r.mu.RLock()
	s := r.byDomain[domain][id]
	r.mu.RUnlock()
	return s != nil && s.activeBan(r.now()).Source == Manual
}
