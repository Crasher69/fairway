package diagnostics

import (
	"errors"
	"net/netip"
	"strings"
	"time"
	"unicode"
)

// ID имеет приоритет, если он совпадает с именем другого прокси.
func (s *Service) proxyID(key string) string {
	var id string
	for _, p := range s.Pool.Proxies() {
		if p.ID == key {
			return key
		}
		if p.Name == key {
			id = p.ID
		}
	}
	return id
}

func exactHost(domain string) bool {
	if _, err := netip.ParseAddr(domain); err == nil {
		return true
	}
	if len(domain) > 253 {
		return false
	}
	for _, label := range strings.Split(domain, ".") {
		if len(label) == 0 || len(label) > 63 || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
		for _, r := range label {
			if r != '-' && r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
				return false
			}
		}
	}
	return true
}

func (s *Service) BanProxy(domain, proxy string, duration time.Duration, reason string) (Domain, error) {
	domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(domain)), ".")
	if !exactHost(domain) {
		return Domain{}, errors.New("expected a single hostname or IP, without a scheme, port or wildcard")
	}
	id := s.proxyID(proxy)
	if id == "" {
		return Domain{}, errors.New("proxy not found")
	}
	if !s.listMembers(domain)[id] {
		return Domain{}, errors.New("proxy is not in the effective list for this domain")
	}
	if err := s.Ratings.BanProxy(domain, id, duration, reason); err != nil {
		return Domain{}, err
	}
	return s.Domain(domain), nil
}

func (s *Service) Unban(domain, proxy, source string) bool {
	id := s.proxyID(proxy)
	if id == "" {
		id = proxy // разрешаем снять и старый бан по ID
	}
	return s.Ratings.UnbanSource(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), ".")), id, source)
}
