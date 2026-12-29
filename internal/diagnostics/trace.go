package diagnostics

import (
	"context"
	"errors"
	"time"

	"fairway/internal/stats"
	"fairway/internal/traffic"
)

// Измерения хранятся и при выключенной записи. Буферы независимы:
// обмен может остаться без ранних попыток и наоборот.
type Trace struct {
	TraceID      string           `json:"trace_id"`
	Attempts     []stats.Event    `json:"attempts"`
	Exchange     *traffic.Summary `json:"exchange,omitempty"`
	MissingStart bool             `json:"missing_start"`
}

func (s *Service) Trace(ctx context.Context, id string) (Trace, error) {
	if id == "" {
		return Trace{}, errors.New("trace_id is required")
	}
	out := Trace{TraceID: id, Attempts: s.Recorder.Trace(id)}
	if s.Traffic != nil {
		page := s.Traffic.Search(ctx, traffic.Query{Filter: traffic.Filter{TraceID: id}, Limit: 1})
		if len(page.Items) > 0 {
			out.Exchange = &page.Items[0]
		}
	}
	if len(out.Attempts) == 0 && out.Exchange == nil {
		return Trace{}, errors.New("trace not found in either buffer")
	}
	out.MissingStart = len(out.Attempts) == 0 || out.Attempts[0].Attempt > 1
	return out, nil
}

type ProxyReport struct {
	Proxy   ProxyInfo               `json:"proxy"`
	Lists   []string                `json:"lists"`
	Domains map[string]ProxyHistory `json:"domains"`
}

func (s *Service) Proxy(key string) (ProxyReport, error) {
	var result ProxyReport
	for _, p := range s.Proxies() {
		if p.ID == key {
			result.Proxy = p
			break
		}
		if p.Name == key {
			result.Proxy = p
		}
	}
	if result.Proxy.ID == "" {
		return result, errors.New("proxy not found")
	}
	id := result.Proxy.ID
	result.Lists = []string{}
	for _, l := range s.Config().Lists {
		for _, ref := range l.Proxies {
			if ref == id {
				result.Lists = append(result.Lists, l.Name)
				break
			}
		}
	}
	result.Domains = map[string]ProxyHistory{}
	now := time.Now()
	for _, domain := range s.Ratings.Domains() {
		st, ok := s.Ratings.Snapshot(domain).Proxies[id]
		if !ok {
			continue
		}
		row := ProxyHistory{InFlight: s.Pool.InFlight(domain)[id]}
		row.measurements(st, now)
		result.Domains[domain] = row
	}
	return result, nil
}
