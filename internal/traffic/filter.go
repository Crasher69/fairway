package traffic

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// Один язык фильтров для записи и просмотра, сами фильтры независимы.
type Filter struct {
	Cache   string `json:"cache,omitempty"`
	Plugin  string `json:"plugin,omitempty"`
	TraceID string `json:"trace_id,omitempty"`
	Domain  string `json:"domain"`
	Method  string `json:"method"`
	Proxy   string `json:"proxy"`
	Status  string `json:"status"`
	Type    string `json:"type"`
	Scope   string `json:"scope"`
	Include string `json:"include"`
	Exclude string `json:"exclude"`
}

func (f Filter) Validate() error {
	for _, v := range []string{f.Cache, f.Plugin, f.TraceID, f.Domain, f.Method, f.Status, f.Proxy, f.Type, f.Scope, f.Include, f.Exclude} {
		if len(v) > 1024 {
			return fmt.Errorf("filter too long")
		}
	}
	switch f.Scope {
	case "", "trace_id", "url", "headers", "request", "response":
	default:
		return fmt.Errorf("invalid search scope")
	}
	switch f.Status {
	case "", "1", "2", "3", "4", "5", "error":
	default:
		return fmt.Errorf("invalid status group")
	}
	return nil
}

func words(s string) []string {
	return strings.Fields(strings.ReplaceAll(strings.ToLower(s), ",", " "))
}

func (f Filter) acceptRequest(domain, method string) bool {
	if f.Method != "" && !strings.EqualFold(f.Method, method) {
		return false
	}
	if strings.TrimSpace(f.Domain) == "" {
		return true
	}
	for _, d := range words(f.Domain) {
		if d == "*" || d == domain || strings.HasPrefix(d, "*.") && strings.HasSuffix(domain, d[1:]) {
			return true
		}
	}
	return false
}

func (m *Message) text() string {
	if m.Decoded != nil {
		return string(m.Decoded)
	}
	return string(m.Body)
}

func headers(h http.Header) string {
	var b strings.Builder
	for k, vs := range h {
		for _, v := range vs {
			b.WriteString(k + ": " + v + "\n")
		}
	}
	return b.String()
}

func (f Filter) match(e *Entry) bool {
	if f.Cache != "" && (e.Cache == nil || !strings.EqualFold(e.Cache.State, f.Cache)) {
		return false
	}
	if f.TraceID != "" && f.TraceID != e.TraceID {
		return false
	}
	if !f.acceptRequest(e.Domain, e.Method) || f.Proxy != "" && !strings.EqualFold(f.Proxy, e.Proxy) {
		return false
	}
	if f.Status == "error" {
		if e.Status < 400 && e.Error == "" {
			return false
		}
	} else if f.Status != "" && strconv.Itoa(e.Status/100) != f.Status {
		return false
	}
	if f.Type != "" && !strings.Contains(e.Type, strings.ToLower(f.Type)) {
		return false
	}
	if name := strings.TrimSpace(f.Plugin); name != "" {
		found := false
		for _, ch := range e.Changes {
			if name == "*" || strings.EqualFold(name, ch.Plugin) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if f.Include == "" && f.Exclude == "" {
		return true
	}
	var text string
	switch f.Scope {
	case "trace_id":
		text = e.TraceID
	case "url":
		text = e.URL
	case "headers":
		text = headers(e.Request.Headers) + headers(e.Response.Headers)
	case "request":
		text = e.Request.text()
	case "response":
		text = e.Response.text()
	default:
		text = strings.Join([]string{e.TraceID, e.Method, e.URL, e.Proxy, strconv.Itoa(e.Status), e.Error, headers(e.Request.Headers), e.Request.text(), headers(e.Response.Headers), e.Response.text()}, "\n")
	}
	if v := e.RequestAfter; v != nil {
		switch f.Scope {
		case "url":
			text += "\n" + v.URL
		case "headers":
			text += "\n" + headers(v.Headers)
		case "request":
			text += "\n" + v.text()
		case "":
			text += "\n" + strings.Join([]string{v.Method, v.URL, headers(v.Headers), v.text()}, "\n")
		}
	}
	if v := e.ResponseBefore; v != nil {
		switch f.Scope {
		case "headers":
			text += "\n" + headers(v.Headers)
		case "response":
			text += "\n" + v.text()
		case "":
			text += "\n" + strings.Join([]string{strconv.Itoa(v.Status), headers(v.Headers), v.text()}, "\n")
		}
	}
	text = strings.ToLower(text)
	for _, term := range words(f.Exclude) {
		if strings.Contains(text, term) {
			return false
		}
	}
	for _, term := range words(f.Include) {
		if !strings.Contains(text, term) {
			return false
		}
	}
	return true
}

type Query struct {
	After  uint64    `json:"after,omitempty"`
	Since  time.Time `json:"since,omitempty"`
	Limit  int       `json:"limit,omitempty"`
	Filter Filter    `json:"filter"`
	Before uint64    `json:"before"`
}

type Page struct {
	Settings Settings  `json:"settings"`
	Items    []Summary `json:"items"`
	More     bool      `json:"more"`
	Count    int       `json:"count"`
	Used     int       `json:"used"`
	Dropped  uint64    `json:"dropped"`
	Revision uint64    `json:"revision"`
	Domains  []string  `json:"domains"`
	Proxies  []string  `json:"proxies"`
}

// Фильтруем без блокировки записи. Курсор не сдвигается от новых запросов.
// Заголовки и тела остаются на сервере до открытия конкретной строки.
func (r *Recorder) Search(ctx context.Context, q Query) Page {
	r.mu.Lock()
	entries := append([]*Entry(nil), r.entries...)
	p := Page{Settings: r.settings, Count: len(entries), Used: r.used, Dropped: r.dropped, Revision: r.revision, Items: []Summary{}}
	r.mu.Unlock()
	limit := q.Limit
	if limit <= 0 || limit > 100 {
		limit = 100
	}
	domains, proxies := map[string]bool{}, map[string]bool{}
	for i := len(entries) - 1; i >= 0; i-- {
		if ctx.Err() != nil {
			break
		}
		e := entries[i]
		if !domains[e.Domain] {
			domains[e.Domain] = true
			p.Domains = append(p.Domains, e.Domain)
		}
		if e.Proxy != "" && !proxies[e.Proxy] {
			proxies[e.Proxy] = true
			p.Proxies = append(p.Proxies, e.Proxy)
		}
		if p.More || e.ID <= q.After || e.At.Before(q.Since) || q.Before != 0 && e.ID >= q.Before || !q.Filter.match(e) {
			continue
		}
		if len(p.Items) == limit {
			p.More = true
			continue
		}
		p.Items = append(p.Items, e.Summary)
	}
	return p
}
