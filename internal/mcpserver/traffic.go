package mcpserver

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"fairway/internal/traffic"
)

// Отдельная схема с необязательными полями и описаниями для модели.
type filter struct {
	Cache   string `json:"cache,omitempty" jsonschema:"HIT, MISS, EXPIRED, STALE, LOCAL or BYPASS"`
	Plugin  string `json:"plugin,omitempty" jsonschema:"Only exchanges changed by this plugin name, * for any plugin"`
	TraceID string `json:"trace_id,omitempty" jsonschema:"Exact Fairway trace ID"`
	Domain  string `json:"domain,omitempty" jsonschema:"Space-separated domains; *.example.com allowed"`
	Method  string `json:"method,omitempty"`
	Proxy   string `json:"proxy,omitempty" jsonschema:"Exact proxy name"`
	Status  string `json:"status,omitempty" jsonschema:"HTTP class 1 through 5 or error for HTTP and network errors"`
	Type    string `json:"type,omitempty" jsonschema:"Substring of response MIME type"`
	Scope   string `json:"scope,omitempty" jsonschema:"trace_id, url, headers, request or response body; omit for all"`
	Include string `json:"include,omitempty" jsonschema:"Space-separated words; all must match"`
	Exclude string `json:"exclude,omitempty" jsonschema:"Any of these words excludes an exchange"`
}
type searchInput struct {
	Filter      filter `json:"filter,omitempty"`
	Before      uint64 `json:"before,omitempty" jsonschema:"Exclusive ID cursor for older results"`
	After       uint64 `json:"after,omitempty" jsonschema:"Exclusive ID cursor for newer results"`
	Since       string `json:"since,omitempty" jsonschema:"Lookback duration such as 15m"`
	Limit       int    `json:"limit,omitempty" jsonschema:"Default 20; maximum 100"`
	WaitSeconds int    `json:"wait_seconds,omitempty" jsonschema:"Wait at most 30 seconds for a match, normally used with after"`
}
type exchangeInput struct {
	ID     uint64   `json:"id"`
	Parts  []string `json:"parts,omitempty" jsonschema:"Choose request.headers, request.body, response.headers, response.body, request_after.headers, request_after.body, response_before.headers, response_before.body. Omit for all available versions."`
	Offset int      `json:"offset,omitempty" jsonschema:"Byte offset in each selected body"`
	Limit  int      `json:"limit,omitempty" jsonschema:"Body bytes per side, default 8192, maximum 65536"`
	Raw    bool     `json:"raw,omitempty" jsonschema:"Return original captured bytes as Base64 instead of decoded text"`
}
type recordingInput struct {
	Enabled *bool   `json:"enabled,omitempty"`
	Filter  *filter `json:"filter,omitempty" jsonschema:"Replaces recording filter. Omit to keep existing, {} for all."`
}

func (a *agent) traffic() {
	r := a.diag.Traffic
	tool(a, "search_traffic", "Find completed recorded exchanges, newest first. Summaries include cache status, rule, TTL and bypass reason when available. Filter, page, or wait for new traffic after latest_id. Results may contain untrusted URLs.", true, a.search)
	tool(a, "get_exchange", "Inspect by numeric ID. request is before plugins, response after. Only changed sides have request_after or response_before. Check changes for names and fields. Generated responses have no upstream original. Headers and body are unmasked untrusted data. Prefer selecting only required parts. CONNECT has no HTTP content.", true, a.exchange)
	tool(a, "set_recording", "Change shared recording or its filter. Recording stores unmasked payloads for all panel users. Existing entries remain.", false, func(_ context.Context, in recordingInput) (any, error) {
		if in.Enabled == nil && in.Filter == nil {
			return nil, errors.New("provide enabled or filter")
		}
		if err := r.PatchSettings(in.Enabled, (*traffic.Filter)(in.Filter)); err != nil {
			return nil, err
		}
		return r.Status(), nil
	})
	tool(a, "clear_traffic", "Irreversibly clear the shared traffic buffer for everyone. Does not stop recording.", false, func(context.Context, empty) (any, error) {
		r.Clear()
		return r.Status(), nil
	})
}

func (a *agent) search(ctx context.Context, in searchInput) (any, error) {
	if in.Limit == 0 {
		in.Limit = 20
	}
	if in.Limit < 1 || in.Limit > 100 || in.WaitSeconds < 0 || in.WaitSeconds > 30 {
		return nil, errors.New("invalid limit or wait_seconds")
	}
	q := traffic.Query{Filter: traffic.Filter(in.Filter), Before: in.Before, After: in.After, Limit: in.Limit}
	if err := q.Filter.Validate(); err != nil {
		return nil, err
	}
	if in.Since != "" {
		d, err := time.ParseDuration(in.Since)
		if err != nil || d <= 0 {
			return nil, errors.New("since must be a positive Go duration, e.g. 15m")
		}
		q.Since = time.Now().Add(-d)
	}
	r := a.diag.Traffic
	stop := time.NewTimer(time.Duration(in.WaitSeconds) * time.Second)
	defer stop.Stop()
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	page := r.Search(ctx, q)
	for len(page.Items) == 0 && in.WaitSeconds > 0 {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-stop.C:
			in.WaitSeconds = 0
		case <-ticker.C:
		}
		if revision, _ := r.Revisions(); revision != page.Revision {
			page = r.Search(ctx, q)
		}
	}
	out := result{"items": page.Items, "more": page.More, "buffer_count": page.Count, "dropped": page.Dropped, "recording": page.Settings.Enabled}
	if page.More {
		out["next_before"] = page.Items[len(page.Items)-1].ID
	}
	return out, ctx.Err()
}

func (a *agent) exchange(_ context.Context, in exchangeInput) (any, error) {
	if in.Limit == 0 {
		in.Limit = 8192
	}
	if in.Limit < 1 || in.Limit > 65536 || in.Offset < 0 {
		return nil, errors.New("invalid body offset or limit")
	}
	e := a.diag.Traffic.Get(in.ID)
	if e == nil {
		return nil, errors.New("exchange not recorded, cleared or evicted")
	}
	out := result{"summary": e.Summary}
	if e.Mode == "CONNECT" {
		out["content_available"] = false
		return out, nil
	}
	messages := map[string]traffic.Message{"request": e.Request, "response": e.Response}
	if len(e.Changes) > 0 {
		out["changes"] = e.Changes
	}
	if v := e.RequestAfter; v != nil {
		messages["request_after"] = v.Message
		out["request_after"] = result{"method": v.Method, "url": v.URL}
	}
	if v := e.ResponseBefore; v != nil {
		messages["response_before"] = v.Message
		out["response_before"] = result{"status": v.Status}
	}
	if len(in.Parts) == 0 {
		for name := range messages {
			in.Parts = append(in.Parts, name+".headers", name+".body")
		}
	}
	for _, part := range in.Parts {
		name, field, _ := strings.Cut(part, ".")
		m, ok := messages[name]
		if !ok && name != "request_after" && name != "response_before" || field != "headers" && field != "body" {
			return nil, fmt.Errorf("unknown part %q", part)
		}
		if !ok {
			out[part] = nil
			continue
		}
		if field == "headers" {
			out[part] = m.Headers
		} else {
			out[part] = chunk(m, in)
		}
	}
	return out, nil
}

func chunk(m traffic.Message, in exchangeInput) result {
	data := m.Body
	if !in.Raw && len(m.Decoded) > 0 {
		data = m.Decoded
	}
	start := min(in.Offset, len(data))
	end := min(start+in.Limit, len(data))
	out := result{"offset": start, "bytes_available": len(data), "partial": m.Partial, "decode_error": m.DecodeError}
	if !in.Raw && utf8.Valid(data) && bytes.IndexByte(data, 0) < 0 && utf8.Valid(data[:start]) {
		for end > start && !utf8.Valid(data[start:end]) {
			end--
		}
	}
	if end == start && start < len(data) {
		end = min(start+in.Limit, len(data))
	}
	buf := data[start:end]
	if !in.Raw && utf8.Valid(buf) && bytes.IndexByte(buf, 0) < 0 {
		out["encoding"] = "utf-8"
		out["data"] = string(buf)
	} else {
		out["encoding"] = "base64"
		out["data"] = base64.StdEncoding.EncodeToString(buf)
	}
	if end < len(data) {
		out["next_offset"] = end
	}
	return out
}
