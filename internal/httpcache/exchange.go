package httpcache

import (
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Exchange lives until the forwarding code finishes writing the entire response.
type Exchange struct {
	Info         Info
	store        *Store
	plan         Plan
	req          *http.Request
	base, domain string
	generation   uint64
	flight       chan struct{}
	old          *Entry
	pending      *recording
	refresh      bool
}

var replayKeys = []string{"Accept-Encoding", "Accept-Language", "User-Agent", "Accept", "Origin"}

func tokens(h http.Header, key string) []string {
	var out []string
	for _, v := range h.Values(key) {
		for _, part := range strings.Split(v, ",") {
			if p := strings.TrimSpace(part); p != "" {
				out = append(out, strings.ToLower(p))
			}
		}
	}
	return out
}
func directive(h http.Header, word string) bool {
	for _, v := range tokens(h, "Cache-Control") {
		k, _, _ := strings.Cut(v, "=")
		if strings.TrimSpace(k) == word {
			return true
		}
	}
	return false
}
func variant(h http.Header, keys []string) string {
	var values [][]string
	for _, k := range keys {
		values = append(values, h.Values(k))
	}
	return hash(values)
}
func response(req *http.Request, body io.ReadCloser, n int64, h http.Header) *http.Response {
	h.Set("Content-Length", strconv.FormatInt(n, 10))
	return &http.Response{StatusCode: 200, Status: "200 OK", Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1, Header: h, ContentLength: n, Body: body, Request: req}
}
func (x *Exchange) skip(reason string) { x.Info.State = "BYPASS"; x.Info.Reason = reason }
func (s *Store) Begin(p Plan, r *http.Request) (*Exchange, *http.Response) {
	x := &Exchange{store: s, req: r.Clone(r.Context()), domain: r.URL.Hostname(), plan: p, Info: Info{State: "MISS", Rule: p.Name, TTL: p.TTL}}
	bypass := func(reason string) (*Exchange, *http.Response) { x.skip(reason); return x, nil }
	if p.Action == "bypass" {
		return bypass("excluded")
	}
	if r.Header.Get("Upgrade") != "" || r.Header.Get("Range") != "" || r.URL.User != nil {
		return bypass("upgrade, range or userinfo")
	}
	if p.Action == "local" {
		f, n, err := s.local(p.File)
		if err != nil {
			return bypass("local file unavailable")
		}
		h := make(http.Header)
		ct := mime.TypeByExtension(path.Ext(p.File))
		if p.Content != "" && !strings.ContainsAny(p.Content, "\r\n\x00") {
			if _, _, err := mime.ParseMediaType(p.Content); err == nil {
				ct = p.Content
			}
		}
		if ct == "" {
			ct = "application/octet-stream"
		}
		h.Set("Content-Type", ct)
		x.Info.State = "LOCAL"
		x.Info.File = "local/" + p.File
		s.mu.Lock()
		c := s.count(p.ID, x.domain)
		c.Requests++
		c.Hits++
		c.Saved += n
		s.mu.Unlock()
		return x, response(r, f, n, h)
	}
	if p.Action != "cache" || p.TTL < 0 || p.TTL > 3153600000 || p.Key == "" || p.File != "" && !safe(p.File) || p.Folder != "" && !safe(p.Folder) {
		return bypass("invalid policy")
	}
	if r.Method != "GET" || r.ContentLength != 0 || len(r.TransferEncoding) > 0 || directive(r.Header, "no-store") {
		return bypass("method, body or no-store")
	}
	for k := range r.Header {
		if strings.HasPrefix(strings.ToLower(k), "if-") {
			return bypass("conditional request")
		}
	}
	identity := ""
	if len(r.Header.Values("Authorization")) > 0 || len(r.Header.Values("Cookie")) > 0 {
		if !p.Session {
			return bypass("credentials")
		}
		identity = variant(r.Header, []string{"Cookie", "Authorization"})
	}
	// Always partition by authority, encoding and session, even for an overly broad plugin key.
	x.base = hash([]string{p.ID, p.Version, r.URL.Scheme, r.URL.Host, r.Host, p.Key, identity, variant(r.Header, []string{"Accept-Encoding", "Origin"})})
	x.refresh = directive(r.Header, "no-cache") || directive(r.Header, "max-age=0") || strings.EqualFold(r.Header.Get("Pragma"), "no-cache")
	for {
		s.mu.Lock()
		x.generation = s.generation
		if p.Limit > 0 && p.Limit <= 1048576 && s.limit != p.Limit<<20 {
			s.limit = p.Limit << 20
			s.trim()
		}
		x.old = nil
		for _, e := range s.variants[x.base] {
			if variant(r.Header, e.Vary) != e.Variant {
				continue
			}
			e.TTL = p.TTL
			e.Name = p.Name
			x.old = e
			stale := e.Expired || p.TTL > 0 && time.Now().Unix()-e.Stored >= p.TTL
			background := !x.refresh && !e.Expired && stale && p.Background && !e.Session && s.client != nil && !directive(e.Headers, "must-revalidate")
			if e.Frozen || !x.refresh && !stale || background {
				if resp := x.hit(e, "HIT"); resp != nil {
					if background && !e.Frozen {
						x.Info.State = "STALE"
						go s.refresh(*e)
					}
					s.count(p.ID, x.domain).Requests++
					s.mu.Unlock()
					return x, resp
				}
				x.old = nil
			}
			break
		}
		if done := s.flights[x.base]; done != nil {
			s.mu.Unlock()
			select {
			case <-r.Context().Done():
				return bypass("cancelled")
			case <-done:
				continue
			case <-time.After(30 * time.Second):
				return bypass("cache wait timeout")
			}
		}
		s.count(p.ID, x.domain).Requests++
		if x.old != nil {
			x.Info.State = "EXPIRED"
		}
		x.flight = make(chan struct{})
		s.flights[x.base] = x.flight
		s.mu.Unlock()
		return x, nil
	}
}
func (x *Exchange) hit(e *Entry, state string) *http.Response {
	s := x.store
	f, err := s.open(e)
	if err != nil {
		s.drop(e, true)
		return nil
	}
	e.Used = time.Now().UnixNano()
	e.Hits++
	c := s.count(e.Rule, e.Domain)
	c.Hits++
	c.Saved += e.Size
	x.Info.State = state
	x.Info.File = "objects/" + e.File
	x.Info.Stored = e.Stored
	h := e.Headers.Clone()
	h.Set("Age", strconv.FormatInt(max(0, time.Now().Unix()-e.Stored), 10))
	return response(x.req, f, e.Size, h)
}

// Fallback never replaces a successful origin response or a client error.
func (x *Exchange) Fallback(reason string) *http.Response {
	if x == nil || x.old == nil || !x.plan.Stale || x.refresh {
		return nil
	}
	s := x.store
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.entries[x.old.ID] != x.old || directive(x.old.Headers, "must-revalidate") {
		return nil
	}
	x.Info.Reason = reason
	return x.hit(x.old, "STALE")
}

func clean(h http.Header, all bool) http.Header {
	out := h.Clone()
	for _, k := range tokens(h, "Connection") {
		out.Del(k)
	}
	for _, k := range []string{"Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Proxy-Connection", "Te", "Trailer", "Transfer-Encoding", "Upgrade", "Set-Cookie", "Set-Cookie2", "Content-Length", "Age", "Date", "Alt-Svc"} {
		out.Del(k)
	}
	if !all {
		for k := range out {
			switch http.CanonicalHeaderKey(k) {
			case "Content-Type", "Content-Encoding", "Content-Language", "Vary", "Cache-Control":
			default:
				out.Del(k)
			}
		}
	}
	return out
}
func (x *Exchange) release() {
	s := x.store
	s.mu.Lock()
	delete(s.flights, x.base)
	close(x.flight)
	x.flight = nil
	s.mu.Unlock()
}

func (x *Exchange) Record(resp *http.Response) {
	if x == nil || x.flight == nil || x.Info.State == "STALE" {
		return
	}
	// Do not make later requests wait until an uncacheable stream (e.g. SSE) ends.
	defer func() {
		if x.pending == nil {
			x.release()
		}
	}()
	h := resp.Header
	if resp.StatusCode != 200 {
		x.skip(fmt.Sprintf("HTTP %d", resp.StatusCode))
		return
	}
	if resp.Body == nil || resp.ContentLength == 0 || resp.Body == http.NoBody {
		x.skip("empty body")
		return
	}
	if h.Get("Content-Range") != "" || len(h.Values("Set-Cookie")) > 0 || directive(h, "private") || directive(h, "no-store") || directive(h, "no-cache") {
		x.skip("private, partial or not reusable")
		return
	}
	ct := strings.ToLower(strings.Split(h.Get("Content-Type"), ";")[0])
	if ct == "text/event-stream" || x.plan.Content != "" && !strings.HasPrefix(ct, strings.ToLower(x.plan.Content)) {
		x.skip("content type")
		return
	}
	vary := tokens(h, "Vary")
	for _, k := range vary {
		if k == "*" || k == "proxy-authorization" {
			x.skip("Vary")
			return
		}
	}
	sort.Strings(vary)
	v := variant(x.req.Header, vary)
	id := hash([]any{x.base, vary, v})
	file := x.plan.File
	if file == "" {
		ext := path.Ext(x.req.URL.EscapedPath())
		if len(ext) > 12 || !safe("f"+ext) {
			ext = ""
		}
		file = path.Join(x.plan.Folder, id[:2], id+ext)
	}
	s := x.store
	s.mu.Lock()
	limit := s.limit
	if other := s.files[strings.ToLower(file)]; other != "" && other != id {
		file = path.Join("variants", id, file)
	}
	s.mu.Unlock()
	if resp.ContentLength > limit {
		x.skip("size limit")
		return
	}
	tmp, f, err := s.temp()
	if err != nil {
		x.skip("disk unavailable")
		return
	}
	e := &Entry{ID: id, Base: x.base, Name: x.plan.Name, Rule: x.plan.ID, Domain: x.domain, URL: x.req.URL.String(), File: file, TTL: x.plan.TTL, Session: x.plan.Session, Headers: clean(h, x.plan.Headers), Vary: vary, Variant: v}
	if !e.Session {
		e.Replay = make(http.Header)
		for _, key := range replayKeys {
			if values := x.req.Header.Values(key); len(values) > 0 {
				e.Replay[key] = values
			}
		}
	}
	w := &recording{ReadCloser: resp.Body, file: f, tmp: tmp, entry: e, limit: limit, length: resp.ContentLength, headers: h.Clone()}
	x.pending = w
	resp.Body = w
}

type recording struct {
	io.ReadCloser
	file          *os.File
	tmp           string
	entry         *Entry
	headers       http.Header
	length, limit int64
	err           error
	eof           bool
}

func (w *recording) Read(buf []byte) (int, error) {
	n, err := w.ReadCloser.Read(buf)
	if w.err == nil && n > 0 {
		w.entry.Size += int64(n)
		if w.entry.Size > w.limit {
			w.err = errors.New("size limit")
		} else {
			_, w.err = w.file.Write(buf[:n])
		}
	}
	if err == io.EOF {
		w.eof = true
	} else if err != nil {
		w.err = err
	}
	return n, err
}

// Finish is called even on routing failure, cancellation and hook short circuits.
func (x *Exchange) Finish(transferErr error) {
	if x == nil || x.flight == nil {
		return
	}
	s := x.store
	defer x.release()
	w := x.pending
	if w == nil {
		if transferErr != nil && x.Info.State != "STALE" {
			x.skip("upstream error")
		}
		return
	}
	defer s.root.Remove(w.tmp)
	e := w.entry
	if err := w.file.Close(); err != nil || w.err != nil || transferErr != nil || !w.eof || e.Size <= 0 || w.length >= 0 && w.length != e.Size {
		x.skip("empty or incomplete body")
		return
	}
	if err := s.verify(w); err != nil {
		x.skip(err.Error())
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.generation != x.generation {
		x.skip("cache changed")
		return
	}
	e.Stored = time.Now().Unix()
	e.Used = time.Now().UnixNano()
	if err := s.publish(e, w.tmp); err != nil {
		x.skip("cache write failed")
		return
	}
	for _, old := range s.variants[x.base] {
		if strings.Join(old.Vary, ",") != strings.Join(e.Vary, ",") {
			s.drop(old, true)
		}
	}
	x.Info.File = "objects/" + e.File
	x.Info.Stored = e.Stored
}
