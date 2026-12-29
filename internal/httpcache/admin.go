package httpcache

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"path"
	"sort"
	"strings"
	"time"
)

type command struct {
	ID, Rule, Domain, File, Search, URL string
	Data                                []byte
	Offset                              int64
	Frozen, All, Decoded                bool
	Limit                               int64
}
type listing struct {
	Items          []Entry
	Total          Stats
	Rules, Domains map[string]*Stats
	Matched        int
}

func group(m map[string]*Stats, k string) *Stats {
	if m[k] == nil {
		m[k] = &Stats{}
	}
	return m[k]
}

func (s *Store) list(q command) listing {
	l := listing{Rules: map[string]*Stats{}, Domains: map[string]*Stats{}}
	for key, c := range s.stats {
		rule, domain, _ := strings.Cut(key, "\n")
		for _, v := range []*Stats{&l.Total, group(l.Rules, rule), group(l.Domains, domain)} {
			v.Requests += c.Requests
			v.Hits += c.Hits
			v.Saved += c.Saved
		}
	}
	var matches []*Entry
	needle := strings.ToLower(q.Search)
	for _, e := range s.entries {
		for _, v := range []*Stats{&l.Total, group(l.Rules, e.Rule), group(l.Domains, e.Domain)} {
			v.Bytes += e.Size
			v.Count++
		}
		if q.Rule != "" && e.Rule != q.Rule || q.Domain != "" && e.Domain != q.Domain || q.URL != "" && q.URL != e.URL || needle != "" && !strings.Contains(strings.ToLower(e.URL+" "+e.File+" "+e.Headers.Get("Content-Type")), needle) {
			continue
		}
		matches = append(matches, e)
	}
	l.Matched = len(matches)
	sort.Slice(matches, func(i, j int) bool { return matches[i].Used > matches[j].Used })
	start := min(max(q.Offset, 0), int64(len(matches)))
	for _, e := range matches[start:min(start+100, int64(len(matches)))] {
		item := *e
		item.Replay = nil
		item.Headers = http.Header{"Content-Type": {e.Headers.Get("Content-Type")}}
		item.Base = ""
		item.Digest = ""
		item.Variant = ""
		l.Items = append(l.Items, item)
	}

	return l
}

// Command is available only through the authenticated plugin UI bridge.
// Local overrides are independent of eviction, expiration and purge operations.
func (s *Store) Command(method string, raw json.RawMessage) (any, error) {
	var q command
	if len(raw) > 0 {
		if err := json.Unmarshal(raw, &q); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	switch method {
	case "list":
		return s.list(q), nil
	case "limit":
		if q.Limit < 1 || q.Limit > 1048576 {
			return nil, errors.New("invalid limit")
		}
		s.limit = q.Limit << 20
		s.trim()
		return true, nil
	case "purge":
		if !q.All && q.Rule == "" && q.Domain == "" && q.ID == "" {
			return nil, errors.New("select a scope")
		}
		s.generation++
		for _, e := range s.entries {
			if (q.ID == "" || q.ID == e.ID) && (q.Rule == "" || q.Rule == e.Rule) && (q.Domain == "" || q.Domain == e.Domain) {
				s.drop(e, true)
			}
		}
		return true, nil
	case "upload", "unlink", "local":
		if !safe(q.File) {
			return nil, errors.New("invalid path")
		}
		if method == "upload" {
			return true, s.atomic("local/"+q.File, q.Data)
		}
		if method == "unlink" {
			return true, s.root.Remove("local/" + q.File)
		}
		f, _, err := s.local(q.File)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return readPart(f, q.Offset, http.Header{"Content-Type": {mime.TypeByExtension(path.Ext(q.File))}}, false)
	}
	e := s.entries[q.ID]
	if e == nil {
		return nil, errors.New("object no longer available")
	}
	switch method {
	case "freeze":
		s.generation++
		e.Frozen = q.Frozen
		e.Expired = false
		return true, s.save(e)
	case "refresh":
		if e.Frozen {
			return nil, errors.New("unfreeze first")
		}
		e.Expired = true
		if err := s.save(e); err != nil {
			return nil, err
		}
		if s.client != nil && !e.Session {
			go s.refresh(*e)
			return "queued", nil
		}
		return "next", nil
	case "read":
		f, err := s.open(e)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return readPart(f, q.Offset, e.Headers, q.Decoded)
	case "edit":
		if len(q.Data) == 0 || int64(len(q.Data)) > s.limit {
			return nil, errors.New("empty or oversized body")
		}
		tmp, f, err := s.temp()
		if err != nil {
			return nil, err
		}
		defer s.root.Remove(tmp)
		_, err = io.Copy(f, bytes.NewReader(q.Data))
		if closeErr := f.Close(); err == nil {
			err = closeErr
		}
		if err != nil {
			return nil, err
		}
		next := *e
		next.Headers = e.Headers.Clone()
		for _, k := range []string{"Content-Encoding", "Content-MD5", "Digest", "ETag", "Last-Modified"} {
			next.Headers.Del(k)
		}
		next.Size = int64(len(q.Data))
		next.Stored = time.Now().Unix()
		next.Used = time.Now().UnixNano()
		next.Expired = false
		if err = s.verify(&recording{tmp: tmp, entry: &next, headers: next.Headers, limit: s.limit}); err != nil {
			return nil, err
		}
		s.generation++
		return true, s.publish(&next, tmp)
	}
	return nil, errors.New("unknown cache operation")
}
func readPart(r io.ReadSeeker, offset int64, h http.Header, decode bool) (any, error) {
	var src io.Reader = r
	if decode {
		d, close, err := decoded(src, h.Get("Content-Encoding"))
		if err != nil {
			return nil, err
		}
		defer close()
		src = d
		if offset != 0 {
			return nil, errors.New("decoded preview only")
		}
	} else if _, err := r.Seek(offset, io.SeekStart); err != nil {
		return nil, err
	}
	const chunk = 512 << 10
	data, err := io.ReadAll(io.LimitReader(src, chunk+1))
	if err != nil {
		return nil, err
	}
	return map[string]any{"data": data[:min(len(data), chunk)], "more": len(data) > chunk, "headers": h}, nil
}
