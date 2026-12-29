// Package httpcache manages isolated disk stores. Plugins choose policy but never
// receive filesystem handles or access to paths outside their own store.
package httpcache

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

type Plan struct {
	ID, Name, Version, Key, Action, File, Folder, Content string
	TTL, Limit                                            int64
	Headers, Session, Stale, Background                   bool
}
type Info struct {
	State  string `json:"state"`
	Rule   string `json:"rule,omitempty"`
	Reason string `json:"reason,omitempty"`
	File   string `json:"file,omitempty"`
	Stored int64  `json:"stored,omitempty"`
	TTL    int64  `json:"ttl"`
}
type Entry struct {
	ID, Base, Rule, Name, URL, Domain, File string
	Size, Stored, Used, Hits, TTL           int64
	Frozen, Expired, Session                bool
	Headers                                 http.Header
	Vary                                    []string
	Variant, Digest                         string
	Modified                                int64
	Replay                                  http.Header `json:",omitempty"`
}
type Stats struct{ Requests, Hits, Saved, Bytes, Count int64 }
type Store struct {
	mu           sync.Mutex
	root         *os.Root
	client       *http.Client
	entries      map[string]*Entry
	variants     map[string]map[string]*Entry
	files        map[string]string
	flights      map[string]chan struct{}
	updating     map[string]bool
	stats        map[string]*Stats
	total, limit int64
	generation   uint64
}

func hash(v any) string { b, _ := json.Marshal(v); return fmt.Sprintf("%x", sha256.Sum256(b)) }
func safe(p string) bool {
	return p != "." && len(p) <= 256 && fs.ValidPath(p) && filepath.IsLocal(p) && !strings.ContainsAny(p, "\\:\x00\r\n")
}
func Open(dir string, client *http.Client) (*Store, error) {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	s := &Store{root: root, client: client, entries: map[string]*Entry{}, variants: map[string]map[string]*Entry{}, files: map[string]string{}, flights: map[string]chan struct{}{}, updating: map[string]bool{}, stats: map[string]*Stats{}, limit: 51200 << 20}
	for _, d := range []string{"objects", "local", "index", "tmp"} {
		if err = root.MkdirAll(d, 0700); err != nil {
			root.Close()
			return nil, err
		}
	}
	files, err := fs.ReadDir(root.FS(), "index")
	if err != nil {
		root.Close()
		return nil, err
	}
	for _, f := range files {
		var e Entry
		b, err := root.ReadFile("index/" + f.Name())
		if err != nil || json.Unmarshal(b, &e) != nil || e.ID+".json" != f.Name() || !safe(e.File) || e.Size <= 0 || len(e.Digest) != 64 {
			continue
		}
		st, err := root.Stat("objects/" + e.File)
		if err == nil && st.Mode().IsRegular() && st.Size() == e.Size {
			s.add(&e)
		}
	}
	tmp, _ := fs.ReadDir(root.FS(), "tmp")
	for _, f := range tmp {
		root.Remove("tmp/" + f.Name())
	}
	return s, nil
}

func (s *Store) Close() error { return s.root.Close() }
func (s *Store) add(e *Entry) {
	s.entries[e.ID] = e
	if s.variants[e.Base] == nil {
		s.variants[e.Base] = map[string]*Entry{}
	}
	s.variants[e.Base][e.ID] = e
	s.files[strings.ToLower(e.File)] = e.ID
	s.total += e.Size
}
func (s *Store) drop(e *Entry, remove bool) {
	if remove {
		s.root.Remove("objects/" + e.File)
		s.root.Remove("index/" + e.ID + ".json")
	}
	delete(s.entries, e.ID)
	delete(s.variants[e.Base], e.ID)
	if len(s.variants[e.Base]) == 0 {
		delete(s.variants, e.Base)
	}
	delete(s.files, strings.ToLower(e.File))
	s.total -= e.Size
}
func (s *Store) trim() {
	if s.total <= s.limit && len(s.entries) <= 100000 {
		return
	}
	candidates := make([]*Entry, 0, len(s.entries))
	for _, e := range s.entries {
		if !e.Frozen {
			candidates = append(candidates, e)
		}
	}
	sort.Slice(candidates, func(i, j int) bool { return candidates[i].Used < candidates[j].Used })
	for _, e := range candidates {
		if s.total <= s.limit && len(s.entries) <= 100000 {
			return
		}
		s.drop(e, true)
	}
}
func (s *Store) temp() (string, *os.File, error) {
	name := "tmp/" + rand.Text()
	f, err := s.root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	return name, f, err
}
func (s *Store) atomic(name string, b []byte) error {
	tmp, f, err := s.temp()
	if err != nil {
		return err
	}
	defer s.root.Remove(tmp)
	_, err = f.Write(b)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = s.root.MkdirAll(path.Dir(name), 0700); err != nil {
		return err
	}
	return s.root.Rename(tmp, name)
}
func (s *Store) save(e *Entry) error {
	b, err := json.Marshal(e)
	if err != nil {
		return err
	}
	return s.atomic("index/"+e.ID+".json", b)
}
func (s *Store) publish(e *Entry, tmp string) error {
	if !safe(e.File) {
		return errors.New("invalid object name")
	}
	st, err := s.root.Stat(tmp)
	if err != nil || st.Size() != e.Size {
		return errors.New("invalid temporary file")
	}
	e.Modified = st.ModTime().UnixNano()
	dest := "objects/" + e.File
	if err := s.root.MkdirAll(path.Dir(dest), 0700); err != nil {
		return err
	}
	if id := s.files[strings.ToLower(e.File)]; id != "" && id != e.ID {
		return errors.New("file belongs to another variant")
	}
	if err := s.root.Rename(tmp, dest); err != nil {
		return err
	}
	if old := s.entries[e.ID]; old != nil {
		s.drop(old, old.File != e.File)
		e.Hits = old.Hits
	}
	if err := s.save(e); err != nil {
		s.root.Remove(dest)
		s.root.Remove("index/" + e.ID + ".json")
		return err
	}
	s.add(e)
	s.trim()
	if s.entries[e.ID] == nil {
		return errors.New("cache full")
	}
	return nil
}
func (s *Store) count(rule, domain string) *Stats {
	k := rule + "\n" + domain
	if s.stats[k] == nil {
		if len(s.stats) >= 100000 {
			return &Stats{}
		}
		s.stats[k] = &Stats{}
	}
	return s.stats[k]
}

func (s *Store) open(e *Entry) (*os.File, error) {
	f, err := s.root.Open("objects/" + e.File)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() != e.Size || e.Size <= 0 {
		f.Close()
		return nil, errors.New("invalid cached file")
	}
	if st.ModTime().UnixNano() != e.Modified {
		// A replaced file must not inherit another object's metadata, even if sizes match.
		digest := sha256.New()
		_, readErr := io.Copy(digest, f)
		if _, err = f.Seek(0, 0); err != nil || readErr != nil || fmt.Sprintf("%x", digest.Sum(nil)) != e.Digest {
			f.Close()
			return nil, errors.New("changed cache file")
		}
		e.Modified = st.ModTime().UnixNano()
	}
	return f, nil
}

func (s *Store) local(name string) (*os.File, int64, error) {
	if !safe(name) {
		return nil, 0, errors.New("invalid local file")
	}
	f, err := s.root.Open("local/" + name)
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		f.Close()
		return nil, 0, errors.New("invalid local file")
	}
	return f, st.Size(), nil
}
func (s *Store) refresh(e Entry) error {
	if s.client == nil || e.Session {
		return errors.New("refresh requires the next matching request")
	}
	s.mu.Lock()
	if s.updating[e.ID] {
		s.mu.Unlock()
		return nil
	}
	s.updating[e.ID] = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); delete(s.updating, e.ID); s.mu.Unlock() }()
	req, err := http.NewRequest("GET", e.URL, nil)
	if err != nil {
		return err
	}
	h := e.Replay
	for _, key := range replayKeys {
		if vals := h.Values(key); len(vals) > 0 {
			req.Header[key] = vals
		}
	}
	req.Header.Set("Cache-Control", "no-cache")
	c := *s.client
	// Avoid the transport silently adding gzip to a previously unencoded variant.
	if transport, ok := c.Transport.(*http.Transport); ok && h.Get("Accept-Encoding") == "" {
		tr := transport.Clone()
		tr.DisableCompression = true
		defer tr.CloseIdleConnections()
		c.Transport = tr
	}
	c.Timeout = time.Minute
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, err = io.Copy(io.Discard, resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil
}
