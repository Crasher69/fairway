package plugin

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/mod/semver"
)

const official = "Crasher69/fairway-plugins"
const maxArchive = 16 << 20

// Source хранится рядом с модулем и перемещается вместе с ним при откате.
type Source struct {
	Repo   string `json:"repo"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
}

type Offer struct {
	Source
	Name        string          `json:"name"`
	Version     string          `json:"version"`
	Title       string          `json:"title,omitempty"`
	Description string          `json:"description,omitempty"`
	I18n        map[string]Text `json:"i18n,omitempty"`
	Size        int64           `json:"size"`
	Update      bool            `json:"update,omitempty"`
}

type release struct {
	Tag        string `json:"tag_name"`
	Draft      bool   `json:"draft"`
	Prerelease bool   `json:"prerelease"`
	Assets     []struct {
		Name   string `json:"name"`
		URL    string `json:"browser_download_url"`
		Digest string `json:"digest"`
		Size   int64  `json:"size"`
	} `json:"assets"`
}

var releaseURL = regexp.MustCompile(`^https://github\.com/([a-zA-Z0-9_-]+/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*)/releases/download/([a-zA-Z0-9_-][a-zA-Z0-9_.+-]*)/([a-zA-Z0-9_-][a-zA-Z0-9_.+-]*\.zip)$`)
var pluginTag = regexp.MustCompile(`^([a-z0-9][a-z0-9_-]*)-v([0-9]+\.[0-9]+\.[0-9]+)$`)

func parseLink(link string) (repo, tag, file string, err error) {
	m := releaseURL.FindStringSubmatch(link)
	if m == nil || len(link) > 1024 {
		return "", "", "", errors.New("expected a direct https://github.com/owner/repo/releases/download/tag/file.zip link")
	}
	return m[1], m[2], m[3], nil
}

func allowedDownload(u *url.URL) bool {
	if u.Scheme != "https" || u.User != nil {
		return false
	}
	switch u.Host {
	case "api.github.com", "github.com", "raw.githubusercontent.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com":
		return true
	}
	return false
}

func readLimited(r io.Reader, n int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, n+1))
	if int64(len(b)) > n {
		return nil, errors.New("size limit exceeded")
	}
	return b, err
}

// Нет произвольных адресов, заголовков авторизации и переходов за пределы GitHub.
func fetchGitHub(ctx context.Context, raw string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil || !allowedDownload(req.URL) {
		return nil, errors.New("invalid GitHub URL")
	}
	req.Header.Set("User-Agent", "Fairway-plugin-manager")
	client := http.Client{Timeout: 30 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if len(via) > 4 || !allowedDownload(r.URL) {
			return errors.New("invalid GitHub redirect")
		}
		return nil
	}}
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("GitHub: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GitHub: %s", resp.Status)
	}
	if resp.ContentLength > limit {
		return nil, errors.New("download too large")
	}
	return readLimited(resp.Body, limit)
}

type catalogCache struct {
	at   time.Time
	list []Offer
}

// Registry запрашивается только из панели. Обход каталога на диске и
// фоновое обновление статуса плагинов в сеть не ходят.
type Registry struct {
	fetch func(context.Context, string, int64) ([]byte, error)
	mu    sync.Mutex
	cache map[string]catalogCache
}

func NewRegistry() *Registry {
	return &Registry{fetch: fetchGitHub, cache: make(map[string]catalogCache)}
}

func (r release) asset(repo, file string) (Source, int64, error) {
	for _, a := range r.Assets {
		if a.Name != file {
			continue
		}
		owner, tag, name, err := parseLink(a.URL)
		digest, ok := strings.CutPrefix(a.Digest, "sha256:")
		hash, decodeErr := hex.DecodeString(digest)
		if err != nil || !strings.EqualFold(owner, repo) || tag != r.Tag || name != file || !ok || decodeErr != nil || len(hash) != sha256.Size || a.Size <= 0 || a.Size > maxArchive {
			return Source{}, 0, errors.New("invalid release asset, size or SHA-256")
		}
		return Source{Repo: owner, URL: a.URL, SHA256: strings.ToLower(digest)}, a.Size, nil
	}
	return Source{}, 0, errors.New("ZIP not found in GitHub release")
}

func (g *Registry) Download(ctx context.Context, link string) (*Package, error) {
	repo, tag, file, err := parseLink(strings.TrimSpace(link))
	if err != nil {
		return nil, err
	}
	data, err := g.fetch(ctx, "https://api.github.com/repos/"+repo+"/releases/tags/"+tag, 2<<20)
	if err != nil {
		return nil, err
	}
	var r release
	if json.Unmarshal(data, &r) != nil || r.Tag != tag || r.Draft {
		return nil, errors.New("invalid GitHub release")
	}
	src, size, err := r.asset(repo, file)
	if err != nil {
		return nil, err
	}
	zipData, err := g.fetch(ctx, src.URL, size)
	if err != nil {
		return nil, err
	}
	if int64(len(zipData)) != size || fmt.Sprintf("%x", sha256.Sum256(zipData)) != src.SHA256 {
		return nil, errors.New("ZIP does not match GitHub SHA-256")
	}
	p, err := unpack(zipData)
	if err != nil {
		return nil, err
	}
	if m := pluginTag.FindStringSubmatch(tag); m != nil && (m[1] != p.Name || m[2] != p.Version) {
		return nil, errors.New("release tag does not match manifest")
	}
	if strings.EqualFold(src.Repo, official) && (tag != p.Name+"-v"+p.Version || file != p.Name+"-"+p.Version+".zip") {
		return nil, errors.New("unexpected official package")
	}
	p.Source = &src
	return p, nil
}

func newer(v, current string) bool { return semver.Compare("v"+v, "v"+current) > 0 }

// Один запрос списка релизов обслуживает все плагины репозитория.
func (g *Registry) offers(ctx context.Context, repo string, refresh bool) ([]Offer, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if c, ok := g.cache[repo]; ok && !refresh && time.Since(c.at) < 10*time.Minute {
		return c.list, nil
	}
	byName := map[string]Offer{}
	for page := 1; page <= 10; page++ {
		raw, err := g.fetch(ctx, fmt.Sprintf("https://api.github.com/repos/%s/releases?per_page=100&page=%d", repo, page), 8<<20)
		if err != nil {
			return nil, err
		}
		var releases []release
		if err = json.Unmarshal(raw, &releases); err != nil {
			return nil, err
		}
		for _, rel := range releases {
			if rel.Prerelease || rel.Draft {
				continue
			}
			for _, a := range rel.Assets {
				var name, v string
				if m := pluginTag.FindStringSubmatch(rel.Tag); m != nil {
					name, v = m[1], m[2]
				} else {
					v = strings.TrimPrefix(rel.Tag, "v")
					name = strings.TrimSuffix(a.Name, "-"+v+".zip")
				}
				if !namePattern.MatchString(name) || !semver.IsValid("v"+v) || semver.Prerelease("v"+v) != "" || a.Name != name+"-"+v+".zip" {
					continue
				}
				src, size, err := rel.asset(repo, a.Name)
				if err != nil {
					continue
				}
				if old, ok := byName[name]; ok && !newer(v, old.Version) {
					continue
				}
				byName[name] = Offer{Source: src, Name: name, Version: v, Size: size}
			}
		}
		if len(releases) < 100 {
			break
		}
	}
	list := make([]Offer, 0, len(byName))
	for _, o := range byName {
		list = append(list, o)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	// Описание с тега — подсказка. При установке доверяем только проверенному архиву.
	if repo == official {
		var wg sync.WaitGroup
		metaCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		slots := make(chan struct{}, 5)
		for i := range list {
			if i >= 50 {
				break
			}
			o := &list[i]
			wg.Go(func() {
				select {
				case slots <- struct{}{}:
					defer func() { <-slots }()
				case <-metaCtx.Done():
					return
				}
				link := fmt.Sprintf("https://raw.githubusercontent.com/%s/%s-v%s/plugins/%s/manifest.json", official, o.Name, o.Version, o.Name)
				meta, err := g.fetch(metaCtx, link, 256<<10)
				var m Manifest
				if err == nil && json.Unmarshal(meta, &m) == nil && m.Name == o.Name && m.Version == o.Version {
					o.Title, o.Description, o.I18n = m.Title, m.Description, m.I18n
				}
			})
		}
		wg.Wait()
	}
	if len(g.cache) >= 64 {
		clear(g.cache)
	}
	g.cache[repo] = catalogCache{time.Now(), list}
	return list, nil
}

type Catalog struct {
	Items  []Offer  `json:"items"`
	Errors []string `json:"errors,omitempty"`
}

func (g *Registry) Catalog(ctx context.Context, plugins []Status, refresh bool) Catalog {
	repos := []string{official}
	installed := map[string]Status{}
	for _, p := range plugins {
		installed[p.Name] = p
		if p.Source == nil {
			continue
		}
		repo, _, _, err := parseLink(p.Source.URL)
		if err == nil && !strings.EqualFold(repo, official) && !slices.Contains(repos, repo) {
			repos = append(repos, repo)
		}
	}
	out := Catalog{Items: []Offer{}}
	for _, repo := range repos {
		items, err := g.offers(ctx, repo, refresh)
		if err != nil {
			out.Errors = append(out.Errors, repo+": "+err.Error())
			continue
		}
		for _, o := range items {
			p, ok := installed[o.Name]
			if repo != official && (!ok || p.Source == nil || !strings.EqualFold(p.Source.Repo, repo)) {
				continue
			}
			if ok && p.Source != nil && !strings.EqualFold(p.Source.Repo, repo) {
				continue
			}
			o.Update = ok && p.Version != "" && newer(o.Version, p.Version)
			out.Items = append(out.Items, o)
		}
	}
	return out
}
