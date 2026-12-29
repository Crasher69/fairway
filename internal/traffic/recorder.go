// Package traffic — отдельная от рейтинга запись HTTP-обменов для отладки.
// В выключенном состоянии Begin только читает атомарный указатель.
package traffic

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"fairway/internal/httpcache"
)

const (
	BodyLimit  = 256 << 10
	ByteLimit  = 128 << 20
	maxEntries = 5000
	maxPending = 128
)

type Settings struct {
	Enabled bool   `json:"enabled"`
	Filter  Filter `json:"filter"`
}

type Status struct {
	Settings  Settings `json:"settings"`
	Count     int      `json:"count"`
	Used      int      `json:"used_bytes"`
	Dropped   uint64   `json:"dropped"`
	LatestID  uint64   `json:"latest_id"`
	BodyLimit int      `json:"body_limit"`
	ByteLimit int      `json:"byte_limit"`
}

func (r *Recorder) Status() Status {
	r.mu.Lock()
	defer r.mu.Unlock()
	return Status{Settings: r.settings, Count: len(r.entries), Used: r.used, Dropped: r.dropped, LatestID: r.serial, BodyLimit: BodyLimit, ByteLimit: ByteLimit}
}

type Summary struct {
	Cache     *httpcache.Info `json:"cache,omitempty"`
	Modified  bool            `json:"modified,omitempty"`
	TraceID   string          `json:"trace_id,omitempty"`
	ID        uint64          `json:"id"`
	At        time.Time       `json:"at"`
	Domain    string          `json:"domain"`
	Method    string          `json:"method"`
	URL       string          `json:"url"`
	Mode      string          `json:"mode"`
	Proxy     string          `json:"proxy"`
	Status    int             `json:"status"`
	Type      string          `json:"type"`
	Bytes     int64           `json:"bytes"`
	ConnectMS float64         `json:"connect_ms"`
	TTFBMS    float64         `json:"ttfb_ms"`
	TotalMS   float64         `json:"total_ms"`
	Error     string          `json:"error,omitempty"`
}

type Message struct {
	Protocol    string      `json:"protocol"`
	Headers     http.Header `json:"headers"`
	Body        []byte      `json:"body"` // исходные байты, в JSON — base64
	Decoded     []byte      `json:"decoded,omitempty"`
	Partial     bool        `json:"partial"`
	DecodeError bool        `json:"decode_error,omitempty"`
}

type Change struct {
	Plugin string   `json:"plugin"`
	Side   string   `json:"side"`
	Fields []string `json:"fields"`
}

type RequestVersion struct {
	Message
	Method string `json:"method"`
	URL    string `json:"url"`
}
type ResponseVersion struct {
	Message
	Status int `json:"status"`
}

// Request и Response сохраняют прежнюю семантику — то, что видел клиент.
type Entry struct {
	Changes        []Change         `json:"changes,omitempty"`
	RequestAfter   *RequestVersion  `json:"request_after,omitempty"`
	ResponseBefore *ResponseVersion `json:"response_before,omitempty"`
	Summary
	Request  Message `json:"request"`
	Response Message `json:"response"`
	size     int
}

type session struct{ filter Filter }

type Recorder struct {
	current                   atomic.Pointer[session]
	pending                   atomic.Int32
	mu                        sync.Mutex
	settings                  Settings
	entries                   []*Entry // неизменяемые после публикации, старые первыми
	used                      int
	serial, revision, dropped uint64
	control                   uint64
}

func (r *Recorder) configureLocked(s Settings) {
	r.settings = s
	if s.Enabled {
		r.current.Store(&session{s.Filter})
	} else {
		r.current.Store(nil)
	}
	r.revision++
	r.control = r.revision
}

// При остановке, смене фильтра и очистке незавершённые обмены старого
// сеанса не должны появиться в новом, даже после быстрого перезапуска.
func (r *Recorder) Configure(s Settings) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.configureLocked(s)
}

// PatchSettings меняет только переданные поля. Агент, включающий запись,
// не перетирает фильтр, который в это же время изменила панель.
func (r *Recorder) PatchSettings(enabled *bool, filter *Filter) error {
	if filter != nil {
		if err := filter.Validate(); err != nil {
			return err
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	next := r.settings
	if enabled != nil {
		next.Enabled = *enabled
	}
	if filter != nil {
		next.Filter = *filter
	}
	if next != r.settings {
		r.configureLocked(next)
	}
	return nil
}

func (r *Recorder) Clear() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries = nil
	r.used = 0
	r.dropped = 0
	r.configureLocked(r.settings)
}

func (r *Recorder) Enabled() bool {
	return r != nil && r.current.Load() != nil
}

func (r *Recorder) Revisions() (uint64, uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.revision, r.control
}

func (r *Recorder) Get(id uint64) *Entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.entries {
		if e.ID == id {
			return e
		}
	}
	return nil
}

// tap копирует только байты, которые и так читаются форвардером.
// RoundTrip может вернуть ответ до завершения отправки запроса.
type tap struct {
	encoding string
	io.ReadCloser
	recorder    *Recorder
	session     *session
	mu          sync.Mutex
	buf         []byte
	length      int64
	n           int64
	eof, sealed bool
}

func (t *tap) Read(p []byte) (int, error) {
	n, err := t.ReadCloser.Read(p)
	t.mu.Lock()
	if !t.sealed && t.recorder.current.Load() == t.session {
		t.buf = append(t.buf, p[:min(n, BodyLimit-len(t.buf))]...)
		t.n += int64(n)
		t.eof = t.eof || err == io.EOF
	}
	t.mu.Unlock()
	return n, err
}

func (c *Capture) watch(m *Message, body *io.ReadCloser, length int64, transfer []string) *tap {
	if m.Headers == nil {
		m.Headers = make(http.Header)
	}
	if len(transfer) > 0 {
		m.Headers["Transfer-Encoding"] = append([]string(nil), transfer...)
	}
	if *body == nil || *body == http.NoBody {
		return nil
	}
	// При правке заголовков поток может уже записываться для другой версии.
	if prior, ok := (*body).(*tap); ok && prior.session == c.session && prior.encoding == m.Headers.Get("Content-Encoding") {
		return prior
	}
	t := &tap{encoding: m.Headers.Get("Content-Encoding"), ReadCloser: *body, length: length, recorder: c.recorder, session: c.session}
	*body = t
	return t
}

func (m *Message) finish(t *tap) int {
	if t != nil {
		t.mu.Lock()
		t.sealed = true
		m.Body = t.buf
		m.Partial = t.n > BodyLimit || t.n < t.length || (t.length < 0 && !t.eof)
		t.mu.Unlock()
		if len(m.Body) > 0 {
			m.decode()
		}
	}
	size := cap(m.Body) + cap(m.Decoded) + len(m.Protocol)
	for k, values := range m.Headers {
		size += len(k) + 80
		for _, v := range values {
			size += len(v) + 16
		}
	}
	return size
}

// Распаковка только копии. Даже при обрыве или неизвестной кодировке
// исходные данные остаются доступны. Распакованный результат тоже ограничен.
func (m *Message) decode() {
	var reader io.ReadCloser
	var err error
	src := bytes.NewReader(m.Body)
	switch strings.ToLower(strings.TrimSpace(m.Headers.Get("Content-Encoding"))) {
	case "", "identity":
		return
	case "gzip", "x-gzip":
		reader, err = gzip.NewReader(src)
	case "deflate":
		reader, err = zlib.NewReader(src)
		if err != nil {
			reader = flate.NewReader(bytes.NewReader(m.Body))
			err = nil
		}
	default:
		m.DecodeError = true
		return
	}
	if err != nil {
		m.DecodeError = true
		return
	}
	defer reader.Close()
	m.Decoded, err = io.ReadAll(io.LimitReader(reader, BodyLimit+1))
	m.DecodeError = err != nil
	if len(m.Decoded) > BodyLimit {
		m.Partial = true
		m.Decoded = m.Decoded[:BodyLimit]
	}
}

type Capture struct {
	recorder                        *Recorder
	session                         *session
	entry                           Entry
	request, response               *tap
	after, before                   *tap
	original                        *ResponseVersion
	requestChanged, responseChanged bool
}

// target задан для расшифрованного HTTPS. CONNECT остаётся только метаданными.
func (r *Recorder) Begin(req *http.Request, domain, target string) *Capture {
	if r == nil {
		return nil
	}
	s := r.current.Load()
	if s == nil || !s.filter.acceptRequest(domain, req.Method) {
		return nil
	}
	// Долгие непрозрачные туннели не держат буферов тел и не должны
	// занимать места, отведённые для копирования HTTP.
	tunnel := req.Method == http.MethodConnect && target == ""
	if !tunnel && r.pending.Add(1) > maxPending {
		r.pending.Add(-1)
		r.mu.Lock()
		if s == r.current.Load() {
			r.dropped++
			r.revision++
		}
		r.mu.Unlock()
		return nil
	}
	c := &Capture{recorder: r, session: s}
	e := &c.entry
	e.Summary = Summary{At: time.Now(), Domain: domain, Method: req.Method, Mode: "HTTP"}
	if tunnel {
		e.Mode = "CONNECT"
		e.URL = req.Host
		return c
	}
	u := *req.URL
	if target != "" {
		u.Scheme = "https"
		u.Host = target
		e.Mode = "MITM"
	}
	e.URL = u.String()
	e.Request = Message{Protocol: req.Proto, Headers: req.Header.Clone()}
	c.request = c.watch(&e.Request, &req.Body, req.ContentLength, req.TransferEncoding)
	if req.Host != "" {
		e.Request.Headers.Set("Host", req.Host)
	}
	return c
}

// Changed отмечает только применённые правки в порядке обработки.
func (c *Capture) Changed(plugin, side string, fields ...string) {
	if c == nil || len(fields) == 0 {
		return
	}
	c.entry.Modified = true
	c.entry.Changes = append(c.entry.Changes, Change{Plugin: plugin, Side: side, Fields: fields})
	if side == "request" {
		c.requestChanged = true
	} else {
		c.responseChanged = true
	}
}

// Снимок после плагинов, до транспортной обработки заголовков.
func (c *Capture) AfterRequest(req *http.Request) {
	if c == nil || !c.requestChanged {
		return
	}
	v := &RequestVersion{Method: req.Method, URL: req.URL.String(), Message: Message{Protocol: req.Proto, Headers: req.Header.Clone()}}
	c.entry.RequestAfter = v
	c.after = c.watch(&v.Message, &req.Body, req.ContentLength, req.TransferEncoding)
	if req.Host != "" {
		v.Headers.Set("Host", req.Host)
	}
}

func (c *Capture) BeforeResponse(resp *http.Response) {
	if c == nil {
		return
	}
	c.original = &ResponseVersion{Status: resp.StatusCode, Message: Message{Protocol: resp.Proto, Headers: resp.Header.Clone()}}
	c.before = c.watch(&c.original.Message, &resp.Body, resp.ContentLength, resp.TransferEncoding)
}

func (c *Capture) Response(resp *http.Response) {
	if c == nil {
		return
	}
	e := &c.entry
	e.Status = resp.StatusCode
	e.Type = strings.ToLower(strings.TrimSpace(strings.SplitN(resp.Header.Get("Content-Type"), ";", 2)[0]))
	if c.responseChanged {
		e.ResponseBefore = c.original
	}
	if c.original != nil && !c.responseChanged && resp.Body == c.before {
		e.Response = c.original.Message
		c.response = c.before
		return
	}
	e.Response = Message{Protocol: resp.Proto, Headers: resp.Header.Clone()}
	if resp.StatusCode != 101 {
		c.response = c.watch(&e.Response, &resp.Body, resp.ContentLength, resp.TransferEncoding)
	}
}

// При правке одних заголовков обе версии ссылаются на одну копию тела.
// Считаем её в лимите ровно один раз.
func (m *Message) finishVersion(t, baseTap *tap, base *Message) int {
	if t == nil || t != baseTap {
		return m.finish(t)
	}
	size := m.finish(nil)
	m.Body, m.Decoded = base.Body, base.Decoded
	m.Partial, m.DecodeError = base.Partial, base.DecodeError
	return size
}

// Finish вызывается один раз на клиентский обмен, независимо от числа
// внутренних попыток. Для транспорта рейтинг каждой попытки остаётся прежним.
func (c *Capture) Finish(proxy string, connect, ttfb time.Duration, n int64, err error) {
	if c == nil {
		return
	}
	r := c.recorder
	if c.entry.Mode != "CONNECT" {
		defer r.pending.Add(-1)
	}
	if c.session != r.current.Load() {
		return
	}
	e := &c.entry
	e.Proxy = proxy
	e.ConnectMS = float64(connect) / 1e6
	e.TTFBMS = float64(ttfb) / 1e6
	e.TotalMS = float64(time.Since(e.At)) / 1e6
	e.Bytes = n
	if err != nil {
		e.Error = err.Error()
	}
	e.size = 512 + len(e.TraceID) + len(e.Domain) + len(e.Method) + len(e.URL) + len(e.Type) + len(proxy) + len(e.Error)
	if e.Cache != nil {
		e.size += 128 + len(e.Cache.Rule) + len(e.Cache.File) + len(e.Cache.Reason)
	}
	e.size += e.Request.finish(c.request) + e.Response.finish(c.response)
	if v := e.RequestAfter; v != nil {
		e.size += v.finishVersion(c.after, c.request, &e.Request) + len(v.Method) + len(v.URL) + 128
	}
	if v := e.ResponseBefore; v != nil {
		e.size += v.finishVersion(c.before, c.response, &e.Response) + 128
	}
	for _, ch := range e.Changes {
		e.size += len(ch.Plugin) + len(ch.Side) + 80 + 32*len(ch.Fields)
	}
	if n == 0 && c.response != nil {
		e.Bytes = c.response.n
	}
	if !c.session.filter.match(e) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if c.session != r.current.Load() {
		return
	}
	r.revision++
	if e.size > ByteLimit {
		r.dropped++
		return
	}
	for len(r.entries) >= maxEntries || r.used+e.size > ByteLimit {
		r.used -= r.entries[0].size
		r.entries[0] = nil
		r.entries = r.entries[1:]
	}
	r.serial++
	e.ID = r.serial
	r.used += e.size
	// Не удерживаем tap, соединение и запрос через указатель внутрь Capture.
	saved := *e
	r.entries = append(r.entries, &saved)
}

func (c *Capture) SetCache(info httpcache.Info) {
	if c != nil {
		c.entry.Cache = &info
	}
}

func (c *Capture) SetTraceID(id string) {
	if c != nil {
		c.entry.TraceID = id
	}
}
