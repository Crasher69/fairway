package forward

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"

	"fairway/internal/challenge"
	"fairway/internal/i18n"
)

// CertIssuer выпускает сертификаты доменов для разговора с клиентом.
// Интерфейс, а не конкретный тип, чтобы форвардер можно было тестировать
// с любым источником сертификатов.
type CertIssuer interface {
	// ServerConfig возвращает TLS-конфигурацию, подбирающую сертификат по SNI.
	ServerConfig(fallbackHost string) *tls.Config
}

// mitmTunnel обслуживает CONNECT с расшифровкой.
//
// Схема намеренно симметричная: одно клиентское TLS-соединение — одно
// TLS-соединение до цели через выбранный апстрим. Никакого пула: HTTP/1.1
// в рамках соединения всё равно последователен, зато замеры получаются
// точными, а поведение предсказуемым.
//
// Возвращает маршрут, на котором туннель закончил работу: при отказе
// апстрима запрос уходит через другой, и освобождать нужно последний,
// а не тот, с которым туннель начинался.
func (s *Server) mitmTunnel(w http.ResponseWriter, route *Route, target string) *Route {
	domain := domainOf(target)

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, i18n.T("connection does not support hijacking"), http.StatusInternalServerError)
		return route
	}
	clientRaw, _, err := hj.Hijack()
	if err != nil {
		s.logf(i18n.T("hijacking connection: %v"), err)
		return route
	}
	defer clientRaw.Close()

	if _, err := clientRaw.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		return route
	}

	clientTLS := tls.Server(clientRaw, s.Issuer.ServerConfig(domain))
	handshakeCtx, cancel := context.WithTimeout(context.Background(), s.dialTimeout())
	err = clientTLS.HandshakeContext(handshakeCtx)
	cancel()
	if err != nil {
		// Три обычные причины, в порядке частоты: CA не импортирован на машину;
		// клиент проверяет отзыв, а у приватного CA нет CRL/OCSP; в клиенте
		// зашит pinning. Первые две лечатся на стороне клиента, третья —
		// только исключением домена (mitm: false).
		s.logf(i18n.T("%s: client rejected our certificate (%v) — check that the CA is imported; if this is pinning, exclude the domain"), domain, err)
		return route
	}
	defer clientTLS.Close()

	up := &mitmUpstream{route: route, target: target, srv: s, origin: s.OriginTLS}
	defer up.close()

	clientReader := bufio.NewReader(clientTLS)
	idle := s.idleTimeout()
	for {
		// Между запросами клиент может молчать сколько угодно, а туннель
		// всё это время держит маршрут: слот рабочего набора домена и
		// соединение у прокси. Как и прозрачный туннель, простаивающий
		// дольше IdleTimeout закрывается; браузер откроет новый. На чтение
		// тела запроса и на ответ срок не действует.
		if idle > 0 {
			_ = clientTLS.SetReadDeadline(time.Now().Add(idle))
		}
		req, err := http.ReadRequest(clientReader)
		_ = clientTLS.SetReadDeadline(time.Time{})
		if err != nil {
			return up.route // клиент закрыл соединение, прислал мусор или молчал
		}

		capture := s.trace(req, domain, target)
		if s.Hooks != nil || s.Cache != nil {
			if answered, keep := s.hookAnswer(clientTLS, req, target, domain, capture); answered {
				source := "plugin"
				if capture.cache != nil {
					source = "cache"
				}
				capture.finishCache(nil)
				capture.Finish(source, 0, 0, 0, nil)
				if !keep {
					return up.route
				}
				continue
			}
		}

		// Внутри одного CONNECT есть собственный keep-alive. Ручной запрет
		// проверяем до отправки следующего запроса, даже если маршрут уже выдан.
		if up.route == nil || s.ManuallyBanned != nil && s.ManuallyBanned(domain, up.route.key()) {
			started := time.Now()
			up.close()
			var avoid []string
			var next *Route
			var pickErr error
			if up.route == nil {
				next, pickErr = s.Pick(domain, nil)
			} else {
				next, pickErr = s.nextRoute(domain, up.route, &avoid)
			}
			if pickErr != nil {
				if stale := capture.cache.Fallback("router"); stale != nil {
					s.writeLocalTLS(clientTLS, req, domain, capture, stale, "cache")
					capture.finishCache(nil)
					capture.Finish("cache", 0, 0, stale.ContentLength, nil)
					return nil
				}
				capture.finishCache(pickErr)
				writeGatewayError(clientTLS, pickErr)
				capture.Finish("router", 0, 0, 0, pickErr)
				s.local(capture, domain, "router", gatewayStatus(pickErr), started, pickErr)
				return nil // nextRoute уже вернул старый маршрут в пул
			}
			up.route = next
		}

		sample := s.roundTrip(up, clientTLS, clientReader, req, domain, capture)
		capture.finishCache(sample.Err)
		finishTraffic(capture, sample)
		s.observe(sample)

		// После 101 соединение отдано под WebSocket и уже отработало целиком.
		if sample.Err != nil || req.Close || sample.Status == http.StatusSwitchingProtocols {
			return up.route
		}
	}
}

// hookAnswer даёт плагинам посмотреть и поправить расшифрованный запрос.
// answered — плагин ответил сам, и ответ уже у клиента; keep — соединение
// с клиентом можно читать дальше.
func (s *Server) hookAnswer(client net.Conn, req *http.Request, target, domain string, capture *requestTrace) (answered, keep bool) {
	// Плагину — полный URL, как в обычном HTTP-прокси.
	req.URL.Scheme = "https"
	req.URL.Host = target
	if s.Hooks != nil {
		if resp := s.Hooks.OnRequest(domain, req, capture.Capture); resp != nil {
			return s.writeLocalTLS(client, req, domain, capture, resp, "plugin")
		}
	}
	if s.Cache != nil {
		var hit *http.Response
		capture.cache, hit = s.Cache.BeginCache(domain, req)
		if hit != nil {
			return s.writeLocalTLS(client, req, domain, capture, hit, "cache")
		}
	}
	return false, false
}

func (s *Server) writeLocalTLS(client io.Writer, req *http.Request, domain string, capture *requestTrace, resp *http.Response, source string) (bool, bool) {
	started := time.Now()
	defer resp.Body.Close()
	if source == "cache" && s.Hooks != nil {
		s.Hooks.OnResponse(domain, req, resp, capture.Capture)
	}
	defer s.local(capture, domain, source, resp.StatusCode, started, nil)
	// Недочитанное тело запроса легло бы в начало следующего; большое
	// дочитывать незачем — проще закрыть соединение.
	drained := true
	if req.Body != nil {
		n, err := io.Copy(io.Discard, io.LimitReader(req.Body, DefaultReplayBodyLimit+1))
		drained = err == nil && n <= DefaultReplayBodyLimit
		req.Body.Close()
	}
	resp.Close = resp.Close || req.Close || !drained
	capture.Response(resp)
	if err := resp.Write(client); err != nil {
		return true, false
	}
	return true, !resp.Close
}

// isUpgrade распознаёт запрос на смену протокола (WebSocket).
func isUpgrade(h http.Header) bool {
	if h.Get("Upgrade") == "" {
		return false
	}
	for _, v := range h.Values("Connection") {
		for _, token := range strings.Split(v, ",") {
			if strings.EqualFold(strings.TrimSpace(token), "upgrade") {
				return true
			}
		}
	}
	return false
}

// roundTrip проводит один расшифрованный запрос до цели и обратно, попутно
// снимая замер. В отличие от непрозрачного туннеля здесь виден настоящий
// HTTP-статус — отсюда точный детект бана.
//
// Отказавший апстрим заменяется другим прямо посреди туннеля: клиент
// разговаривает по TLS с нами, а не с целью, поэтому соединение до цели
// можно переустановить через кого угодно, и клиент этого не заметит. Это
// и отличает MITM от прозрачного туннеля, где после «200 Connection
// established» менять уже нечего.
func (s *Server) roundTrip(up *mitmUpstream, client net.Conn, clientReader *bufio.Reader, req *http.Request, domain string, capture *requestTrace) Sample {
	sample := capture.sample(up.route, domain)
	started := time.Now()

	req.URL.Scheme = "https"
	req.URL.Host = up.target
	req.RequestURI = ""
	// Upgrade и Connection — hop-by-hop, но для WebSocket именно они и
	// нужны: без них цель ответит обычной страницей вместо 101.
	upgrade := ""
	if isUpgrade(req.Header) {
		upgrade = req.Header.Get("Upgrade")
	}
	removeHopByHop(req.Header)
	if upgrade != "" {
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", upgrade)
	}
	// UA должен совпадать с браузером из отпечатка: Chrome-рукопожатие с
	// заголовками curl или Firefox анти-бот замечает так же легко.
	if fp := up.route.Fingerprint; fp != nil {
		fp.ApplyHeaders(req.Header, up.route.UserAgent)
	}
	// Brotli и zstd распаковывать нечем, а в сжатое тело не заглянуть —
	// оставляем клиенту только gzip и deflate. Так делают все MITM-прокси.
	if accept := challenge.AcceptEncoding(req.Header.Values("Accept-Encoding")); accept != "" {
		req.Header.Set("Accept-Encoding", accept)
	}

	// Тело до лимита читается в память: иначе повторить запрос нельзя,
	// а keep-alive соединение к цели умирает как раз в паузе между
	// запросами — и первый POST после паузы получал бы 502.
	rewind, err := bufferBody(req, s.replayBodyLimit())
	if err != nil {
		return s.fail(sample, started, client, err, up, req, capture)
	}
	retriable := rewind != nil

	var (
		avoid        []string
		resp         *http.Response
		targetReader *bufio.Reader
		ttfb         time.Duration
		firstByte    time.Time
	)
	for {
		_, connect, fresh, err := up.connection(upgrade != "")
		sample.Connect = connect
		sample.Reused = !fresh
		var received bool
		if err == nil {
			resp, targetReader, ttfb, firstByte, received, err = up.exchange(req)
			if err != nil && retriable && !fresh && !received && (idempotent(req) || !timedOut(err)) {
				// Цель могла закрыть keep-alive соединение, пока оно простаивало, —
				// это штатная ситуация, а не отказ прокси. Повторяем только если от
				// цели не пришло ни байта: получив хотя бы начало ответа, нельзя
				// знать, выполнила ли она запрос, а повторять POST вслепую опасно.
				// Таймаут — не мёртвый keep-alive: запрос дошёл, и цель его,
				// возможно, выполняет. POST после него не повторяется.
				sample.ReconnectError = err.Error()
				sample.ReconnectAfter = time.Since(started)
				up.close()
				_, connect, _, err = up.connection(upgrade != "")
				sample.Connect = connect
				sample.Reused = false
				if err == nil {
					rewind()
					resp, targetReader, ttfb, firstByte, received, err = up.exchange(req)
				}
			}
		}
		if err == nil {
			break
		}
		// Через этот апстрим не вышло. Если соединение не встало вовсе,
		// запрос не отправлялся: тело цело, и повторить можно любой запрос.
		// Иначе — только если его можно выполнить ещё раз (см. retry.go) и
		// тело есть в буфере.
		if up.conn != nil && (!retriable || !replaySafe(req, err, received)) {
			return s.fail(sample, started, client, err, up, req, capture)
		}
		next, nextErr := s.nextRoute(domain, up.route, &avoid)
		if nextErr != nil {
			// Прокси кончились: nextRoute вернул прежний маршрут, уже
			// освобождённый, — держать его в туннеле больше незачем.
			up.route = next
			return s.fail(sample, started, client, err, up, req, capture)
		}
		// Неудача этого прокси — отдельный замер: из них складывается
		// доля ошибок и бан, иначе смена прокси прятала бы отказ.
		sample.Err = err
		sample.Duration = time.Since(started)
		s.observe(sample)

		up.switchTo(next)
		// Тела нет в буфере (больше лимита или буфер выключен) — сюда
		// дошли только потому, что соединение не встало: тело никто не
		// читал, и запрос уходит дальше как есть.
		if rewind != nil {
			rewind()
		}
		sample = capture.sample(next, domain)
	}
	defer resp.Body.Close()

	sample.Status = resp.StatusCode
	sample.TTFB = ttfb

	if resp.StatusCode == http.StatusSwitchingProtocols {
		capture.Response(resp)
		// Цель согласилась на WebSocket: дальше это не HTTP, а два потока
		// байт. Отдаём клиенту 101 и копируем в обе стороны, пока одна из
		// сторон не закроется. Замер — за всю жизнь сокета.
		sample.Bytes, sample.Err = s.pipeUpgraded(client, clientReader, up.conn, targetReader, resp)
		sample.Duration = time.Since(started)
		up.close()
		return sample
	}

	// Заслон распознаётся по тому, что прислала цель, а не по тому, во
	// что его превратил плагин.
	if resp.StatusCode >= 500 {
		if stale := capture.cache.Fallback(resp.Status); stale != nil {
			up.close()
			s.writeLocalTLS(client, req, domain, capture, stale, "cache")
			sample.Bytes = stale.ContentLength
			sample.Duration = time.Since(started)
			req.Close = true
			return sample
		}
	}
	capture.cache.Record(resp)
	status, header := resp.StatusCode, resp.Header
	if s.Hooks != nil {
		header = resp.Header.Clone()
		s.Hooks.OnResponse(domain, req, resp, capture.Capture)
	}
	capture.Response(resp)

	// Начало тела запоминается по дороге к клиенту: по нему видно, не
	// подсунул ли сайт вместо содержимого страницу проверки.
	counted := &countingReader{r: resp.Body}
	sniff := &prefixReader{r: counted, limit: challenge.PrefixSize}
	resp.Body = io.NopCloser(sniff)
	out := &clientWriter{w: client}
	if err := resp.Write(out); err != nil {
		sample.Err = err
		sample.ClientGone = out.err != nil
	}
	sample.Bytes = counted.n
	sample.Transfer, sample.TransferBytes = time.Since(firstByte), counted.n
	sample.Duration = time.Since(started)
	// Страница проверки маленькая и видна целиком. Крупная страница,
	// обрезанная на PrefixSize, — это содержимое, даже если в нём
	// упоминается маркер заслона.
	sample.Challenge = challenge.Detect(status, header,
		challenge.Decode(resp.Header.Get("Content-Encoding"), sniff.buf),
		counted.n <= int64(challenge.PrefixSize))

	if resp.Close {
		up.close()
	}
	return sample
}

// pipeUpgraded проводит WebSocket-сессию после 101: заголовки ответа уходят
// клиенту как есть, затем байты копируются в обе стороны. Оба bufio-ридера
// обязательны: в них могут лежать кадры, вычитанные вместе с заголовками,
// и терять их нельзя. Возвращает объём, пришедший от цели.
func (s *Server) pipeUpgraded(client net.Conn, clientReader *bufio.Reader, target net.Conn, targetReader *bufio.Reader, resp *http.Response) (int64, error) {
	if _, err := fmt.Fprintf(client, "HTTP/1.1 %d %s\r\n", resp.StatusCode, http.StatusText(resp.StatusCode)); err != nil {
		return 0, err
	}
	if err := resp.Header.Write(client); err != nil {
		return 0, err
	}
	if _, err := io.WriteString(client, "\r\n"); err != nil {
		return 0, err
	}

	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(target, clientReader)
		closeWrite(target)
	}()
	out := &clientWriter{w: client}
	n, err := io.Copy(out, targetReader)
	if out.err != nil {
		// Клиент закрыл сокет, пока цель ещё слала: обычное завершение
		// WebSocket со стороны браузера, а не ошибка прокси.
		err = nil
	}
	closeWrite(client)
	<-done
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		err = nil
	}
	return n, err
}

// fail оформляет неудачу: сообщает клиенту и закрывает соединение к цели.
func (s *Server) fail(sample Sample, started time.Time, client io.Writer, err error, up *mitmUpstream, req *http.Request, capture *requestTrace) Sample {
	sample.Err = err
	sample.Duration = time.Since(started)
	if stale := capture.cache.Fallback("upstream"); stale != nil {
		s.writeLocalTLS(client, req, sample.Domain, capture, stale, "cache")
	} else {
		writeGatewayError(client, err)
	}
	up.close()
	return sample
}

// bufferBody вычитывает тело запроса в память, если оно не больше limit,
// и возвращает функцию, которая подставляет его заново перед повтором.
// nil означает «повторять нельзя»: тело слишком большое и уходит потоком.
// Запрос без тела повторяем всегда — перематывать там нечего.
func bufferBody(req *http.Request, limit int64) (rewind func(), err error) {
	// Пустое тело распознаём по самому телу, а не по длине: у запроса,
	// собранного клиентом, нулевая длина при живом Body значит «неизвестно».
	if req.Body == nil || req.Body == http.NoBody {
		return func() {}, nil
	}
	if limit < 0 || req.ContentLength > limit {
		return nil, nil
	}
	// Читаем на байт больше лимита: так видно, что тело неизвестной длины
	// (chunked) в лимит не влезло, не дочитывая его целиком.
	buf, err := io.ReadAll(io.LimitReader(req.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(buf)) > limit {
		// Не влезло: то, что уже прочитали, отдаём вперёд остатка потока.
		req.Body = io.NopCloser(io.MultiReader(bytes.NewReader(buf), req.Body))
		return nil, nil
	}
	req.Body.Close()
	// Тело известной длины пишется с Content-Length, а не chunked: цели
	// так проще, а нам — единообразнее при повторе.
	req.ContentLength = int64(len(buf))
	req.TransferEncoding = nil
	rewind = func() { req.Body = io.NopCloser(bytes.NewReader(buf)) }
	rewind()
	return rewind, nil
}

func (s *Server) replayBodyLimit() int64 {
	if s.ReplayBodyLimit == 0 {
		return DefaultReplayBodyLimit
	}
	return s.ReplayBodyLimit
}

// exchange отправляет запрос и читает ответ, замеряя время до первого байта.
// received сообщает, пришёл ли от цели хотя бы один байт: по нему решается,
// можно ли повторять запрос после ошибки. first — момент этого байта, от
// него считается скорость отдачи тела.
// Возвращает и ридер цели: после 101 в нём могут лежать первые кадры.
//
// На заголовки ответа отводится wait, и отсчёт идёт от конца отправки
// запроса: прокси, который принял запрос и молчит, иначе не давал бы ни
// ошибки, ни замера, а клиент ждал бы вечно, но и загрузка большого тела
// по медленному каналу молчанием не считается. Пока тело уходит, срок
// отодвигается на каждой порции. На тело ответа дедлайн не
// распространяется — оно может идти сколько угодно.
func exchange(conn net.Conn, req *http.Request, wait time.Duration) (resp *http.Response, reader *bufio.Reader, ttfb time.Duration, first time.Time, received bool, err error) {
	watcher := &firstByteWatcher{r: conn}
	var out io.Writer = conn
	if wait > 0 {
		out = &progressWriter{conn: conn, wait: wait}
	}
	werr := req.Write(out)
	_ = conn.SetWriteDeadline(time.Time{})
	sent := time.Now()
	if werr != nil {
		return nil, nil, 0, time.Time{}, false, &writeError{werr}
	}
	reader = bufio.NewReader(watcher)
	if wait > 0 {
		_ = conn.SetReadDeadline(sent.Add(wait))
	}
	resp, err = http.ReadResponse(reader, req)
	_ = conn.SetReadDeadline(time.Time{})
	received = !watcher.first.IsZero()
	if err != nil {
		return nil, nil, 0, time.Time{}, received, err
	}
	first = watcher.first
	// Цель могла ответить, не дочитав тело (413, ранний редирект), —
	// тогда первый байт раньше конца отправки, и ждать было нечего.
	if first.After(sent) {
		ttfb = first.Sub(sent)
	}
	return resp, reader, ttfb, first, received, nil
}

// progressWriter ставит дедлайн записи на каждую порцию: запись встаёт
// только если цель (или прокси) перестала принимать данные, а не если
// тело просто большое.
type progressWriter struct {
	conn net.Conn
	wait time.Duration
}

func (p *progressWriter) Write(b []byte) (int, error) {
	_ = p.conn.SetWriteDeadline(time.Now().Add(p.wait))
	return p.conn.Write(b)
}

// mitmUpstream держит одно TLS-соединение до цели через выбранный апстрим.
type mitmUpstream struct {
	route  *Route
	target string
	// srv — откуда брать таймауты: они зависят от маршрута, а маршрут
	// меняется при повторе через другой прокси.
	srv    *Server
	origin *tls.Config

	conn net.Conn
	// h2 — HTTP/2 поверх conn, если сайт выбрал его в ALPN. Бывает только
	// с профилем отпечатка: обычное рукопожатие предлагает лишь http/1.1.
	h2 *h2Conn
}

// connection отдаёт живое соединение, устанавливая его при необходимости.
// Возвращает время установки и признак того, что соединение только что создано:
// на переиспользованном connect не измеряется и в рейтинг не попадает.
//
// h1only — запросу нужен HTTP/1.1 (WebSocket): соединение по HTTP/2 для
// него закрывается и открывается новое, с одним http/1.1 в ALPN.
func (u *mitmUpstream) connection(h1only bool) (net.Conn, time.Duration, bool, error) {
	if u.h2 != nil && (h1only || !u.h2.CanTakeNewRequest()) {
		u.close()
	}
	if u.conn != nil {
		return u.conn, 0, false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), u.srv.connectTimeout(u.route))
	defer cancel()

	started := time.Now()
	raw, err := u.route.Upstream.DialTarget(ctx, u.target)
	if err != nil {
		return nil, time.Since(started), true, err
	}
	cfg := &tls.Config{}
	if u.origin != nil {
		cfg = u.origin.Clone()
	}
	cfg.ServerName = hostOnly(u.target)

	if fp := u.route.Fingerprint; fp != nil {
		// Рукопожатие браузера: версии, шифры и ALPN — из профиля, а не
		// из cfg, иначе отпечаток выдал бы подмену.
		tlsConn, proto, err := fp.Client(ctx, raw, cfg, h1only)
		if err != nil {
			raw.Close()
			return nil, time.Since(started), true, err
		}
		if proto == "h2" {
			cc, err := newH2Conn(tlsConn, fp)
			if err != nil {
				tlsConn.Close()
				return nil, time.Since(started), true, err
			}
			u.h2 = cc
		}
		u.conn = tlsConn
		return u.conn, time.Since(started), true, nil
	}

	if cfg.MinVersion == 0 {
		cfg.MinVersion = tls.VersionTLS12
	}
	cfg.NextProtos = []string{"http/1.1"} // без профиля разбирается только HTTP/1.x
	tlsConn := tls.Client(raw, cfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		raw.Close()
		return nil, time.Since(started), true, err
	}
	u.conn = tlsConn
	return u.conn, time.Since(started), true, nil
}

// exchange отправляет запрос по текущему соединению: по HTTP/2, если сайт
// его выбрал, иначе по HTTP/1.1. Ридер цели есть только у HTTP/1.1.
func (u *mitmUpstream) exchange(req *http.Request) (*http.Response, *bufio.Reader, time.Duration, time.Time, bool, error) {
	wait := u.srv.responseTimeout(u.route)
	if u.h2 != nil {
		resp, ttfb, first, received, err := exchangeH2(u.h2, req, wait)
		return resp, nil, ttfb, first, received, err
	}
	return exchange(u.conn, req, wait)
}

func (u *mitmUpstream) close() {
	if u.h2 != nil {
		u.h2.Close()
		u.h2 = nil
	}
	if u.conn != nil {
		u.conn.Close()
		u.conn = nil
	}
}

// switchTo переводит туннель на другой апстрим: соединение до цели через
// прежний закрывается, следующий запрос установит новое.
func (u *mitmUpstream) switchTo(route *Route) {
	u.close()
	u.route = route
}

// countingReader считает прочитанные байты тела ответа.
type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	c.n += int64(n)
	return n, err
}

// prefixReader пропускает поток через себя и оставляет копию первых
// limit байт.
type prefixReader struct {
	r     io.Reader
	limit int
	buf   []byte
}

func (p *prefixReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if room := p.limit - len(p.buf); n > 0 && room > 0 {
		if n < room {
			room = n
		}
		p.buf = append(p.buf, b[:room]...)
	}
	return n, err
}

// firstByteWatcher запоминает момент, когда от цели пришёл первый байт.
type firstByteWatcher struct {
	r     io.Reader
	first time.Time
}

func (f *firstByteWatcher) Read(b []byte) (int, error) {
	n, err := f.r.Read(b)
	if n > 0 && f.first.IsZero() {
		f.first = time.Now()
	}
	return n, err
}

// writeGatewayError сообщает клиенту о неудаче внутри расшифрованного туннеля.
func writeGatewayError(w io.Writer, cause error) {
	body := i18n.T("upstream unavailable: ") + cause.Error()
	resp := &http.Response{
		StatusCode:    gatewayStatus(cause),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        http.Header{"Content-Type": []string{"text/plain; charset=utf-8"}},
		Body:          io.NopCloser(strings.NewReader(body)),
		ContentLength: int64(len(body)),
		Close:         true,
	}
	_ = resp.Write(w)
}
