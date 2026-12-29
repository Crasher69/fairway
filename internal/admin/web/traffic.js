'use strict';

// Запись общая для процесса. Пауза, выбор строки и фильтр отображения
// живут только в этой вкладке. Поисковые строки не попадают в URL.
const traffic = (() => {
  const fields = {
    domain: 'All domains',
    include: 'Find all words',
    exclude: 'Exclude any word',
    scope: 'Search everywhere',
    method: 'All methods',
    status: 'All statuses',
    cache: 'Cache status',
    proxy: 'All proxies',
    type: 'Content type',
    plugin: 'Changed by plugin (* for any)',
  };
  const options = {
    cache: Object.fromEntries(['HIT','MISS','EXPIRED','STALE','BYPASS','LOCAL'].map(v => [v,v])),
    scope: { trace_id: 'Trace ID', url: 'URL', headers: 'Headers', request: 'Request body', response: 'Response body' },
    method: Object.fromEntries(
      ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'CONNECT'].map((m) => [m, m])
    ),
    status: { 1: '1xx', 2: '2xx', 3: '3xx', 4: '4xx', 5: '5xx', error: 'All errors' },
  };
  const $tr = (id) => document.getElementById('tr-' + id);
  const esc = (value) => escapeHTML(value);
  let stream,
    page,
    detail,
    timer,
    search,
    loading,
    switching = false;
  let latest = 0,
    control = 0;
  let paused = false,
    dirty = false,
    side = 'response',
    format = 'text';
  let version = '';
  let history = [0];
  let detailKey = '';

  function fieldsUI(group, values) {
    const box = $tr(group + '-fields');
    box.replaceChildren();
    for (const [key, label] of Object.entries(fields)) {
      const field = document.createElement(options[key] ? 'select' : 'input');
      field.id = 'tr-' + group + '-' + key;
      field.setAttribute('aria-label', t(label));
      if (options[key]) {
        field.add(new Option(t(label), ''));
        for (const [v, l] of Object.entries(options[key])) field.add(new Option(t(l), v));
      } else {
        field.type = 'search';
        field.autocomplete = 'off';
        field.maxLength = 256;
        field.placeholder = t(label);
        if (key === 'domain' || key === 'proxy')
          field.setAttribute('list', key === 'domain' ? 'tr-domains' : 'tr-proxies');
      }
      field.value = values[key] || '';
      field.classList.toggle('filled', !!field.value);
      field.oninput = () => {
        field.classList.toggle('filled', !!field.value);
        if (group === 'record') {
          dirty = true;
          $tr('apply').disabled = false;
        } else {
          if (key === 'domain' || key === 'scope' || key === 'include') syncHash();
          history = [0];
          clearTimeout(timer);
          search?.abort();
          timer = setTimeout(() => {
            timer = null;
            refresh();
          }, 220);
        }
      };
      box.append(field);
    }
  }

  function values(group) {
    return Object.fromEntries(Object.keys(fields).map((k) => [k, $tr(group + '-' + k)?.value.trim() || '']));
  }

  function syncHash() {
    const domain = values('display').domain;
    window.history.replaceState(null, '', '#traffic' + (domain ? '/' + encodeURIComponent(domain) : ''));
  }

  function fail(err) {
    if (err.name === 'AbortError' || !stream) return;
    $tr('error').textContent = err.message;
    $tr('error').hidden = false;
  }

  function status() {
    if (!page) return;
    const enabled = page.settings.enabled;
    $tr('state').className = 'badge ' + (enabled ? 'ok' : 'idle');
    $tr('state').textContent = t(enabled ? 'Recording' : 'Recording off');
    $tr('toggle').textContent = t(enabled ? 'Stop recording' : 'Start recording');
    $tr('toggle').className = enabled ? 'danger' : 'primary';
    $tr('toggle').disabled = switching;
    $tr('clear').disabled = switching || !page.count;
    $tr('pause').textContent = t(paused ? 'Resume display' : 'Pause display');
    $tr('apply').disabled = switching || !dirty;
    $tr('count').textContent =
      t('{n} entries', { n: page.count }) +
      ' · ' +
      (page.used ? bytes(page.used) : '0 ' + t('B')) +
      (page.dropped ? ' · ' + t('Skipped: {n}', { n: page.dropped }) : '');
    $tr('active').textContent = describe(page.settings.filter);
  }

  function describe(filter) {
    return (
      Object.entries(filter)
        .filter(([, v]) => v)
        .map(
          ([k, v]) =>
            t(
              {
                trace_id: 'Trace ID',
                domain: 'Domains',
                proxy: 'Proxy',
                method: 'Method',
                include: 'Find all words',
                exclude: 'Exclude any word',
                scope: 'Search in',
                type: 'Content type',
                plugin: 'Changed by plugin (* for any)',
                status: 'Status',
                cache: 'Cache status',
              }[k]
            ) +
            ' · ' +
            (options[k]?.[v] ? t(options[k][v]) : v)
        )
        .join('  /  ') || t('All traffic')
    );
  }

  async function refresh() {
    if (!stream) return;
    search?.abort();
    const op = (search = new AbortController());
    const startRevision = latest;
    let updated = false;
    try {
      const response = await fetch('api/traffic/search', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        signal: op.signal,
        body: JSON.stringify({ filter: values('display'), before: history.at(-1) }),
      });
      if (response.status === 401) return showLogin();
      if (!response.ok) throw new Error(await response.text());
      const next = await response.json();
      if (op.signal.aborted) return;
      if (
        !dirty &&
        (!page || JSON.stringify(page.settings.filter) !== JSON.stringify(next.settings.filter))
      ) {
        fieldsUI('record', next.settings.filter);
      }
      page = next;
      updated = true;
      $tr('error').hidden = true;
      for (const key of ['domains', 'proxies']) {
        const choices = new Set(page[key] || []);
        if (key === 'domains') state.domainRows.forEach((row) => choices.add(row.domain));
        $tr(key).replaceChildren(
          ...Array.from(choices)
            .sort()
            .map((v) => new Option(v, v))
        );
      }
      status();
      renderList();
    } catch (e) {
      fail(e);
    } finally {
      if (search === op) {
        search = null;
        if (updated && startRevision !== latest && needsRefresh()) refresh();
      }
    }
  }

  function needsRefresh() {
    return stream && !timer && (!page || control > page.revision || (!paused && latest > page.revision));
  }

  function marked(text) {
    const terms = $tr('display-include').value.split(/[\s,]+/)
      .filter(Boolean);
    if (!terms.length) return esc(text);
    const re = new RegExp(terms.map((s) => s.replace(/[.*+?^\${}()|[\]\\]/g, '\\$&')).join('|'), 'giu');
    let out = '',
      start = 0,
      count = 0;
    for (const match of text.matchAll(re)) {
      if (++count > 1500) break;
      out += esc(text.slice(start, match.index)) + '<mark>' + esc(match[0]) + '</mark>';
      start = match.index + match[0].length;
    }
    return out + esc(text.slice(start));
  }

  function badge(row) {
    const color =
      row.error || row.status >= 500
        ? 'bad'
        : row.status >= 400
          ? 'warn'
          : row.status >= 300 || !row.status
            ? 'info'
            : 'ok';
    return '<span class="badge ' + color + '">' + (row.status || (row.error ? 'ERR' : '—')) + '</span>';
  }

  function renderList() {
    const rows = $tr('rows');
    rows.replaceChildren();
    $tr('empty').hidden = !!page.items.length;
    $tr('empty').textContent = t(
      page.count
        ? 'No matching requests.'
        : page.settings.enabled
          ? 'Waiting for completed requests matching the recording filters.'
          : 'Start recording to inspect new requests.'
    );
    $tr('pager').hidden = !page.more && history.length === 1;
    $tr('prev').disabled = history.length === 1;
    $tr('next').disabled = !page.more;
    const selected = page.items.find((r) => r.id === detail?.id) || page.items[0];
    if (!selected) {
      loading = detail = null;
      $tr('detail').hidden = true;
      $tr('detail').replaceChildren();
      return;
    }
    rows.innerHTML =
      '<div class="tr-row tr-head">' +
      ['Time', 'Method', 'Domain and path', 'Cache', 'Status', 'Total']
        .map((label) => '<span>' + t(label) + '</span>')
        .join('') +
      '</div>';
    for (const row of page.items) {
      const b = document.createElement('button');
      b.className = 'tr-row';
      b.dataset.id = row.id;
      b.setAttribute('aria-pressed', String(row === selected));
      const path = row.url.replace(/^https?:\/\/[^/?]+/i, '');
      b.innerHTML =
        '<time>' +
        clock(row.at) +
        '</time><b>' +
        esc(row.method) +
        '</b><span class="tr-path"><strong>' +
        (row.modified ? '<span class="tr-modified" title="' + t('Plugin changes') + '">Δ</span> ' : '') +
        marked(row.domain) +
        '</strong><small>' +
        marked(path || '/') +
        '</small></span>' +
        '<b class="tr-cache" data-state="' + esc(row.cache?.state || '') + '">' + esc(row.cache?.state || '—') + '</b>' +
        badge(row) +
        '<span class="num">' +
        ms(row.total_ms) +
        '</span>';
      b.onclick = () => {
        paused = true;
        search?.abort();
        clearTimeout(timer);
        timer = null;
        status();
        for (const button of rows.querySelectorAll('button'))
          button.setAttribute('aria-pressed', String(button === b));
        show(row);
      };
      rows.append(b);
    }
    if (selected.id !== detail?.id || selected.at !== detail?.at) show(selected);
    else if (detailKey !== currentDetailKey()) {
      const scope = values('display').scope;
      if (selected.mode !== 'CONNECT' && (scope === 'request' || scope === 'response')) side = scope;
      renderDetail();
    }
  }

  async function show(row) {
    const box = $tr('detail');
    box.hidden = false;
    detail = null;
    const token = (loading = {});
    box.textContent = t('Loading…');
    try {
      const entry = await api('api/traffic/entries/' + row.id);
      if (token !== loading) return;
      if (entry.at !== row.at) {
        box.textContent = t('Entry evicted or cleared.');
        return;
      }
      detail = entry;
      version = '';
      box.scrollTop = 0;
      format = 'text';
      const scope = values('display').scope;
      if (scope === 'request' || scope === 'response') side = scope;
      if (entry.mode === 'CONNECT') side = 'timing';
      else if (side === 'timing' && !entry.error) side = 'response';
      renderDetail();
    } catch (e) {
      if (loading === token)
        box.textContent = e.message.endsWith('404') ? t('Entry evicted or cleared.') : e.message;
    }
  }

  // Декодируем только копию. Сырой режим Base64 сохраняет и двоичные данные.
  function bodyHTML(msg) {
    const data = msg.decoded || msg.body;
    let text = '',
      binary = false,
      pretty = '';
    if (data) {
      try {
        text = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(
          Uint8Array.from(atob(data), (c) => c.charCodeAt(0))
        );
        binary = text.includes('\0');
      } catch {
        binary = true;
      }
      if (!binary && /^\s*(?:\{|\[)/.test(text)) {
        try {
          JSON.parse(text);
          // Не пропускаем числа через Number, не теряем дублирующиеся ключи.
          let depth = 0,
            spaces = 0;
          pretty = text.replace(/"(?:\\.|[^"\\])*"|[{}\[\],:]|\s+/g, (token) => {
            if (token.startsWith('"')) return token;
            spaces += depth;
            if (spaces > 524288) throw new RangeError();
            if (token === ':') return ': ';
            if (token === ']' || token === '}') return '\n' + '  '.repeat(Math.min(24, --depth)) + token;
            if (token === '[' || token === '{') depth++;
            if (token === ',' || token === '[' || token === '{')
              return token + '\n' + '  '.repeat(Math.min(24, depth));
            return '';
          });
        } catch {
          /* Оставляем исходный текст. */
        }
      }
    }
    const display =
      binary || (msg.decode_error && !msg.decoded)
        ? 'base64'
        : format === 'json' && !pretty
          ? 'text'
          : format;
    const modes = [
      ['text', 'Text'],
      ['json', 'JSON'],
      ['base64', 'Base64'],
    ].filter(
      ([k]) => k === 'base64' || (k === 'json' ? pretty : !binary && (!msg.decode_error || msg.decoded))
    );
    return (
      '<div class="tr-controls"><h2>' +
      t('Body') +
      '</h2><span class="spacer"></span>' +
      (data
        ? modes
            .map(
              ([k, label]) =>
                '<button class="small" data-format="' +
                k +
                '" aria-pressed="' +
                (k === display) +
                '">' +
                t(label) +
                '</button>'
            )
            .join('')
        : '') +
      '</div>' +
      (msg.partial
        ? '<p class="tr-warn">' + t('Partial body: size limit or incomplete transfer.') + '</p>'
        : '') +
      (msg.decode_error
        ? '<p class="tr-warn">' + t('Could not fully decode the content encoding.') + '</p>'
        : '') +
      (data
        ? '<pre>' +
          (display === 'base64' ? esc(msg.body) : marked(display === 'json' ? pretty : text)) +
          '</pre>'
        : '<p class="hint">' + t('No body') + '</p>')
    );
  }

  function currentDetailKey() {
    return JSON.stringify([lang, $tr('display-include').value, $tr('display-scope').value]);
  }

  function changesHTML(r, before, after, chosen) {
    const edits = (r.changes || []).filter((c) => c.side === side);
    if (!edits.length) return '';
    const labels = {
      headers: 'Headers', method: 'Method', url: 'URL', body: 'Body',
      status: 'Status', generated: 'Generated response', decoded: 'Decompressed body',
    };
    let html = '<div class="tr-edits"><b>' + t('Plugin changes') + '</b>';
    for (const edit of edits)
      html += '<div><code>' + esc(edit.plugin) + '</code> · ' +
        edit.fields.map((f) => t(labels[f] || f)).join(', ') + '</div>';
    if (!before || !after) return html + '</div>';
    html += '<div class="tr-controls">' +
      [['before', 'Before plugins'], ['after', 'After plugins']].map(([key, title]) =>
        '<button class="small" data-version="' + key + '" aria-pressed="' + (key === chosen) + '">' +
        t(title) + '</button>').join('') + '</div>';
    const diff = (prev, next) => {
      if (JSON.stringify(prev) === JSON.stringify(next)) return '';
      // При добавлении ещё одного Set-Cookie прежние значения остаются.
      let prefix = 0;
      while (prefix < prev.length && prev[prefix] === next[prefix]) prefix++;
      return [
        ...prev.slice(prefix).map((v) => '<div class="tr-removed">− ' + marked(v) + '</div>'),
        ...next.slice(prefix).map((v) => '<div class="tr-added">+ ' + marked(v) + '</div>'),
      ].join('');
    };
    if (side === 'request') html += diff([r.method + ' ' + r.url], [after.method + ' ' + after.url]);
    else html += diff([String(before.status)], [String(r.status)]);
    const old = before.headers || {}, next = after.headers || {};
    const lines = (h, k) => (Object.hasOwn(h, k) ? h[k] : []).map((v) => k + ': ' + v);
    for (const k of new Set([...Object.keys(old), ...Object.keys(next)]))
      html += diff(lines(old, k), lines(next, k));
    return html + '</div>';
  }

  function renderDetail() {
    if (!detail) return;
    detailKey = currentDetailKey();
    const r = detail,
      box = $tr('detail'),
      tunnel = r.mode === 'CONNECT';
    const chosen = version || (side === 'request' ? 'before' : 'after');
    const before = side === 'request' ? r.request : r.response_before;
    const after = side === 'request' ? r.request_after : r.response;
    const msg = (chosen === 'before' ? before : after) || r[side];
    const url = msg?.url || r.url;
    let html =
      '<div class="tr-controls"><b>' +
      esc(msg?.method || r.method) +
      '</b>' +
      badge(msg?.status ? {status: msg.status} : r) +
      '<span class="hint">' +
      esc(r.mode) +
      '</span><span class="spacer"></span><span class="hint">#' +
      r.id +
      ' · ' +
      clock(r.at) +
      '</span></div>' +
      '<div class="tr-url">' +
      marked(url) +
      '</div><p class="hint">' +
      esc(r.proxy) +
      ' · ' +
      ms(r.total_ms) +
      ' · ' +
      bytes(r.bytes) +
      '</p>';
    if (r.cache) {
      const c = r.cache;
      const fields = [c.state, c.rule, c.reason, c.file, c.stored && new Date(c.stored * 1000).toLocaleString(), c.stored && ('TTL ' + (c.ttl || '∞'))];
      html += '<p class="tr-url">HTTP Cache · ' + fields.filter(Boolean).map(esc).join(' · ') + '</p>';
    }
    if (!tunnel && plugins.list.some(p => p.name === 'http-cache' && p.hooks?.cache && p.state === 'running')) {
      html += '<button data-cache>' + t('Create cache rule') + '</button>';
    }
    if (r.trace_id) html += '<p class="hint">' + t('Trace ID') + ' <code>' + esc(r.trace_id) + '</code></p>';
    if (r.error) html += '<p class="tr-warn">' + esc(r.error) + '</p>';
    html +=
      '<div class="tr-controls tr-tabs">' +
      [
        ['request', 'Request'],
        ['response', 'Response'],
        ['timing', 'Timing'],
      ]
        .map(
          ([key, title]) =>
            '<button data-side="' +
            key +
            '" aria-pressed="' +
            (side === key) +
            '" ' +
            (tunnel && key !== 'timing' ? 'disabled' : '') +
            '>' +
            t(title) +
            ((r.changes || []).some((c) => c.side === key) ? ' Δ' : '') +
            '</button>'
        )
        .join('') +
      '</div>';
    if (side === 'timing') {
      if (tunnel)
        html +=
          '<p class="hint">' + t('Encrypted CONNECT tunnel. Only connection metrics are available.') + '</p>';
      html +=
        '<dl>' +
        [
          ['Connect', ms(r.connect_ms)],
          ['First byte', ms(r.ttfb_ms)],
          ['Total', ms(r.total_ms)],
          ['Size', bytes(r.bytes)],
        ]
          .map(([k, v]) => '<dt>' + t(k) + '</dt><dd>' + v + '</dd>')
          .join('') +
        '</dl>';
    } else {
      html += changesHTML(r, before, after, chosen);
      if (!msg.protocol && !msg.headers && !msg.body)
        html += '<p class="hint">' + t('No upstream response.') + '</p>';
      else {
        if (side === 'request') {
          let params = [];
          try {
            params = [...new URL(url).searchParams];
          } catch {}
          if (params.length)
            html +=
              '<h2>' +
              t('Query parameters') +
              '</h2><dl>' +
              params.map(([k, v]) => '<dt>' + marked(k) + '</dt><dd>' + marked(v) + '</dd>').join('') +
              '</dl>';
        }
        html +=
          '<h2>' +
          t('Headers') +
          ' · ' +
          esc(msg.protocol) +
          '</h2><dl>' +
          Object.entries(msg.headers || {})
            .map(([k, vs]) => vs.map((v) => '<dt>' + marked(k) + '</dt><dd>' + marked(v) + '</dd>').join(''))
            .join('') +
          '</dl>' +
          bodyHTML(msg);
      }
    }
    box.innerHTML = html;
    const cacheButton = box.querySelector('[data-cache]');
    if (cacheButton) cacheButton.onclick = () => createCacheRule(r);
    box.querySelectorAll('[data-side]').forEach(
      (b) =>
        (b.onclick = () => {
          paused = true;
          status();
          side = b.dataset.side;
          version = '';
          format = 'text';
          renderDetail();
        })
    );
    box.querySelectorAll('[data-version]').forEach((b) => {
      b.onclick = () => {
        paused = true;
        status();
        version = b.dataset.version;
        renderDetail();
      };
    });
    box.querySelectorAll('[data-format]').forEach(
      (b) =>
        (b.onclick = () => {
          paused = true;
          status();
          format = b.dataset.format;
          renderDetail();
        })
    );
  }

  function translate() {
    fieldsUI('display', values('display'));
    fieldsUI('record', values('record'));
    if (page) {
      status();
      renderList();
    }
  }

  async function change(action) {
    if (switching || !page) return;
    const key = stream;
    const enabled = page.settings.enabled;
    const filter = values('record');
    switching = true;
    status();
    try {
      if (action === 'clear') {
        if (!confirm(t('Clear all recorded traffic for everyone?'))) return;
        await send('DELETE', 'api/traffic/entries');
        history = [0];
        paused = false;
      } else {
        const start = action === 'toggle' && !enabled;
        if (
          start &&
          !confirm(t('Record unmasked traffic in memory for all panel users?') + '\n\n' + describe(filter))
        )
          return;
        const stop = action === 'toggle' && enabled;
        await send('PUT', 'api/traffic/recording', {
          enabled: stop ? false : start || enabled,
          filter: stop ? page.settings.filter : filter,
        });
        if (!stop) dirty = false;
        if (start) {
          paused = false;
          history = [0];
        }
      }
      if (key === stream) await refresh();
    } catch (e) {
      fail(e);
    } finally {
      switching = false;
      status();
    }
  }

  function open(arg) {
    let domain = '';
    const [host, query] = (arg || '').split('?');
    const trace = new URLSearchParams(query).get('trace');
    try {
      domain = decodeURIComponent(host);
    } catch {
      /* пустой фильтр */
    }
    fieldsUI('display', trace ? { domain, include: trace, scope: 'trace_id' } : { domain });
    fieldsUI('record', {});
    history = [0];
    dirty = paused = false;
    side = 'response';
    latest = control = 0;
    $tr('record').open = false;
    $tr('toggle').disabled = $tr('apply').disabled = $tr('clear').disabled = true;
    $tr('toggle').onclick = () => change('toggle');
    $tr('apply').onclick = () => change('apply');
    $tr('clear').onclick = () => change('clear');
    $tr('pause').onclick = () => {
      paused = !paused;
      status();
      if (!paused) {
        history = [0];
        refresh();
      }
    };
    $tr('copy').onclick = () => {
      fieldsUI('record', values('display'));
      dirty = true;
      status();
    };
    $tr('reset-record').onclick = () => {
      fieldsUI('record', {});
      dirty = true;
      status();
    };
    $tr('reset').onclick = () => {
      fieldsUI('display', {});
      syncHash();
      history = [0];
      refresh();
    };
    $tr('next').onclick = () => {
      history.push(page.items.at(-1).id);
      paused = true;
      $tr('log').scrollTop = 0;
      refresh();
    };
    $tr('prev').onclick = () => {
      history.pop();
      $tr('log').scrollTop = 0;
      refresh();
    };
    stream = new EventSource('api/traffic/stream');
    stream.onmessage = (event) => {
      if (event.target !== stream) return;
      const previous = latest;
      [latest, control] = JSON.parse(event.data);
      if (!search && !switching && (latest < previous || needsRefresh())) refresh();
    };
    refresh();
  }

  function close() {
    stream?.close();
    search?.abort();
    clearTimeout(timer);
    timer = null;
    stream = page = loading = detail = null;
    for (const id of [
      'detail',
      'rows',
      'record-fields',
      'display-fields',
      'domains',
      'proxies',
      'active',
      'count',
      'state',
      'error',
    ])
      $tr(id).replaceChildren();
    $tr('detail').hidden = $tr('pager').hidden = $tr('empty').hidden = true;
  }

  return { open, close, translate };
})();
