'use strict';

// Опрос состояния установленных плагинов не должен обращаться к GitHub.
const packages = (() => {
  const el = (id) => document.getElementById('pk-' + id);
  const review = el('review'), content = el('content'), confirm = el('confirm');
  let offers = [], loading = false, busy = false, panel = 'installed', revision = 0;
  let loaded = false, errors = [], checked = 0, lastGrid = '';
  function add(parent, tag, text, cls) {
    const node = document.createElement(tag);
    if (text) node.textContent = text;
    if (cls) node.className = cls;
    parent.append(node);
    return node;
  }

  function switchPanel(next) {
    panel = next;
    for (const b of el('tabs').querySelectorAll('button')) {
      const active = b.dataset.panelName === next;
      b.setAttribute('aria-pressed', String(active));
      el(b.dataset.panelName).hidden = !active;
    }
    if (next === 'link') el('url').focus();
    render();
  }

  function render() {
    el('refresh').disabled = loading;
    el('status').textContent = loading ? t('Checking GitHub…') : loaded && !errors.length ?
      t('Updates available: {n}', {n: offers.filter((o) => o.update).length}) : '';
    el('error').hidden = !errors.length;
    el('error').textContent = errors.join('\n');
    if (panel !== 'catalog') return;
    const grid = el('grid');
    const key = JSON.stringify([lang, offers, loading, errors, plugins.list.map((p) => [p.name, p.version])]);
    if (key === lastGrid) return;
    lastGrid = key;
    grid.replaceChildren();
    for (const offer of offers) {
      if (offer.repo.toLowerCase() !== 'crasher69/fairway-plugins') continue;
      const installed = plugins.list.find((p) => p.name === offer.name && p.version);
      const card = add(grid, 'article', '', 'card');
      const head = add(card, 'div', '', 'tr-controls');
      add(head, 'strong', pluginTitle(offer));
      add(head, 'span', 'v' + offer.version, 'badge info');
      add(card, 'p', localized(offer).description || offer.name, 'hint');
      const foot = add(card, 'div', '', 'tr-controls');
      add(foot, 'span', offer.name + ' · ' + bytes(offer.size), 'plugin-id');
      add(foot, 'span', '', 'spacer');
      if (!installed || offer.update) {
        foot.append(button(t(installed ? 'Update' : 'Install'), () => preview(offer), 'primary'));
      } else {
        foot.append(button(t('Open'), () => { window.location.hash = 'plugin/' + encodeURIComponent(offer.name); }, 'ghost'));
      }
    }
    if (!grid.children.length && !loading && !errors.length) add(grid,'p',t('No published plugins.'),'hint');
  }

  async function load(refresh = false) {
    if (loading || (!refresh && loaded && Date.now() - checked < 300000)) return;
    const id = ++revision;
    loading = true;
    errors = [];
    render();
    try {
      const data = await api('api/plugins/catalog' + (refresh ? '?refresh=1' : ''));
      if (id !== revision) return;
      errors = data.errors || [];
      offers = data.items;
      loaded = true;
      checked = Date.now();
    } catch (e) {
      if (id === revision) errors = [t('Could not check for updates.') + ' ' + e.message];
    } finally {
      if (id === revision) {
        loading = false;
        if (currentView === 'plugins') renderPluginsTable();
      }
    }
  }

  function controls(p, version, buttons) {
    if (p.source) {
      const source = add(version, 'a', p.source.repo, 'plugin-id');
      source.href = 'https://github.com/' + p.source.repo;
      source.target = '_blank';
      source.rel = 'noopener noreferrer';
    }
    const offer = offers.find((o) => o.name === p.name && o.update);
    if (offer) version.append(button(t('Update') + ' → ' + offer.version, () => preview(offer), 'primary small'));
    if (p.previous) buttons.push(button(t('Roll back') + ' · ' + p.previous, () => preview(p, true), 'ghost'));
    buttons.push(button(t('Uninstall'), () => remove(p), 'danger'));
  }

  function show(title) {
    el('heading').textContent = title;
    content.replaceChildren();
    el('warning').hidden = true;
    confirm.hidden = true;
    confirm.disabled = false;
    confirm.className = 'primary';
    confirm.onclick = null;
    review.showModal();
  }

  function fail(err) {
    confirm.hidden = true;
    el('warning').hidden = false;
    const reasons = [
      ['select a newer version or use rollback', 'Select a newer version or use Roll back.'],
      ['plugin belongs to another repository', 'This plugin was installed from another repository.'],
      ['expected a direct https://github.com/', 'Paste a direct ZIP link from a public GitHub release. Only install plugins from publishers you trust.'],
      ['preview expired', 'This preview expired. Check the package again.'],
      ['previous package restored: ', 'Startup or installation failed. The previous version was restored.'],
    ];
    const reason = reasons.find(([prefix]) => err.message.startsWith(prefix));
    el('warning').textContent = reason ? t(reason[1]) +
      (reason[0].endsWith(': ') ? ' ' + err.message.slice(reason[0].length) : '') : err.message;
  }

  function lock(value) {
    busy = value;
    content.inert = value;
    confirm.disabled = el('cancel').disabled = value;
  }

  async function apply(method, path, body, message) {
    lock(true);
    confirm.textContent = t('Applying…');
    try {
      const result = await send(method, path, body);
      plugins.list = result.plugins || [];
      offers = [];
      loaded = loading = false;
      revision++;
      renderPluginsMenu();
      review.close();
      if (currentView === 'plugins') {
        switchPanel('installed');
        renderPluginsTable();
        load();
      }
      toast(message);
    } catch (e) {
      fail(e);
      refreshPlugins().catch(showConfigError);
    } finally {
      lock(false);
    }
  }

  function checkbox(title, checked) {
    const label = add(content, 'label');
    const input = add(label, 'input');
    input.type = 'checkbox';
    input.checked = checked;
    add(label,'span',title);
    return input;
  }

  async function preview(offer, rollback = false) {
    show(t(rollback ? 'Roll back' : 'Review package'));
    lock(true);
    add(content, 'p', t(rollback ? 'Checking backup…' : 'Downloading and verifying ZIP…'), 'hint');
    try {
      const query = rollback ? {rollback:offer.name} : {url:offer.url,expected:offer.name};
      const response = await send('POST','api/plugins/preview',query);
      const p = response.package;
      const current = response.current;
      const action = rollback ? 'Roll back' : current ? 'Update' : 'Install';
      el('heading').textContent = t(action) + ' · ' + pluginTitle(p);
      content.replaceChildren();
      add(content, 'b', p.name + ' · ' + (current ? current + ' → ' : '') + p.version + ' · ' + p.kind);
      add(content, 'p', localized(p).description, 'hint');
      if (p.source) {
        add(content, 'strong', p.source.repo);
        if (!rollback) add(content, 'p', t('SHA-256 verified against GitHub'), 'badge ok');
        add(content, 'div', p.source.sha256, 'mono');
        if (p.source.repo.toLowerCase() !== 'crasher69/fairway-plugins')
          add(content,'p',t('External publisher. Verify the repository before continuing.'),'tr-warn');
      }
      if (rollback) add(content,'p',t('Restoring the local backup with current settings.'),'hint');
      const perms = p.permissions || [];
      if (perms.length) {
        add(content,'h3',t('Permissions'));
        const list = add(content,'ul');
        for (const key of perms) add(list,'li',key + ' · ' + permissionText(key,p));
      } else add(content,'p',t('The plugin asks for no permissions.'),'hint');
      if (current) add(content,'p',t('Settings are kept. If startup fails, the previous version is restored.'),'hint');
      const needsConfig = p.settings_schema?.required?.length;
      const enable = checkbox(t('Enable after installation'),current ? response.enabled : !needsConfig);
      if (needsConfig && !current) add(content,'p',t('Configure this plugin before enabling it.'),'hint');
      const grant = perms.length ? checkbox(t('I grant the permissions listed above'),false) : null;
      const update = () => {
        if (grant) grant.parentElement.hidden = !enable.checked;
        confirm.disabled = enable.checked && !!grant && !grant.checked;
      };
      enable.onchange = update;
      if (grant) grant.onchange = update;
      confirm.hidden = false;
      confirm.textContent = t(action);
      confirm.onclick = () => apply('POST','api/plugins/install',{
        token:response.token, enable:enable.checked, approve_permissions:enable.checked && !!grant?.checked,
      },t(rollback ? 'Plugin restored' : current ? 'Plugin updated' : 'Plugin installed'));
      lock(false);
      update();
    } catch (e) {
      content.replaceChildren();
      lock(false);
      fail(e);
    }
  }

  function remove(p) {
    show(t('Uninstall') + ' · ' + pluginTitle(p));
    add(content,'b',p.name + (p.version ? ' · ' + p.version : ''));
    add(content,'p',t('The plugin will stop. Its files, backup, permissions and settings will be deleted. Proxies will stay in the configuration.'));
    confirm.className = 'danger';
    confirm.textContent = t('Uninstall');
    confirm.hidden = false;
    confirm.onclick = () => apply('DELETE','api/plugins/' + encodeURIComponent(p.name),
      {current:p.version || ''},t('Plugin removed'));
  }

  review.oncancel = (e) => { if (busy) e.preventDefault(); };
  el('cancel').onclick = () => review.close();
  el('tabs').querySelectorAll('button').forEach((b) => {
    b.onclick = () => switchPanel(b.dataset.panelName);
  });
  el('refresh').onclick = () => load(true);
  el('form').onsubmit = (e) => {
    e.preventDefault();
    preview({url:el('url').value.trim()});
  };
  return { load, render, controls };
})();
