'use strict';
/* EspHole web UI. All device/DNS supplied text is rendered with textContent. */
(function () {
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));
  let token = sessionStorage.getItem('eh_token') || '';
  let page = '';
  let timer = null;
  let authInfo = {};

  /* ---- theme: dark unless the user switched to light in this browser ---- */
  function setTheme(t) {
    document.documentElement.dataset.theme = t;
    const label = 'Switch to ' + (t === 'light' ? 'dark' : 'light') + ' theme';
    $('#theme').title = label;
    $('#theme').setAttribute('aria-label', label);
  }
  let theme = 'dark';
  try { if (localStorage.getItem('eh_theme') === 'light') theme = 'light'; } catch (e) { /* storage blocked */ }
  setTheme(theme);
  $('#theme').addEventListener('click', () => {
    theme = theme === 'light' ? 'dark' : 'light';
    setTheme(theme);
    try { localStorage.setItem('eh_theme', theme); } catch (e) { /* lasts until reload */ }
  });

  function el(tag, props, ...kids) {
    const e = document.createElement(tag);
    if (props) for (const k in props) {
      if (k === 'class') e.className = props[k];
      else if (k === 'text') e.textContent = props[k];
      else if (k.startsWith('on')) e.addEventListener(k.slice(2), props[k]);
      else e.setAttribute(k, props[k]);
    }
    for (const k of kids) if (k != null) e.append(k instanceof Node ? k : String(k));
    return e;
  }

  function toast(msg, err) {
    const t = $('#toast');
    t.textContent = msg;
    t.className = 'toast' + (err ? ' err' : '');
    clearTimeout(toast.t);
    toast.t = setTimeout(() => t.classList.add('hidden'), err ? 6000 : 3000);
  }

  async function api(path, body, opt) {
    const o = { method: body === undefined ? 'GET' : 'POST', headers: {} };
    if (token) o.headers.Authorization = 'Bearer ' + token;
    if (body !== undefined) { o.headers['Content-Type'] = 'application/json'; o.body = JSON.stringify(body); }
    let r;
    try { r = await fetch(path, o); } catch (e) { throw new Error('device not reachable'); }
    let j = {};
    try { j = await r.json(); } catch (e) { /* empty */ }
    if (r.status === 401 && !(opt && opt.noRedirect)) {
      token = ''; sessionStorage.removeItem('eh_token');
      route();
      throw new Error(j.error || 'login required');
    }
    if (!r.ok || j.ok === false) throw new Error(j.error || ('HTTP ' + r.status));
    if (j.update && j.db) showAlert(j.update.alert, j.db);
    if (j.fw) showFw(j.fw);
    return j;
  }

  async function act(fn, okMsg) {
    try { const j = await fn(); toast((j && j.message) || okMsg || 'Done'); return j; }
    catch (e) { toast(e.message, true); return null; }
  }

  const fmt = n => (n == null ? '-' : Number(n).toLocaleString());
  function dur(s) {
    s = Math.max(0, Math.floor(s));
    const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
    if (d) return d + 'd ' + h + 'h';
    if (h) return h + 'h ' + m + 'm';
    if (m) return m + 'm ' + (s % 60) + 's';
    return s + 's';
  }
  function when(epoch, nowEpoch) {
    if (!epoch) return 'never';
    if (epoch < 1600000000) return 'at uptime ' + dur(epoch);
    const d = new Date(epoch * 1000);
    let s = d.toLocaleString([], { year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' });
    if (nowEpoch > 1600000000) {
      const diff = nowEpoch - epoch;
      s += diff >= 0 ? ' (' + dur(diff) + ' ago)' : ' (in ' + dur(-diff) + ')';
    }
    return s;
  }
  const kb = b => (b / 1024).toFixed(0) + ' KB';
  function kv(tbl, rows) {
    tbl.replaceChildren(...rows.filter(Boolean).map(([k, v]) => el('tr', null, el('td', { text: k }), el('td', { text: v }))));
  }
  function stEl(s, text) { return el('span', { class: 'st ' + s, text: text || s.replace('_', ' ') }); }
  /* header row; labels starting with '>' belong to right-aligned number columns */
  const thRow = (...h) => el('tr', null, ...h.map(x => x[0] === '>' ? el('th', { class: 'num', text: x.slice(1) }) : el('th', { text: x })));

  /* ---- message that waits for the admin ---- */
  let alertOn = false;
  function showAlert(a, db) {
    alertOn = a.kind !== 'none';
    const box = $('#alert'), key = a.kind + a.list + a.since + db.valid;
    box.classList.toggle('hidden', !alertOn);
    if (!alertOn || box.dataset.key === key) { if (!alertOn) box.dataset.key = ''; return; }
    box.dataset.key = key;
    const full = a.kind === 'full';
    box.replaceChildren(
      el('span', null, el('b', { text: full ? 'Blocklists are not being updated. ' : 'A blocklist was switched off. ' }),
        full ? 'They have grown and do not fit into the device any more' + (a.list ? ' (the limit was reached in ' + a.list + ')' : '') + ', since ' + when(a.since) + '. ' +
            (db.valid ? 'The previous database from ' + when(db.built_at) + ' stays in use. ' : 'Nothing is blocked by the lists. ') + 'Switch off the list you need least.'
          : a.list + ' did not fit into the device. The other lists work.'),
      el('div', null, el('a', { class: 'button', href: '#lists', text: 'Choose lists' }),
        full ? null : el('button', { class: 'secondary', text: 'OK', onclick: async () => { if (await act(() => api('/api/lists', { seen: true }))) route(); } })));
  }

  /* ---- firmware update ---- */
  let fw = null, fwNotes = '', fwNotesFor = '', fwTimer = null, fwHide = '';
  const fwBusy = () => !!fw && fw.state !== 'idle';
  /* f: "fw" of /api/status or /api/firmware */
  function showFw(f) {
    fw = f;
    if (f.available && f.available !== fwNotesFor) { fwNotesFor = f.available; loadFw(); } /* the notes are not in the status */
    const box = $('#fw-alert'), pct = f.total ? Math.floor(100 * f.bytes / f.total) : 0;
    const act1 = (text, fn, cls) => el('button', { class: cls || '', text, onclick: fn });
    const seen = act1('OK', async () => { if (await act(() => api('/api/firmware', { action: 'seen' }))) { fw.event = 'none'; showFw(fw); } }, 'secondary');
    let what = null, btn = [];
    if (f.state === 'downloading') what = ['Updating the firmware: ' + pct + '%. ', 'Blocking goes on. Do not switch the device off.'];
    else if (f.state === 'restarting') what = ['The device restarts with the new firmware. ', 'This page reloads by itself.'];
    else if (f.state === 'testing') what = ['The new firmware is being tested. ', 'If something does not work, the device goes back to the previous version by itself. Settings cannot be changed for about a minute.'];
    else if (f.event === 'rolled_back') {
      what = ['The update to version ' + f.event_version + ' did not work here. ', 'The previous version is back, nothing was lost.']; btn = [seen];
    } else if (f.event === 'updated') { what = ['The firmware was updated to version ' + f.event_version + '. ', '']; btn = [seen]; }
    else if (f.available && f.available !== fwHide) {
      what = [(f.prerelease ? 'Pre-release ' : 'Version ') + f.available + ' is available. ', f.usb ? 'It has to be installed over USB once, see the release notes on GitHub.' : fwNotes];
      btn = [f.usb ? null : act1('Update', fwInstall), el('a', { class: 'button secondary', href: '#settings', text: 'Details' }),
        act1('Later', () => { fwHide = f.available; showFw(fw); }, 'secondary')];
    }
    const key = JSON.stringify([what, btn.length]);
    box.classList.toggle('hidden', !what || !authInfo.auth);
    if (what && box.dataset.key !== key) box.replaceChildren(el('span', null, el('b', { text: what[0] }), what[1]), el('div', null, ...btn));
    box.dataset.key = what ? key : '';

    $('#fw-prog').classList.toggle('hidden', f.state !== 'downloading');
    $('#fw-prog').firstElementChild.style.width = pct + '%';
    $('#fw-state').textContent = f.state === 'downloading' ? kb(f.bytes) + ' of ' + kb(f.total) : fwBusy() ? f.state + '...' : f.result;
    $('#b-fw-check').disabled = $('#b-fw-install').disabled = fwBusy();
    $('#b-fw-install').classList.toggle('hidden', !f.available || f.usb);
    $('#b-fw-install').textContent = 'Update to ' + f.available + (f.prerelease ? ' (pre-release)' : '');
    $('#fw-notes').textContent = f.available ? fwNotes : '';
    $('#fw-notes').classList.toggle('hidden', !f.available || !fwNotes);
    if (fwBusy() && !fwTimer) fwTimer = setInterval(fwPoll, 2000);
    if (!fwBusy() && fwTimer) { clearInterval(fwTimer); fwTimer = null; }
  }
  async function loadFw() {
    let j;
    try { j = await api('/api/firmware'); } catch (e) { return; }
    fwNotes = j.notes;
    kv($('#t-fw'), [
      ['Installed', j.version],
      ['Last check', j.last_check ? when(j.last_check, Date.now() / 1000) : 'not since the last start'],
      j.supported ? null : ['Updates', 'install the current version over USB once, with the partition table'],
    ]);
    $('#fw-auto').checked = j.auto_check;
    $('#fw-pre').checked = j.allow_prerelease;
    showFw(j.fw);
  }
  /* while something is going on: also across the restart, which ends the session */
  async function fwPoll() {
    if (fw.state !== 'restarting') {
      if (!token) return;
      const before = fw.state;
      try { await api('/api/firmware').then(j => { if (before === 'checking' && !fwBusy()) toast(j.fw.result); }); } catch (e) { /* restarting already? */ }
      if (before === 'downloading' && fw.state === 'idle') toast(fw.result, true);
      if (before !== 'idle' && !fwBusy()) loadFw();
      return;
    }
    let a;
    try { a = await api('/api/auth', undefined, { noRedirect: true }); } catch (e) { return; }
    if (a.auth) return; /* the old firmware still answers */
    location.reload(); /* the page belongs to the firmware */
  }
  async function fwInstall() {
    if (!confirm('Install ' + (fw.prerelease ? 'the pre-release ' : 'version ') + fw.available + ' now? It takes a minute or two; at the end the device restarts and DNS is unavailable for ~10 s.')) return;
    if (await act(() => api('/api/firmware', { action: 'install', version: fw.available }))) loadFw();
  }
  $('#b-fw-install').addEventListener('click', fwInstall);
  $('#b-fw-check').addEventListener('click', async () => { fwHide = ''; if (await act(() => api('/api/firmware', { action: 'check' }))) loadFw(); });
  $('#fw-auto').addEventListener('change', async e => { if (!await act(() => api('/api/firmware', { auto_check: e.target.checked }))) loadFw(); });
  $('#fw-pre').addEventListener('change', async e => {
    if (await act(() => api('/api/firmware', { allow_prerelease: e.target.checked }))) {
      fwHide = '';
      try { await api('/api/firmware', { action: 'check' }); } catch (err) { /* offline: the daily check finds it */ }
    }
    loadFw();
  });

  /* ---- routing ---- */
  async function route() {
    clearInterval(timer); timer = null;
    let a;
    try { a = await api('/api/auth', undefined, { noRedirect: true }); } catch (e) { toast(e.message, true); return; }
    if (authInfo.version && a.version !== authInfo.version) return location.reload(); /* the firmware was updated, this page is old */
    authInfo = a;
    $('#foot').textContent = 'EspHole ' + (a.version || '');
    let want = (location.hash || '#dash').slice(1);
    if (a.setup || (!a.wifi_configured && !a.auth)) want = 'setup';
    else if (!a.auth) want = 'login';
    else if (want === 'login' || want === 'setup') { want = 'dash'; location.hash = '#dash'; }
    show(want);
  }

  function show(p) {
    if (!$('#p-' + p)) p = 'dash';
    if (page !== p) document.documentElement.scrollTop = 0; /* do not keep the scroll position of the previous page */
    page = p;
    $$('.page').forEach(s => s.classList.toggle('hidden', s.id !== 'p-' + p));
    $('#nav').classList.toggle('hidden', !authInfo.auth);
    $('#logout').classList.toggle('hidden', !authInfo.auth);
    $('#alert').classList.toggle('hidden', !alertOn || !authInfo.auth);
    if (!authInfo.auth) $('#fw-alert').classList.add('hidden');
    if (p === 'log' || p === 'rules') api('/api/status').catch(() => {}); /* the other pages ask for it anyway */
    if (p === 'login') $('#f-login').elements.password.focus();
    $$('#nav a').forEach(a => a.classList.toggle('active', a.dataset.page === p));
    const loaders = { dash: loadDash, log: loadLog, lists: loadLists, rules: loadRules, settings: loadSettings, setup: loadSetup };
    if (loaders[p]) loaders[p]();
    if (p === 'dash') timer = setInterval(loadDash, 5000);
    if (p === 'log') timer = setInterval(() => { if ($('#l-auto').checked) loadLog(); }, 4000);
    if (p === 'lists') timer = setInterval(pollUpdate, 2000);
  }

  window.addEventListener('hashchange', route);

  /* ---- login / setup ---- */
  $('#f-login').addEventListener('submit', async e => {
    e.preventDefault();
    const pw = e.target.password.value, btn = $('#f-login button');
    $('#login-err').textContent = '';
    btn.disabled = true; /* the password check takes a moment on the device */
    try {
      const j = await api('/api/login', { password: pw }, { noRedirect: true });
      token = j.token; sessionStorage.setItem('eh_token', token);
      e.target.reset();
      route();
    } catch (err) { $('#login-err').textContent = err.message; }
    btn.disabled = false;
  });
  $('#logout').addEventListener('click', async () => {
    try { await api('/api/logout', {}); } catch (e) { /* ignore */ }
    token = ''; sessionStorage.removeItem('eh_token'); route();
  });

  function loadSetup() {
    $('#setup-admin').classList.toggle('hidden', !authInfo.setup);
    $('#setup-intro').textContent = authInfo.setup
      ? 'Choose an admin password and connect EspHole to your Wi-Fi network.'
      : 'Connect EspHole to your Wi-Fi network.';
  }

  async function scan(listEl, form) {
    toast('Scanning...');
    try {
      const j = await api('/api/setup/scan');
      const dl = $('#ssids'); dl.replaceChildren();
      if (listEl) listEl.replaceChildren();
      const seen = new Set();
      j.networks.sort((a, b) => b.rssi - a.rssi).forEach(n => {
        if (seen.has(n.ssid)) return; seen.add(n.ssid);
        dl.append(el('option', { value: n.ssid }));
        if (listEl) listEl.append(el('li', { onclick: () => { form.ssid.value = n.ssid; form.pass.focus(); } },
          el('span', { text: n.ssid }), el('span', { class: 'muted small', text: n.rssi + ' dBm · ' + n.auth })));
      });
      toast(seen.size + ' networks found');
    } catch (e) { toast(e.message, true); }
  }
  $('#b-scan').addEventListener('click', () => scan($('#scan-list'), $('#f-setup')));
  $('#b-scan2').addEventListener('click', () => scan(null, $('#f-wifi')));

  $('#f-setup').addEventListener('submit', async e => {
    e.preventDefault();
    const f = e.target;
    const body = { ssid: f.ssid.value, pass: f.pass.value };
    if (authInfo.setup) body.admin_password = f.admin_password.value;
    const j = await act(() => api('/api/setup', body, { noRedirect: true }));
    if (j && body.admin_password) {
      try {
        const l = await api('/api/login', { password: body.admin_password }, { noRedirect: true });
        token = l.token; sessionStorage.setItem('eh_token', token);
      } catch (err) { /* login manually */ }
      setTimeout(route, 1500);
    }
  });

  /* ---- dashboard ---- */
  async function loadDash() {
    let s, h, t;
    try { [s, h, t] = await Promise.all([api('/api/status'), api('/api/history'), api('/api/top')]); }
    catch (e) { return; }
    const q = s.queries;
    $('#d-total').textContent = fmt(q.total);
    $('#d-blocked').textContent = fmt(q.blocked_all);
    $('#d-pct').textContent = q.total ? (100 * q.blocked_all / q.total).toFixed(1) + '%' : '0%';
    $('#d-domains').textContent = s.db.valid ? fmt(s.db.domains) : 'none';
    const b = s.blocking;
    $('#d-blocking').textContent = b.enabled ? 'enabled' : (b.pause_left ? 'paused, ' + dur(b.pause_left) + ' left' : 'disabled');
    $('#d-blocking').className = b.enabled ? 'ok' : 'warn';
    $('#b-block-on').classList.toggle('hidden', b.enabled);
    $('[data-pause="0"]').classList.toggle('hidden', !b.enabled && !b.pause_left);
    const w = $('#d-dbwarn');
    if (!s.db.valid) {
      w.textContent = 'No blocklist database yet: ' + (s.update.running ? 'downloading...' : (s.update.result || 'waiting for network and time sync'));
      w.classList.remove('hidden');
    } else w.classList.add('hidden');

    /* chart */
    const c = $('#chart'), n = h.total.length;
    const max = Math.max(1, ...h.total);
    $('#chart-max').textContent = fmt(max) + ' per ' + Math.round(h.slot_s / 60) + ' min';
    const slotNow = Math.floor(h.uptime / h.slot_s);
    /* bars are kept between refreshes so that hovering is not interrupted */
    if (c.children.length !== n) c.replaceChildren(...h.total.map(() => el('div', { class: 'bar' }, el('i', { class: 'b' }), el('i'))));
    h.total.forEach((v, i) => {
      const bl = h.blocked[i], bar = c.children[i], ago = (n - 1 - i) * h.slot_s;
      bar.dataset.info = (ago ? dur(ago) + ' ago' : 'now') + ': ' + fmt(v) + ' queries, ' + fmt(bl) + ' blocked';
      bar.firstElementChild.style.height = (100 * bl / max) + '%';
      bar.lastElementChild.style.height = (100 * (v - bl) / max) + '%';
      bar.classList.toggle('off', n - 1 - i > slotNow); /* before the last boot */
    });

    const topRows = (tbl, arr, fn) => tbl.replaceChildren(...(arr.length ? arr.map(fn) : [el('tr', null, el('td', { class: 'muted', text: 'no data yet' }))]));
    topRows($('#t-top-dom'), t.domains, d => el('tr', null, el('td', { class: 'dom', text: d.name }), el('td', { class: 'num', text: fmt(d.count) })));
    topRows($('#t-top-blk'), t.blocked, d => el('tr', null, el('td', { class: 'dom', text: d.name }), el('td', { class: 'num', text: fmt(d.count) })));
    topRows($('#t-top-cli'), t.clients, d => el('tr', null, el('td', { text: d.ip }), el('td', { class: 'num', text: fmt(d.count) }), el('td', { class: 'num muted', text: fmt(d.blocked) + ' blocked' })));

    const wi = s.wifi;
    kv($('#t-sys'), [
      ['Uptime', dur(s.uptime)],
      ['Time', s.time_synced ? new Date(s.time * 1000).toLocaleString() : 'not synchronised'],
      ['Wi-Fi', wi.connected ? wi.ssid + ' (' + wi.rssi + ' dBm, ch ' + wi.channel + ')' : 'disconnected'],
      ['IP address', wi.ip + (wi.static ? ' (static)' : '') + (wi.static_conflict ? ' CONFLICT' : '')],
      wi.ap ? ['Setup AP', wi.ap_ssid + ' (192.168.4.1)'] : null,
      ['Free memory', kb(s.heap.free) + ' (min ' + kb(s.heap.min) + ', block ' + kb(s.heap.largest) + ')'],
      ['Chip / firmware', s.chip + ' · ' + s.version],
      ['Last reset', s.reset_reason + ' (boot #' + s.boots + ')'],
    ]);
    const ca = s.cache;
    kv($('#t-dns'), [
      ['Forwarded', fmt(q.forwarded + q.allowed)],
      ['From cache', fmt(q.cached) + (ca.hits + ca.misses ? ' (' + (100 * ca.hits / (ca.hits + ca.misses)).toFixed(0) + '% hit rate)' : '')],
      ['Cache', ca.used + ' / ' + ca.capacity + ' entries'],
      ['Local answers', fmt(q.local)],
      ['Stale served', fmt(q.stale)],
      ['Servfail / refused', fmt(q.servfail) + ' / ' + fmt(q.refused)],
      ['Overload drops', fmt(q.overload)],
      ['TCP queries', fmt(q.tcp)],
      ['Rules', 'allow ' + s.rules.allow + ', deny ' + s.rules.deny],
    ]);
    $('#t-up').replaceChildren(thRow('Server', '>Sent', '>OK', '>Timeouts', '>RTT', ''),
      ...s.upstreams.map(u => el('tr', null, el('td', { text: u.ip + (u.port !== 53 ? ':' + u.port : '') }),
        el('td', { class: 'num', text: fmt(u.sent) }), el('td', { class: 'num', text: fmt(u.answered) }),
        el('td', { class: 'num', text: fmt(u.timeouts) }), el('td', { class: 'num', text: u.rtt + ' ms' }),
        el('td', { class: 'act' }, u.down ? stEl('servfail', 'down') : (u.answered ? stEl('up') : null)))));
  }

  $('#chart').addEventListener('pointerover', e => {
    const bar = e.target.closest('.bar');
    if (bar) $('#chart-info').textContent = bar.dataset.info;
  });
  $('#chart').addEventListener('pointerleave', () => { $('#chart-info').textContent = ''; });

  $('#b-block-on').addEventListener('click', async () => { await act(() => api('/api/blocking', { enabled: true })); loadDash(); });
  $$('[data-pause]').forEach(b => b.addEventListener('click', async () => {
    await act(() => api('/api/blocking', { enabled: false, pause: Number(b.dataset.pause) }));
    loadDash();
  }));

  /* ---- query log ---- */
  let logOlder = 0;
  function logQuery(before) {
    const p = new URLSearchParams({ n: 100 });
    if (before) p.set('before', before);
    const f = $('#l-filter').value; if (f) p.set('filter', f);
    const q = $('#l-q').value.trim(); if (q) p.set('q', q);
    return api('/api/log?' + p);
  }
  function logRow(e) {
    const blocked = e.status.startsWith('blocked');
    const btn = el('button', {
      class: 'mini secondary', text: blocked ? 'Allow' : 'Block',
      onclick: () => act(() => api('/api/rules', { list: blocked ? 'allow' : 'deny', op: 'add', domain: e.name })),
    });
    const t = e.t > 1600000000 ? new Date(e.t * 1000).toLocaleTimeString() : 'up ' + dur(e.t);
    return el('tr', null, el('td', { text: t }), el('td', { text: e.client }), el('td', { text: e.type }),
      el('td', { class: 'dom', text: e.name + (e.trunc ? '…' : '') }), el('td', { class: 'l-st' }, stEl(e.status)),
      el('td', { class: 'num', text: e.ms }), el('td', { class: 'act' }, e.trunc ? null : btn));
  }
  async function loadLog(more) {
    let j;
    try { j = await logQuery(more ? logOlder : 0); } catch (e) { return; }
    const tb = $('#t-log tbody');
    if (!more) tb.replaceChildren();
    j.entries.forEach(e => tb.append(logRow(e)));
    if (!tb.children.length) tb.append(el('tr', null, el('td', { class: 'muted none', colspan: 7, text: 'no matching queries' })));
    if (j.entries.length) logOlder = j.entries[j.entries.length - 1].seq;
    else if (!more) logOlder = 0;
    $('#l-more').classList.toggle('hidden', j.entries.length < 100);
    $('#l-state').textContent = j.enabled ? '' : 'query logging is disabled in Settings';
  }
  $('#l-refresh').addEventListener('click', () => loadLog());
  $('#l-filter').addEventListener('change', () => loadLog());
  $('#l-q').addEventListener('input', () => { clearTimeout(loadLog.d); loadLog.d = setTimeout(() => loadLog(), 400); });
  $('#l-more').addEventListener('click', () => { $('#l-auto').checked = false; loadLog(true); });

  /* ---- blocklists ---- */
  let maxSources = 4, fitKb = 0;
  /* s: a stored or new list; cat: its entry in the firmware's catalog, if any */
  function srcRow(s, cat) {
    const m = s.meta || {};
    const tr = el('tr', cat ? { class: 'cat' } : null);
    const on = el('input', { type: 'checkbox', 'aria-label': 'Enabled' + (cat ? ' ' + cat.name : ''), onchange: showFit }); on.checked = !!s.enabled;
    const name = el('input', { maxlength: 23, placeholder: 'Name', 'aria-label': 'Name' }); name.value = s.name || '';
    const url = el('input', { maxlength: 199, placeholder: 'https://...', 'aria-label': 'URL', oninput: showFit }); url.value = s.url || '';
    const fm = el('select', { 'aria-label': 'Format' }, ...['auto', 'hosts', 'domains', 'adblock'].map(v => el('option', { value: v, text: v })));
    fm.value = s.format || 'auto';
    const wc = el('input', { type: 'checkbox', 'aria-label': 'Wildcard' }); wc.checked = !!s.wildcard;
    let st = '';
    if (m.error) st = 'error: ' + m.error;
    else if (m.updated_at) st = fmt(m.valid) + ' domains' + (m.invalid ? ', ' + fmt(m.invalid) + ' invalid' : '') + ', ' + kb(m.bytes);
    else if (cat) st = '~' + fmt(cat.domains) + ' domains, ' + Math.ceil(100 * cat.kb / fitKb) + '% of the space';
    else st = 'not downloaded';
    const stTd = el('td', { class: 's-st small' + (m.error ? ' warn' : ' muted'), text: st });
    if (m.checked_at) stTd.title = 'checked ' + when(m.checked_at) + (m.sha256 ? '\nsha256 ' + m.sha256 : '');
    const del = el('button', { class: 'mini secondary', text: 'Remove', onclick: () => { tr.remove(); showFit(); } });
    url.title = url.value;
    /* the built-in lists need no options; shown only if somebody has set them */
    const opts = !cat || fm.value !== 'auto' || wc.checked;
    tr.append(el('td', null, on),
      el('td', { class: 's-name' }, cat ? el('b', { text: cat.name }) : name, cat ? el('div', { class: 'muted small', text: cat.about }) : null),
      el('td', { class: 's-url' }, cat ? el('a', { class: 'small', href: cat.url, target: '_blank', rel: 'noreferrer', text: cat.url }) : url),
      el('td', { class: 's-fmt' }, opts ? fm : null), el('td', { class: 's-wc' }, opts ? wc : null), stTd, el('td', { class: 'act' }, cat ? null : del));
    tr.get = () => ({ enabled: on.checked, name: name.value.trim(), url: url.value.trim(), format: fm.value, wildcard: wc.checked });
    tr.kb = () => (url.value.trim() === s.url && s.kb) || 0; /* 0 = unknown */
    return tr;
  }
  /* what would be stored: the user's own lists and the built-in ones that are on */
  const srcPicked = () => $$('#t-src tbody tr').filter(tr => { const s = tr.get(); return s.url && (s.enabled || !tr.matches('.cat')); });
  /* estimate only, the device decides when the lists are saved */
  function showFit() {
    const on = srcPicked().filter(tr => tr.get().enabled);
    const kbs = on.reduce((n, tr) => n + tr.kb(), 0), unknown = on.filter(tr => !tr.kb()).length;
    const pct = fitKb ? Math.round(100 * kbs / fitKb) : 0;
    const over = fitKb > 0 && kbs > fitKb;
    $('#src-fit').textContent = 'Selected: ' + on.length + (on.length === 1 ? ' list' : ' lists') + ', about ' + fmt(kbs) + ' of ' + fmt(fitKb) + ' KB (' + pct + '%)' +
      (unknown ? ', ' + unknown + ' of unknown size' : '') + (over ? '. Too much for this device: switch something off' : '');
    $('#src-fit').className = 'small ' + (over ? 'warn' : 'muted');
    $('#src-bar').classList.toggle('over', over);
    $('#src-bar').firstElementChild.style.width = Math.min(100, pct) + '%';
    return !over;
  }
  function showDb(db, now) {
    kv($('#t-db'), [
      ['Status', db.valid ? 'active' + (db.kind === 'runs' ? ' (unmerged, compaction pending)' : '') : 'no database'],
      db.valid ? ['Domains', fmt(db.domains) + (db.wildcards ? ' (' + fmt(db.wildcards) + ' wildcard)' : '')] : null,
      db.valid ? ['Flash used', kb(db.bytes) + ' of ' + kb(db.capacity) + ' (' + (100 * db.bytes / db.capacity).toFixed(0) + '%)'] : null,
      db.valid ? ['Built', when(db.built_at, now)] : null,
      db.valid ? ['Slot / generation', db.slot + ' / ' + db.generation + (db.fallback ? ' (previous database kept)' : '')] : null,
      ...(db.sources || []).map(s => ['  ' + s.name, fmt(s.valid) + ' valid, ' + fmt(s.invalid) + ' invalid']),
    ]);
  }
  function showUpdate(u, now) {
    const parts = [];
    if (u.running) {
      let p = (u.trial ? 'new lists, not saved yet: ' : '') + u.state;
      if (u.state === 'downloading') p += ' source ' + (u.source + 1) + ': ' + kb(u.bytes) + (u.total > 0 ? ' of ' + kb(u.total) : '') + ', ' + fmt(u.keys) + ' domains';
      parts.push(p);
    } else {
      if (u.result) parts.push('Last: ' + u.result);
      if (u.next_run) parts.push('next check ' + when(u.next_run, now));
    }
    $('#u-state').textContent = parts.join(' · ');
    const pr = $('#u-prog');
    pr.classList.toggle('hidden', !u.running);
    pr.firstElementChild.style.width = (u.running && u.total > 0 ? Math.min(100, 100 * u.bytes / u.total) : u.running ? 50 : 0) + '%';
    $('#b-update').disabled = $('#b-update-force').disabled = $('#b-src-save').disabled = u.running;
  }
  let wasRunning = false;
  async function loadLists() {
    let j;
    try { j = await api('/api/lists'); } catch (e) { return; }
    maxSources = j.max_sources;
    fitKb = j.db.fit_kb;
    /* stored lists keep their order (it is part of the database), then the rest of the catalog */
    $('#t-src tbody').replaceChildren(...j.sources.map(s => srcRow(s, j.catalog.find(c => c.url === s.url))),
      ...j.catalog.filter(c => !j.sources.some(s => s.url === c.url)).map(c => srcRow({ name: c.name, url: c.url, kb: c.kb }, c)));
    showFit();
    $('#s-upd-en').checked = j.update_enabled;
    $('#s-upd-int').value = j.update_interval_h;
    $('#s-upd-hour').value = String(j.update_hour);
    updHourState();
    const now = Date.now() / 1000;
    showDb(j.db, now); showUpdate(j.update, now);
    wasRunning = j.update.running;
  }
  async function pollUpdate() {
    let s;
    try { s = await api('/api/status'); } catch (e) { return; }
    showUpdate(s.update, s.time);
    if (wasRunning && !s.update.running) {
      if (s.update.trial) toast(s.update.result, s.update.result.startsWith('not saved'));
      loadLists();
    }
    wasRunning = s.update.running;
  }
  $('#s-upd-hour').append(el('option', { value: '-1', text: 'any time' }),
    ...Array.from({ length: 24 }, (_, h) => el('option', { value: String(h), text: String(h).padStart(2, '0') + ':00' })));
  /* the hour only applies to daily or rarer updates */
  function updHourState() { $('#s-upd-hour').disabled = Number($('#s-upd-int').value) < 24; }
  $('#s-upd-int').addEventListener('input', updHourState);
  $('#b-src-add').addEventListener('click', () => {
    const own = $$('#t-src tbody tr:not(.cat)').filter(tr => !tr.get().url).length;
    if (srcPicked().length + own >= maxSources) return toast('At most ' + maxSources + ' lists at a time: switch one off first', true);
    $('#t-src tbody').append(srcRow({ enabled: true, format: 'auto' }));
  });
  $('#b-src-save').addEventListener('click', async () => {
    const sources = srcPicked().map(tr => tr.get());
    if (sources.length > maxSources) return toast('At most ' + maxSources + ' lists at a time: switch one off first', true);
    if (!showFit()) return toast('Not saved: the selected lists do not fit into the database', true);
    const r = await act(() => api('/api/lists', { sources, update_enabled: $('#s-upd-en').checked, update_interval_h: Number($('#s-upd-int').value), update_hour: Number($('#s-upd-hour').value) }));
    if (!r) return;
    /* new lists are tried out first: keep the selection on screen meanwhile */
    await pollUpdate();
    if (!wasRunning) loadLists();
  });
  $('#b-update').addEventListener('click', async () => { await act(() => api('/api/update', { force: false })); wasRunning = true; pollUpdate(); });
  $('#b-update-force').addEventListener('click', async () => { await act(() => api('/api/update', { force: true })); wasRunning = true; pollUpdate(); });

  /* ---- rules ---- */
  async function loadRules() {
    let j;
    try { j = await api('/api/rules'); } catch (e) { return; }
    for (const l of ['allow', 'deny']) {
      const rows = j[l].map(d => el('tr', null, el('td', { class: 'dom', text: d }),
        el('td', { class: 'act' }, el('button', {
          class: 'mini secondary', text: 'Remove',
          onclick: async () => { if (await act(() => api('/api/rules', { list: l, op: 'remove', domain: d }))) loadRules(); },
        }))));
      $('#t-' + l).replaceChildren(...(rows.length ? rows : [el('tr', null, el('td', { class: 'muted', text: 'empty' }))]));
    }
  }
  $$('.add-rule').forEach(f => f.addEventListener('submit', async e => {
    e.preventDefault();
    if (await act(() => api('/api/rules', { list: f.dataset.list, op: 'add', domain: f.domain.value.trim() }))) { f.reset(); loadRules(); }
  }));
  $('#f-check').addEventListener('submit', async e => {
    e.preventDefault();
    try {
      const j = await api('/api/check?domain=' + encodeURIComponent(e.target.domain.value.trim()));
      $('#check-res').replaceChildren(stEl(j.blocked ? 'blocked' : 'up', j.blocked ? 'BLOCKED' : 'permitted'), ' ' + j.domain + ' - ' + j.reason);
    } catch (err) { toast(err.message, true); }
  });
  $('#b-bulk-load').addEventListener('click', async () => {
    try { const j = await api('/api/rules'); $('#bulk-text').value = j[$('#bulk-list').value].join('\n'); }
    catch (e) { toast(e.message, true); }
  });
  $('#b-bulk-save').addEventListener('click', async () => {
    const l = $('#bulk-list').value;
    if (!confirm('Replace the whole ' + l + ' list?')) return;
    if (await act(() => api('/api/rules', { list: l, op: 'set', text: $('#bulk-text').value }))) loadRules();
  });

  /* ---- settings ---- */
  /* address fields are shown only when they are used; hidden ones are still posted */
  function settingsState() {
    $('#s-block-ip').classList.toggle('hidden', $('#s-block-mode').value !== 'ip');
    $('#s-static-ip').classList.toggle('hidden', !$('#s-static').checked);
  }
  $('#s-block-mode').addEventListener('change', settingsState);
  $('#s-static').addEventListener('change', settingsState);

  /* Upstream servers: the well-known ones are built in and only switched on
   * or off, so they cannot be lost. `ups` holds the servers in use; its order
   * matters, the firmware asks the first one that works. */
  const UPS_MAX = 3; /* EH_DNS_MAX_UPSTREAMS */
  const UPS = [
    ['Cloudflare (DNSSEC)', '1.1.1.1', '1.0.0.1'],
    ['Google (ECS, DNSSEC)', '8.8.8.8', '8.8.4.4'],
    ['Quad9 (filtered, DNSSEC)', '9.9.9.9', '149.112.112.112'],
    ['Quad9 (unfiltered, DNSSEC)', '9.9.9.10', '149.112.112.10'],
    ['OpenDNS (ECS, DNSSEC)', '208.67.222.222', '208.67.220.220'],
  ];
  const upsName = ip => (UPS.find(p => p.includes(ip)) || [])[0];
  const upsCustom = $('#f-settings').elements.upstreams;
  let ups = [];
  function setUps(list) {
    ups = [...new Set(list.map(u => u.replace(/:53$/, '')))];
    $$('#ups-list input').forEach(i => {
      i.checked = ups.includes(i.value);
      i.disabled = i.checked ? ups.length === 1 : ups.length >= UPS_MAX;
    });
    upsCustom.value = ups.filter(u => !upsName(u)).join('\n');
    $('#ups-order').replaceChildren(...ups.map((u, n) => el('li', null,
      el('span', { class: 'mono', text: u }), el('span', { class: 'muted small', text: upsName(u) || 'Custom' }),
      n ? el('button', { class: 'secondary mini push', type: 'button', text: 'Make first',
        onclick: () => setUps([u, ...ups.filter(x => x !== u)]) }) : null)));
    const warn = !ups.length ? 'Select at least one server.'
      : ups.length === 1 ? 'No backup: if this server fails, new names cannot be resolved. Select a second one.'
        : ups.length > UPS_MAX ? 'Too many servers: at most ' + UPS_MAX + '.' : '';
    $('#ups-warn').textContent = warn;
    $('#ups-warn').classList.toggle('hidden', !warn);
  }
  function readCustomUps() {
    const own = upsCustom.value.split(/[\s,]+/).filter(Boolean);
    setUps([...ups.filter(u => upsName(u) || own.includes(u)), ...own]);
  }
  $('#ups-list').append(...UPS.map(([name, ...ips]) => el('div', { class: 'ups' }, el('span', { text: name }),
    el('div', null, ...ips.map(ip => el('label', { class: 'inline' },
      el('input', { type: 'checkbox', value: ip, 'aria-label': name + ' ' + ip,
        onchange: e => setUps(e.target.checked ? [...ups, ip] : ups.filter(u => u !== ip)) }),
      el('span', { class: 'mono', text: ip })))))));
  upsCustom.addEventListener('change', readCustomUps);

  async function loadSettings() {
    let s, st;
    try { [s, st] = await Promise.all([api('/api/settings'), api('/api/status')]); } catch (e) { return; }
    const f = $('#f-settings');
    for (const k in s) {
      const i = f.elements[k];
      if (!i) continue;
      if (i.type === 'checkbox') i.checked = !!s[k];
      else if (k === 'upstreams') setUps(s[k]);
      else i.value = s[k];
    }
    settingsState();
    $('#wifi-cur').textContent = st.wifi.connected ? 'Connected to ' + st.wifi.ssid + ' (' + st.wifi.rssi + ' dBm), MAC ' + st.wifi.mac : 'Not connected';
    loadFw();
    loadDiag();
  }
  $('#f-settings').addEventListener('submit', async e => {
    e.preventDefault();
    const f = e.target, o = {};
    readCustomUps();
    for (const i of f.elements) {
      if (!i.name) continue;
      if (i.type === 'checkbox') o[i.name] = i.checked;
      else if (i.type === 'number') o[i.name] = Number(i.value);
      else if (i.name === 'upstreams') o[i.name] = ups;
      else o[i.name] = i.value.trim();
    }
    if (await act(() => api('/api/settings', o))) loadSettings();
  });
  $('#f-wifi').addEventListener('submit', async e => {
    e.preventDefault();
    if (!confirm('Switch Wi-Fi network? The device may get a new IP address.')) return;
    act(() => api('/api/setup', { ssid: e.target.ssid.value, pass: e.target.pass.value }));
  });
  $('#f-pass').addEventListener('submit', async e => {
    e.preventDefault();
    if (await act(() => api('/api/password', { old: e.target.old.value, new: e.target.new.value }))) {
      token = ''; sessionStorage.removeItem('eh_token'); route();
    }
  });
  $('#b-export').addEventListener('click', async e => {
    e.preventDefault();
    try {
      const r = await fetch('/api/export', { headers: { Authorization: 'Bearer ' + token } });
      if (!r.ok) throw new Error('HTTP ' + r.status);
      const blob = await r.blob();
      const a = el('a', { href: URL.createObjectURL(blob), download: 'esphole-config.json' });
      document.body.append(a); a.click(); a.remove();
    } catch (err) { toast(err.message, true); }
  });
  $('#f-import').addEventListener('change', async e => {
    const file = e.target.files[0]; e.target.value = '';
    if (!file) return;
    let j;
    try { j = JSON.parse(await file.text()); } catch (err) { return toast('not a JSON file', true); }
    if (confirm('Import settings, blocklist sources and rules from ' + file.name + '?')) {
      if (await act(() => api('/api/import', j))) loadSettings();
    }
  });
  $('#b-flush').addEventListener('click', () => act(() => api('/api/cache/flush', {})));
  $('#b-logclear').addEventListener('click', () => confirm('Clear the query log and statistics?') && act(() => api('/api/log/clear', {})));
  $('#b-reboot').addEventListener('click', () => confirm('Restart EspHole? DNS is unavailable for ~10 s.') &&
    act(() => api('/api/reboot', {})).then(() => setTimeout(route, 12000)));
  $('#b-factory').addEventListener('click', () => {
    if (prompt('This erases Wi-Fi, password, settings, rules and blocklists. Type RESET to confirm.') !== 'RESET') return;
    act(() => api('/api/factory-reset', { confirm: 'RESET' }));
  });
  $('#b-core-erase').addEventListener('click', async () => { await act(() => api('/api/coredump/erase', {})); loadDiag(); });
  async function loadDiag() {
    let d;
    try { d = await api('/api/diag'); } catch (e) { return; }
    kv($('#t-diag'), [
      ['Flash', (d.flash_size / 1048576) + ' MB' + (d.psram ? ', PSRAM ' + kb(d.psram) : '')],
      ['TX power', d.tx_power + ' dBm'],
      ['Heap', kb(d.heap.free) + ' free, min ' + kb(d.heap.min) + ', largest ' + kb(d.heap.largest)],
      ['Reset reason', d.reset_reason],
      ['Crash dump', d.coredump.present ? 'task ' + (d.coredump.task || '?') + ' at ' + (d.coredump.pc || '?') : 'none'],
    ]);
    $('#b-core-erase').classList.toggle('hidden', !d.coredump.present);
    if (d.tasks) $('#t-tasks').replaceChildren(thRow('Task', '>Priority', '>Stack free (bytes)'),
      ...d.tasks.sort((a, b) => a.stack_free - b.stack_free).map(t => el('tr', null, el('td', { text: t.name }),
        el('td', { class: 'num', text: t.prio }), el('td', { class: 'num', text: t.stack_free }))));
  }

  route();
})();
