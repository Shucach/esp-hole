// ui.test.mjs - the real web/index.html + web/app.js in jsdom against the
// mock device: first-run setup, login + lockout, every page, XSS safety,
// request bodies sent to the API, 401 handling, and the API contract.
//   cd web && npm test
import { test, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import path from 'node:path';
import { JSDOM, VirtualConsole } from 'jsdom';
import { CATALOG, OFFERED, createMock, mockFetch } from './mock_device.mjs';

const open = [];
const here = path.dirname(fileURLToPath(import.meta.url));
const html = readFileSync(path.join(here, '..', 'index.html'), 'utf8');
const appjs = readFileSync(path.join(here, '..', 'app.js'), 'utf8');
const contract = JSON.parse(readFileSync(path.join(here, 'api_contract.json'), 'utf8'));

/* ---- helpers ---------------------------------------------------------------- */

function boot(mockOpts = {}, hash = '', stored = {}) {
  const mock = createMock(mockOpts);
  if (mockOpts.before) mockOpts.before(mock.state); /* what happened before the page was opened */
  const vc = new VirtualConsole();
  const dom = new JSDOM(html.replace(/<script[^>]*><\/script>/g, ''), {
    url: 'http://esphole.lan/' + hash, runScripts: 'outside-only', pretendToBeVisual: true, virtualConsole: vc,
  });
  const w = dom.window;
  /* jsdom cannot reload a page, it only complains */
  vc.on('jsdomError', e => { if (/navigation/.test(e.message)) w.__reloaded = true; else console.error(e); });
  w.fetch = mockFetch(mock);
  for (const k in stored) w.localStorage.setItem(k, stored[k]);
  w.confirm = () => true;
  w.prompt = () => 'RESET';
  w.URL.createObjectURL = () => 'blob:mock';
  const aclick = w.HTMLAnchorElement.prototype.click;
  w.HTMLAnchorElement.prototype.click = function () {
    if (this.download) w.__downloaded = this.download; else aclick.call(this);
  };
  /* browsers expose form controls as form.<name>; jsdom does not */
  for (const f of w.document.forms) {
    for (const i of f.elements) {
      if (i.name && !(i.name in f)) Object.defineProperty(f, i.name, { get: () => f.elements.namedItem(i.name) });
    }
  }
  open.push(w);
  w.eval(appjs);
  return { dom, w, d: w.document, mock, $: s => w.document.querySelector(s), $$: s => [...w.document.querySelectorAll(s)] };
}

async function until(fn, what, ms = 2000) {
  const t0 = Date.now();
  for (;;) {
    let v;
    try { v = fn(); } catch { v = false; }
    if (v) return v;
    if (Date.now() - t0 > ms) throw new Error('timeout waiting for ' + what);
    await new Promise(r => setTimeout(r, 10));
  }
}

const visible = (ui, id) => !ui.$('#' + id).classList.contains('hidden');
const submit = (ui, form) => form.dispatchEvent(new ui.w.Event('submit', { cancelable: true, bubbles: true }));
const lastReq = (ui, method, p) => [...ui.mock.state.requests].reverse().find(r => r.method === method && r.path === p);
const close = () => {};
afterEach(async () => {
  await new Promise(r => setTimeout(r, 100)); /* let in-flight requests settle */
  while (open.length) open.pop().close();
});

async function login(ui, pw = 'adminpass') {
  await until(() => visible(ui, 'p-login'), 'login page');
  ui.$('#f-login').password.value = pw;
  submit(ui, ui.$('#f-login'));
}

function hasPath(obj, p) {
  const [head, ...rest] = p.split('.');
  if (head.endsWith('[]')) {
    const arr = obj[head.slice(0, -2)];
    if (!Array.isArray(arr)) return false;
    return rest.length === 0 || arr.every(e => hasPath(e, rest.join('.')));
  }
  if (!(head in obj)) return false;
  return rest.length === 0 || (obj[head] !== null && typeof obj[head] === 'object' && hasPath(obj[head], rest.join('.')));
}

/* ---- tests -------------------------------------------------------------------- */

test('mock device satisfies the API contract', () => {
  const mock = createMock();
  const tok = mock.handle('POST', '/api/login', {}, JSON.stringify({ password: 'adminpass' })).body.token;
  const h = { authorization: 'Bearer ' + tok };
  for (const [ep, keys] of Object.entries(contract)) {
    if (ep.startsWith('_')) continue;
    const [method, p] = ep.split(' ');
    const url = p === '/api/check' ? p + '?domain=ads.example.com' : p;
    const body = method === 'POST' ? JSON.stringify(p === '/api/login' ? { password: 'adminpass' } : {}) : '';
    const r = mock.handle(method, url, h, body);
    assert.equal(r.status, 200, ep);
    for (const k of keys) assert.ok(hasPath(r.body, k), `${ep}: missing ${k}`);
  }
});

test('first run: setup page, admin password, Wi-Fi, automatic login', async () => {
  const ui = boot({ fresh: true });
  await until(() => visible(ui, 'p-setup'), 'setup page');
  assert.ok(visible(ui, 'setup-admin'));
  assert.ok(ui.$('#nav').classList.contains('hidden'));
  /* Wi-Fi scan: duplicates merged, hostile SSID shown as text */
  ui.$('#b-scan').click();
  await until(() => ui.$$('#scan-list li').length === 2, 'scan list');
  assert.equal(ui.$$('#ssids option').length, 2);
  assert.equal(ui.$('#scan-list b'), null);
  ui.$$('#scan-list li')[0].click();
  const f = ui.$('#f-setup');
  assert.equal(f.ssid.value, 'HomeNet');
  /* short password rejected by the device */
  f.admin_password.value = 'short';
  f.pass.value = 'wifipass1';
  submit(ui, f);
  await until(() => ui.$('#toast').className.includes('err'), 'error toast');
  assert.match(ui.$('#toast').textContent, /admin password/);
  f.admin_password.value = 'adminpass2';
  submit(ui, f);
  await until(() => lastReq(ui, 'POST', '/api/login'), 'auto login');
  assert.deepEqual(lastReq(ui, 'POST', '/api/setup').body, { ssid: 'HomeNet', pass: 'wifipass1', admin_password: 'adminpass2' });
  assert.equal(ui.mock.state.adminPassword, 'adminpass2');
  await until(() => ui.w.sessionStorage.getItem('eh_token'), 'token stored');
  await until(() => visible(ui, 'p-dash'), 'dashboard after setup', 4000);
  close(ui);
});

test('login: wrong password, lockout after 5 failures, then success', async () => {
  const ui = boot();
  await until(() => visible(ui, 'p-login'), 'login page');
  for (let i = 0; i < 5; i++) {
    await login(ui, 'wrong');
    await until(() => ui.mock.state.fails === i + 1, 'failure ' + (i + 1));
  }
  await login(ui, 'adminpass');
  await until(() => /too many attempts/.test(ui.$('#login-err').textContent), 'lockout message');
  assert.equal(ui.$('#f-login button').disabled, false, 'button usable again after an error');
  assert.ok(visible(ui, 'p-login'));
  ui.mock.state.lockUntil = 0;
  await login(ui, 'adminpass');
  await until(() => visible(ui, 'p-dash'), 'dashboard');
  assert.ok(!ui.$('#nav').classList.contains('hidden'));
  assert.ok(visible(ui, 'logout'));
  assert.equal(ui.$('#login-err').textContent, '', 'error cleared');
  assert.equal(ui.$('#f-login').password.value, '', 'password field cleared');
  close(ui);
});

test('theme: dark by default, switch is remembered, works before login', async () => {
  const ui = boot();
  await until(() => visible(ui, 'p-login'), 'login page');
  assert.ok(!visible(ui, 'logout'), 'no log out button before login');
  assert.match(ui.$('#foot').textContent, /EspHole/);
  const root = ui.d.documentElement, btn = ui.$('#theme');
  assert.equal(root.dataset.theme, 'dark');
  assert.equal(btn.getAttribute('aria-label'), 'Switch to light theme');
  btn.click();
  assert.equal(root.dataset.theme, 'light');
  assert.equal(btn.getAttribute('aria-label'), 'Switch to dark theme');
  assert.equal(ui.w.localStorage.getItem('eh_theme'), 'light');
  /* a page load in a browser that stored "light" / a damaged value */
  const light = boot({}, '', { eh_theme: 'light' });
  assert.equal(light.d.documentElement.dataset.theme, 'light');
  light.$('#theme').click();
  assert.equal(light.w.localStorage.getItem('eh_theme'), 'dark');
  assert.equal(boot({}, '', { eh_theme: 'xyz' }).d.documentElement.dataset.theme, 'dark');
});

test('logo: header, login page and favicon show the same drawing', () => {
  const ui = boot();
  const rings = root => [...root.querySelectorAll('circle')].map(c => ['cx', 'cy', 'r', 'fill'].map(a => c.getAttribute(a)).join());
  const logo = rings(ui.$('.brand #logo'));
  assert.equal(logo.length, 4);
  assert.equal(ui.$('#p-login .logo use').getAttribute('href'), '#logo');
  const src = decodeURIComponent(ui.$('link[rel=icon]').getAttribute('href').replace('data:image/svg+xml,', ''));
  assert.deepEqual(rings(new ui.w.DOMParser().parseFromString(src, 'image/svg+xml')), logo);
});

test('accent colours are readable in both themes', () => {
  const css = readFileSync(path.join(here, '..', 'style.css'), 'utf8');
  const vars = sel => Object.fromEntries([...css.slice(css.indexOf(sel + '{')).split('}')[0].matchAll(/--([\w-]+):(#[0-9a-f]+)/g)].map(m => [m[1], m[2]]));
  const lum = h => (h.length === 4 ? h.slice(1).replace(/./g, '$&$&') : h.slice(1)).match(/../g)
    .map(x => parseInt(x, 16) / 255).map(x => (x <= 0.04045 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4))
    .reduce((s, x, i) => s + x * [0.2126, 0.7152, 0.0722][i], 0);
  const ratio = (a, b) => { const [x, y] = [lum(a), lum(b)].sort((p, q) => q - p); return (x + 0.05) / (y + 0.05); };
  for (const sel of [':root', ':root[data-theme=light]']) {
    const v = vars(sel);
    for (const [fg, bg, min] of [['on-solid', 'solid', 4.5], ['accent', 'card', 4.5], ['accent', 'chip', 4.5], ['accent', 'accent-bg', 4.5], ['c-ok', 'card', 3], ['c-blk', 'card', 3]]) {
      assert.ok(v[fg] && v[bg], `${sel}: --${fg} / --${bg} defined`);
      assert.ok(ratio(v[fg], v[bg]) >= min, `${sel}: ${fg} on ${bg} = ${ratio(v[fg], v[bg]).toFixed(2)}`);
    }
  }
});

test('dashboard: numbers, chart, tables; no HTML injection', async () => {
  const ui = boot();
  await login(ui);
  await until(() => ui.$('#d-total').textContent === '1,234', 'totals');
  assert.equal(ui.$('#d-blocked').textContent, (30 + 40 + 50).toString());
  assert.equal(ui.$('#d-pct').textContent, (100 * 120 / 1234).toFixed(1) + '%');
  assert.equal(ui.$('#d-domains').textContent, '91,974');
  assert.equal(ui.$('#d-blocking').textContent, 'enabled');
  assert.ok(ui.$('#d-dbwarn').classList.contains('hidden'));
  assert.equal(ui.$$('#chart .bar').length, 144);
  const topText = ui.$('#t-top-dom').textContent;
  assert.ok(topText.includes('<script>x</script>'));
  assert.equal(ui.$('#t-top-dom script'), null);
  assert.match(ui.$('#t-sys').textContent, /HomeNet <5G>/);
  assert.match(ui.$('#t-sys').textContent, /1h 2m/); /* uptime 3725 s */
  assert.match(ui.$('#t-up').textContent, /9\.9\.9\.9:5353/);
  assert.equal(ui.$$('#t-up .st.servfail').length, 1);
  assert.match(ui.$('#t-dns').textContent, /30% hit rate/);
  assert.equal(ui.$('#t-up .st.servfail').textContent, 'down');
  assert.equal(ui.$$('#t-up .st.up').length, 1);
  /* chart: scale label, slots before the last boot dimmed, value of the hovered bar */
  assert.equal(ui.$('#chart-max').textContent, '49 per 10 min');
  const bars = ui.$$('#chart .bar');
  assert.equal(bars.filter(b => !b.classList.contains('off')).length, 7); /* uptime 3725 s = slots 0..6 */
  assert.equal(bars[140].lastElementChild.style.height, (100 * 20 / 49) + '%');
  bars[140].lastElementChild.dispatchEvent(new ui.w.Event('pointerover', { bubbles: true }));
  assert.equal(ui.$('#chart-info').textContent, '30m 0s ago: 30 queries, 10 blocked');
  ui.$('#chart').dispatchEvent(new ui.w.Event('pointerleave'));
  assert.equal(ui.$('#chart-info').textContent, '');
  /* only the useful blocking buttons are offered */
  const shown = s => !ui.$(s).classList.contains('hidden');
  assert.ok(!shown('#b-block-on') && shown('[data-pause="0"]'));
  /* pause blocking for 5 minutes */
  ui.$('[data-pause="300"]').click();
  await until(() => lastReq(ui, 'POST', '/api/blocking'), 'blocking request');
  assert.deepEqual(lastReq(ui, 'POST', '/api/blocking').body, { enabled: false, pause: 300 });
  await until(() => /paused/.test(ui.$('#d-blocking').textContent), 'paused state');
  assert.ok(shown('#b-block-on') && shown('[data-pause="0"]'));
  assert.equal(ui.$$('#chart .bar')[140], bars[140], 'bars survive a refresh');
  ui.$('[data-pause="0"]').click();
  await until(() => ui.$('#d-blocking').textContent === 'disabled', 'disabled');
  assert.ok(shown('#b-block-on') && !shown('[data-pause="0"]'));
  ui.$('#b-block-on').click();
  await until(() => ui.$('#d-blocking').textContent === 'enabled', 'enabled again');
  close(ui);
});

test('query log: rows, hostile names as text, paging, filter, allow/block buttons', async () => {
  const ui = boot({}, '#log');
  await login(ui);
  await until(() => visible(ui, 'p-log') && ui.$$('#t-log tbody tr').length === 100, 'first page');
  assert.ok(!ui.$('#l-more').classList.contains('hidden'));
  const tbody = ui.$('#t-log tbody');
  assert.ok(tbody.textContent.includes('<img src=x onerror='));
  assert.equal(tbody.querySelector('img'), null);
  assert.equal(ui.w.__xss, undefined);
  ui.$('#l-more').click();
  await until(() => ui.$$('#t-log tbody tr').length === 130, 'second page');
  assert.ok(ui.$('#l-more').classList.contains('hidden'));
  assert.equal(ui.$('#l-auto').checked, false);
  assert.equal(new URLSearchParams(lastReq(ui, 'GET', '/api/log').query).get('before'), '31');
  /* filter */
  ui.$('#l-filter').value = 'blocked';
  ui.$('#l-filter').dispatchEvent(new ui.w.Event('change'));
  await until(() => ui.$$('#t-log tbody tr').length === 44, 'blocked rows');
  assert.ok(ui.$$('#t-log tbody tr').every(tr => tr.textContent.includes('blocked')));
  /* Allow button on a blocked row whitelists the name */
  const row = ui.$$('#t-log tbody tr')[0];
  const name = row.querySelector('.dom').textContent;
  row.querySelector('button').click();
  await until(() => lastReq(ui, 'POST', '/api/rules'), 'rules request');
  assert.deepEqual(lastReq(ui, 'POST', '/api/rules').body, { list: 'allow', op: 'add', domain: name });
  /* search box (debounced) */
  ui.$('#l-q').value = 'host12';
  ui.$('#l-q').dispatchEvent(new ui.w.Event('input'));
  await until(() => new URLSearchParams(lastReq(ui, 'GET', '/api/log').query).get('q') === 'host12', 'search request', 3000);
  /* no match: a message instead of an empty table; scroll position is reset on page change */
  ui.$('#l-q').value = 'nothing-like-this';
  ui.$('#l-q').dispatchEvent(new ui.w.Event('input'));
  await until(() => /no matching queries/.test(tbody.textContent), 'empty state', 3000);
  assert.ok(ui.$('#l-more').classList.contains('hidden'));
  ui.d.documentElement.scrollTop = 500;
  ui.w.location.hash = '#rules';
  await until(() => visible(ui, 'p-rules'), 'rules page');
  assert.equal(ui.d.documentElement.scrollTop, 0);
  close(ui);
});

test('rules page: list, add, remove, check domain, bulk replace', async () => {
  const ui = boot({}, '#rules');
  await login(ui);
  await until(() => ui.$('#t-deny').textContent.includes('*.tracker.example'), 'rules');
  const addDeny = ui.$('.add-rule[data-list="deny"]');
  addDeny.domain.value = '  bad.example.org ';
  submit(ui, addDeny);
  await until(() => ui.$('#t-deny').textContent.includes('bad.example.org'), 'added rule');
  assert.deepEqual(lastReq(ui, 'POST', '/api/rules').body, { list: 'deny', op: 'add', domain: 'bad.example.org' });
  addDeny.domain.value = 'not valid';
  submit(ui, addDeny);
  await until(() => /invalid domain/.test(ui.$('#toast').textContent), 'invalid rule error');
  /* remove from the allow list */
  ui.$('#t-allow button').click();
  await until(() => ui.$('#t-allow').textContent.includes('empty'), 'removed');
  /* check */
  const chk = ui.$('#f-check');
  chk.domain.value = 'ads.example.com';
  submit(ui, chk);
  await until(() => ui.$('#check-res').textContent.includes('BLOCKED'), 'check result');
  assert.ok(ui.$('#check-res .st.blocked'));
  assert.equal(lastReq(ui, 'GET', '/api/check').query, '?domain=ads.example.com');
  /* bulk */
  ui.$('#bulk-list').value = 'deny';
  ui.$('#b-bulk-load').click();
  await until(() => ui.$('#bulk-text').value.includes('*.tracker.example'), 'bulk load');
  ui.$('#bulk-text').value = 'a.example.com\n*.b.example.com\nbad entry';
  ui.$('#b-bulk-save').click();
  await until(() => /2 rules saved, 1 rejected/.test(ui.$('#toast').textContent), 'bulk save');
  assert.deepEqual(ui.mock.state.rules.deny, ['a.example.com', '*.b.example.com']);
  close(ui);
});

test('settings page: fields loaded, typed JSON posted, errors shown', async () => {
  const ui = boot({}, '#settings');
  await login(ui);
  const f = ui.$('#f-settings');
  await until(() => f.hostname.value === 'esphole', 'settings loaded');
  assert.equal(f.upstreams.value, '', 'built-in servers are checkboxes, not text');
  assert.equal(f.upstream_timeout_ms.max, '4000', 'same limit as settings_validate');
  assert.equal(f.cache_enabled.checked, true);
  assert.equal(f.block_mode.value, 'null');
  await until(() => ui.$('#t-diag').textContent.includes('4 MB'), 'diag');
  assert.match(ui.$('#wifi-cur').textContent, /HomeNet <5G>/);
  /* address fields appear only when they are used */
  const hidden = s => ui.$(s).classList.contains('hidden');
  const change = i => i.dispatchEvent(new ui.w.Event('change'));
  assert.ok(hidden('#s-block-ip') && hidden('#s-static-ip'));
  f.block_mode.value = 'ip'; change(f.block_mode);
  f.static_ip.checked = true; change(f.static_ip);
  assert.ok(!hidden('#s-block-ip') && !hidden('#s-static-ip'));
  f.block_mode.value = 'null'; change(f.block_mode);
  f.static_ip.checked = false; change(f.static_ip);
  assert.ok(hidden('#s-block-ip') && hidden('#s-static-ip'));
  f.hostname.value = ' dns-2 ';
  f.upstreams.value = '8.8.8.8:5353\n\n';
  f.cache_enabled.checked = false;
  f.block_ttl.value = '30';
  submit(ui, f);
  await until(() => lastReq(ui, 'POST', '/api/settings'), 'settings post');
  const b = lastReq(ui, 'POST', '/api/settings').body;
  assert.equal(b.hostname, 'dns-2');
  assert.deepEqual(b.upstreams, ['1.1.1.1', '9.9.9.9', '8.8.8.8:5353']);
  assert.equal(b.cache_enabled, false);
  assert.equal(b.block_ttl, 30);
  assert.equal(typeof b.tx_power, 'number');
  assert.equal(typeof b.upstream_timeout_ms, 'number');
  assert.equal(typeof b.static_ip, 'boolean');
  for (const k of contract['GET /api/settings']) assert.ok(k in b, 'form posts ' + k);
  await until(() => ui.mock.state.settings.hostname === 'dns-2', 'saved');
  /* server-side validation error is shown */
  f.hostname.value = 'Bad_Name';
  submit(ui, f);
  await until(() => /hostname/.test(ui.$('#toast').textContent) && ui.$('#toast').className.includes('err'), 'error');
  /* password change logs out */
  const pf = ui.$('#f-pass');
  pf.old.value = 'adminpass';
  pf.new.value = 'newpassword';
  submit(ui, pf);
  await until(() => visible(ui, 'p-login'), 'login after password change');
  assert.equal(ui.w.sessionStorage.getItem('eh_token'), null);
  close(ui);
});

test('upstream servers: built-in checkboxes, order, limits, custom servers', async () => {
  const ui = boot({}, '#settings');
  await login(ui);
  const f = ui.$('#f-settings');
  await until(() => f.hostname.value === 'esphole', 'settings loaded');
  const box = ip => ui.$(`#ups-list input[value="${ip}"]`);
  const checked = () => ui.$$('#ups-list input').filter(i => i.checked).map(i => i.value);
  const order = () => ui.$$('#ups-order li .mono').map(s => s.textContent);
  const warn = () => (ui.$('#ups-warn').classList.contains('hidden') ? '' : ui.$('#ups-warn').textContent);
  const custom = v => { f.upstreams.value = v; f.upstreams.dispatchEvent(new ui.w.Event('change')); };
  const save = async () => {
    const n = ui.mock.state.requests.length;
    submit(ui, f);
    await until(() => ui.mock.state.requests.slice(n).some(r => r.method === 'POST' && r.path === '/api/settings'), 'post');
    return lastReq(ui, 'POST', '/api/settings').body.upstreams;
  };
  assert.equal(ui.$$('#ups-list input').length, 10);
  assert.deepEqual(checked(), ['1.1.1.1', '9.9.9.9']);
  assert.deepEqual(order(), ['1.1.1.1', '9.9.9.9']);
  assert.equal(warn(), '');
  /* the last server cannot be switched off, one server has no backup */
  box('1.1.1.1').click();
  assert.deepEqual(order(), ['9.9.9.9']);
  assert.ok(box('9.9.9.9').disabled);
  box('9.9.9.9').click();
  assert.deepEqual(checked(), ['9.9.9.9']);
  assert.match(warn(), /No backup/);
  /* three servers: the rest is locked, the selected ones can be switched off */
  box('8.8.8.8').click();
  box('1.1.1.1').click();
  assert.equal(warn(), '');
  assert.ok(box('8.8.4.4').disabled);
  assert.ok(!box('8.8.8.8').disabled);
  /* the order is the priority and is what gets saved */
  ui.$$('#ups-order button')[1].click();
  assert.deepEqual(order(), ['1.1.1.1', '9.9.9.9', '8.8.8.8']);
  assert.deepEqual(await save(), ['1.1.1.1', '9.9.9.9', '8.8.8.8']);
  await until(() => ui.mock.state.settings.upstreams.length === 3, 'saved');
  await new Promise(r => setTimeout(r, 50)); /* the page reloads the settings after saving */
  /* custom servers: kept as text, a built-in address becomes a checkbox, duplicates and :53 dropped */
  box('8.8.8.8').click();
  box('9.9.9.9').click();
  custom('192.168.1.10:5335, 1.0.0.1:53\n1.1.1.1');
  assert.deepEqual(order(), ['1.1.1.1', '192.168.1.10:5335', '1.0.0.1']);
  assert.equal(f.upstreams.value, '192.168.1.10:5335');
  assert.ok(box('1.0.0.1').checked);
  ui.$$('#ups-order button')[0].click();
  assert.deepEqual(order(), ['192.168.1.10:5335', '1.1.1.1', '1.0.0.1']);
  /* text typed without leaving the field is saved too; too many are reported */
  f.upstreams.value = '192.168.1.10:5335\n192.168.1.11';
  assert.equal((await save()).length, 4);
  assert.match(warn(), /at most 3/);
  custom('<b>x</b>');
  assert.equal(ui.$('#ups-order b'), null);
  /* a stored custom-only setup is shown as such; emptying it warns */
  box('1.1.1.1').click();
  box('1.0.0.1').click();
  custom('10.0.0.2');
  assert.deepEqual(checked(), []);
  custom('');
  assert.match(warn(), /at least one/);
  assert.ok(ui.$$('#ups-list input').every(i => !i.disabled));
  close(ui);
});

const rowOf = (ui, text) => ui.$$('#t-src tbody tr').find(tr => tr.textContent.includes(text));
const tick = (ui, box, on) => { box.checked = on; box.dispatchEvent(new ui.w.Event('change', { bubbles: true })); };
const onBox = row => row.querySelector('input[type=checkbox]');

test('catalog: names fit the settings, https only, defaults leave room', () => {
  assert.equal(CATALOG.length, 14, 'the parser of the mock found every entry');
  assert.equal(new Set(CATALOG.map(c => c.url)).size, CATALOG.length);
  for (const c of CATALOG) {
    assert.ok(c.about && c.name.length <= 23 && c.url.length <= 199 && c.url.startsWith('https://'), c.name);
  }
  assert.deepEqual(CATALOG.filter(c => c.on).map(c => c.name), ['StevenBlack', 'EasyPrivacy', 'HaGeZi Fake']);
});

test('lists page: catalog, own list, update now', async () => {
  const ui = boot({}, '#lists');
  await login(ui);
  await until(() => ui.$$('#t-src tbody tr').length === OFFERED.length, 'stored list + the rest of the catalog');
  assert.match(ui.$('#t-db').textContent, /91,974/);
  assert.match(ui.$('#t-db').textContent, /previous database kept/);
  assert.match(ui.$('#u-state').textContent, /next check/);
  /* stored first, then what is not in use, each with a description and no Remove button */
  const first = ui.$$('#t-src tbody tr')[0];
  assert.match(first.textContent, /StevenBlack.*Ads, trackers, malware sites/);
  assert.equal(onBox(first).checked, true);
  assert.equal(ui.$$('#t-src tbody input[aria-label^=Enabled]:checked').length, 1);
  assert.equal(ui.$$('#t-src tbody button').length, 0);
  assert.match(ui.$('#src-fit').textContent, /1 list, about 614 of 1,241 KB \(49%\)/);
  assert.match(rowOf(ui, 'EasyPrivacy').textContent, /~43,665 domains, 30% of the space/);
  assert.equal(ui.$$('#t-src tbody select').length, 0, 'no options for the built-in lists');
  /* what can never fit into this device is not offered */
  assert.ok(OFFERED.length < CATALOG.length);
  assert.equal(rowOf(ui, 'HaGeZi TIF medium'), undefined);

  ui.$('#b-src-add').click();
  ui.$('#b-src-add').click();
  assert.equal(ui.$$('#t-src tbody tr').length, OFFERED.length + 2);
  const row = ui.$$('#t-src tbody tr')[OFFERED.length];
  const inputs = row.querySelectorAll('input');
  inputs[1].value = 'Extra';
  inputs[2].value = 'https://lists.example/ads.txt';
  inputs[2].dispatchEvent(new ui.w.Event('input'));
  row.querySelector('select').value = 'adblock';
  assert.match(ui.$('#src-fit').textContent, /2 lists.*1 of unknown size/);
  /* nightly update hour: shown from the device, only for daily or rarer runs */
  const hour = ui.$('#s-upd-hour');
  assert.equal(hour.options.length, 25);
  assert.equal(hour.value, '3');
  assert.equal(hour.selectedOptions[0].textContent, '03:00');
  assert.equal(hour.disabled, false);
  hour.value = '4';
  const int = ui.$('#s-upd-int');
  int.value = '12';
  int.dispatchEvent(new int.ownerDocument.defaultView.Event('input'));
  assert.equal(hour.disabled, true);
  ui.$('#b-src-save').click();
  await until(() => lastReq(ui, 'POST', '/api/lists'), 'lists post');
  const b = lastReq(ui, 'POST', '/api/lists').body;
  assert.equal(b.sources.length, 2, 'empty row and unused catalog entries are not stored');
  assert.deepEqual(b.sources[1], { enabled: true, name: 'Extra', url: 'https://lists.example/ads.txt', format: 'adblock', wildcard: false });
  assert.equal(b.update_interval_h, 12);
  assert.equal(b.update_hour, 4);
  /* tried out first: not stored yet, no second change meanwhile */
  await until(() => /not saved yet/.test(ui.$('#u-state').textContent), 'trial shown');
  assert.equal(ui.mock.state.sources.length, 1);
  assert.equal(ui.$('#b-src-save').disabled, true);
  await until(() => ui.$$('#t-src tbody tr').length === OFFERED.length + 1, 'reloaded', 6000);
  assert.equal(ui.mock.state.sources.length, 2);
  assert.match(ui.$('#toast').textContent, /database updated/);
  assert.equal(ui.$('#b-src-save').disabled, false);
  assert.ok(ui.$$('#t-src tbody tr')[1].textContent.includes('error: HTTP 404'), 'meta error shown');
  /* more than 4 lists are refused in the UI */
  ui.$('#b-src-add').click();
  ui.$('#b-src-add').click();
  ui.$('#b-src-add').click();
  assert.equal(ui.$$('#t-src tbody tr').length, OFFERED.length + 3);
  assert.match(ui.$('#toast').textContent, /At most 4/);
  ui.$('#b-update-force').click();
  await until(() => ui.mock.state.updates === 1, 'update started');
  assert.deepEqual(lastReq(ui, 'POST', '/api/update').body, { force: true });
  close(ui);
});

test('message for the admin: waits on every page until the lists fit again', async () => {
  const ui = boot({}, '#rules');
  ui.mock.state.alert = { kind: 'full', list: '<b>Easy</b>Privacy', since: 1766000000 };
  const box = ui.$('#alert');
  await until(() => visible(ui, 'p-login'), 'login page');
  assert.ok(box.classList.contains('hidden'), 'nothing is told before the login');
  await login(ui);
  for (const p of ['rules', 'log', 'dash', 'settings', 'lists']) {
    box.replaceChildren(); box.dataset.key = ''; box.classList.add('hidden');
    ui.w.location.hash = '#' + p;
    if (p === 'rules') ui.w.dispatchEvent(new ui.w.Event('hashchange'));
    await until(() => visible(ui, 'p-' + p) && !box.classList.contains('hidden') && box.textContent, 'message on ' + p);
  }
  assert.match(box.textContent, /not being updated.*limit was reached in <b>Easy<\/b>Privacy.*previous database from .* stays in use.*Switch off/);
  assert.equal(box.querySelector('button'), null, 'cannot be dismissed, only solved');
  assert.equal(box.querySelector('a').getAttribute('href'), '#lists');
  assert.ok(box.querySelector('a').matches('.button'), 'styled like the other buttons');
  ui.mock.state.alert = { kind: 'none', list: '', since: 0 };
  await until(() => box.classList.contains('hidden'), 'gone once an update works', 6000);
  close(ui);
});

test('message for the admin: a list that was switched off is confirmed', async () => {
  const ui = boot({}, '#lists');
  ui.mock.state.alert = { kind: 'dropped', list: 'HaGeZi Fake', since: 1766000000 };
  await login(ui);
  const box = ui.$('#alert');
  await until(() => /HaGeZi Fake did not fit/.test(box.textContent), 'message');
  box.querySelector('button').click();
  await until(() => box.classList.contains('hidden'), 'closed');
  assert.deepEqual(lastReq(ui, 'POST', '/api/lists').body, { seen: true });
  close(ui);
});

test('lists page: options set on a built-in list stay visible and stored', async () => {
  const ui = boot({}, '#lists');
  ui.mock.state.sources[0].wildcard = true;
  await login(ui);
  await until(() => rowOf(ui, 'StevenBlack'), 'catalog');
  const wc = rowOf(ui, 'StevenBlack').querySelector('input[aria-label=Wildcard]');
  assert.equal(wc.checked, true);
  ui.$('#b-src-save').click();
  await until(() => lastReq(ui, 'POST', '/api/lists'), 'saved');
  assert.equal(lastReq(ui, 'POST', '/api/lists').body.sources[0].wildcard, true);
  close(ui);
});

test('lists page: a selection that does not fit is not saved', async () => {
  const ui = boot({}, '#lists');
  await login(ui);
  await until(() => rowOf(ui, 'HaGeZi Fake'), 'catalog');
  /* known sizes: refused before anything is sent */
  tick(ui, onBox(rowOf(ui, 'Phishing Army')), true);
  assert.match(ui.$('#src-fit').textContent, /1,765 of 1,241 KB \(142%\).*Too much/);
  assert.ok(ui.$('#src-fit').classList.contains('warn'));
  ui.$('#b-src-save').click();
  assert.match(ui.$('#toast').textContent, /Not saved/);
  assert.equal(lastReq(ui, 'POST', '/api/lists'), undefined);
  tick(ui, onBox(rowOf(ui, 'Phishing Army')), false);
  assert.ok(!ui.$('#src-fit').classList.contains('warn'));
  /* too many lists */
  for (const n of ['HaGeZi Fake', 'Perflyst', 'DoH servers', 'EasyPrivacy']) tick(ui, onBox(rowOf(ui, n)), true);
  ui.$('#b-src-save').click();
  assert.match(ui.$('#toast').textContent, /At most 4/);
  assert.equal(lastReq(ui, 'POST', '/api/lists'), undefined);
  for (const n of ['HaGeZi Fake', 'Perflyst', 'DoH servers', 'EasyPrivacy']) tick(ui, onBox(rowOf(ui, n)), false);
  /* unknown size: the device finds out, reports it and keeps the stored lists */
  ui.$('#b-src-add').click();
  const inputs = ui.$$('#t-src tbody tr').at(-1).querySelectorAll('input');
  inputs[1].value = 'Big';
  inputs[2].value = 'https://lists.example/huge.txt';
  ui.$('#b-src-save').click();
  await until(() => /not saved: Big: database capacity exceeded/.test(ui.$('#toast').textContent), 'trial failed', 6000);
  assert.ok(ui.$('#toast').classList.contains('err'));
  await until(() => ui.$$('#t-src tbody tr').length === OFFERED.length, 'stored lists shown again');
  assert.deepEqual(ui.mock.state.sources.map(s => s.name), ['StevenBlack']);
  /* switching a list off needs no trial */
  tick(ui, onBox(rowOf(ui, 'StevenBlack')), false);
  ui.$('#b-src-save').click();
  await until(() => ui.mock.state.sources.length === 0, 'saved at once');
  close(ui);
});

/* the banner on every page and the Firmware card in Settings */
const fwText = ui => (ui.$('#fw-alert').classList.contains('hidden') ? '' : ui.$('#fw-alert').textContent);
const fwBtn = (ui, text) => [...ui.$$('#fw-alert button')].find(b => b.textContent === text);

test('firmware: new version is offered on every page and installed with one button', async () => {
  const ui = boot({}, '#dash');
  const m = ui.mock.state;
  Object.assign(m.fw, { available: '1.3.0' });
  m.fwNotes = m.published.notes;
  await until(() => visible(ui, 'p-login'), 'login page');
  assert.equal(fwText(ui), '', 'nothing is told before the login');
  await login(ui);
  await until(() => /Version 1\.3\.0 is available\. Faster <b>lookups<\/b>/.test(fwText(ui)), 'banner with the notes');
  assert.equal(ui.$('#fw-alert').querySelectorAll('b').length, 1, 'notes are text, not HTML');
  fwBtn(ui, 'Update').click();
  await until(() => lastReq(ui, 'POST', '/api/firmware'), 'install request');
  assert.deepEqual(lastReq(ui, 'POST', '/api/firmware').body, { action: 'install', version: '1.3.0' });
  await until(() => /Updating the firmware: \d+%/.test(fwText(ui)), 'progress');
  assert.equal(ui.$$('#fw-alert button').length, 0, 'cannot be started twice');
  await until(() => /restarts with the new firmware/.test(fwText(ui)), 'restarting', 9000);
  assert.ok(!ui.w.__reloaded, 'waits for the new firmware');
  m.restart();
  await until(() => ui.w.__reloaded, 'page reloaded', 5000);
  close(ui);
});

test('firmware: on trial after the restart, then confirmed', async () => {
  const ui = boot({ before: s => { s.fw.available = '1.3.0'; s.restart(); } }, '#settings');
  await login(ui);
  await until(() => /new firmware is being tested/.test(fwText(ui)), 'trial');
  assert.ok(ui.$('#b-fw-check').disabled);
  await until(() => /was updated to version 1\.3\.0/.test(fwText(ui)), 'confirmed', 9000);
  assert.match(ui.$('#t-fw').textContent, /Installed1\.3\.0/);
  fwBtn(ui, 'OK').click();
  await until(() => fwText(ui) === '', 'closed');
  assert.deepEqual(lastReq(ui, 'POST', '/api/firmware').body, { action: 'seen' });
  close(ui);
});

test('firmware: failed download and rollback are reported', async () => {
  const ui = boot({}, '#settings');
  const m = ui.mock.state;
  m.fwFails = 'download';
  Object.assign(m.fw, { available: '1.3.0' });
  await login(ui);
  await until(() => !ui.$('#b-fw-install').classList.contains('hidden'), 'button in the settings');
  assert.equal(ui.$('#b-fw-install').textContent, 'Update to 1.3.0');
  ui.$('#b-fw-install').click();
  await until(() => /checksum/.test(ui.$('#toast').textContent), 'error', 9000);
  assert.ok(ui.$('#toast').classList.contains('err'));
  assert.match(ui.$('#fw-state').textContent, /not installed: .*checksum/);
  assert.ok(fwBtn(ui, 'Update'), 'can be tried again');
  m.fwFails = 'trial';
  m.restart();
  ui.w.dispatchEvent(new ui.w.Event('hashchange'));
  await login(ui);
  await until(() => /update to version 1\.3\.0 did not work here.*previous version is back/.test(fwText(ui)), 'rollback message');
  close(ui);
});

test('firmware: check now, nothing new, USB only, later, daily check off', async () => {
  const ui = boot({}, '#settings');
  const m = ui.mock.state;
  await login(ui);
  await until(() => ui.$('#t-fw').textContent, 'card');
  assert.match(ui.$('#t-fw').textContent, /not since the last start/);
  assert.equal(ui.$('#fw-auto').checked, true);
  m.published = null;
  ui.$('#b-fw-check').click();
  await until(() => ui.$('#fw-state').textContent === 'up to date', 'nothing new', 6000);
  assert.ok(ui.$('#b-fw-install').classList.contains('hidden'));
  assert.equal(fwText(ui), '');
  m.published = { version: '2.0.0', notes: 'n', usb: true };
  await until(() => !ui.$('#b-fw-check').disabled, 'idle');
  ui.$('#b-fw-check').click();
  await until(() => /2\.0\.0 is available.*over USB once/.test(fwText(ui)), 'USB only', 6000);
  assert.equal(fwBtn(ui, 'Update'), undefined);
  assert.ok(ui.$('#b-fw-install').classList.contains('hidden'));
  fwBtn(ui, 'Later').click();
  assert.equal(fwText(ui), '');
  ui.$('#fw-auto').checked = false;
  ui.$('#fw-auto').dispatchEvent(new ui.w.Event('change'));
  await until(() => m.fwAuto === false, 'switched off');
  assert.deepEqual(lastReq(ui, 'POST', '/api/firmware').body, { auto_check: false });
  close(ui);
});

test('firmware: pre-releases are offered only when switched on', async () => {
  const ui = boot({}, '#settings');
  const m = ui.mock.state;
  m.published = null;
  m.publishedPre = { version: '1.4.0', notes: 'Try me.', usb: false };
  await login(ui);
  await until(() => ui.$('#t-fw').textContent, 'card');
  assert.equal(ui.$('#fw-pre').checked, false, 'off by default');
  ui.$('#b-fw-check').click();
  await until(() => ui.$('#fw-state').textContent === 'up to date', 'full releases only', 6000);
  assert.equal(fwText(ui), '');
  await until(() => !ui.$('#b-fw-check').disabled, 'idle');
  const toggle = on => { ui.$('#fw-pre').checked = on; ui.$('#fw-pre').dispatchEvent(new ui.w.Event('change')); };
  toggle(true);
  await until(() => /Pre-release 1\.4\.0 is available\. Try me\./.test(fwText(ui)), 'banner without another click', 6000);
  assert.ok(m.requests.some(r => r.path === '/api/firmware' && r.body.allow_prerelease === true));
  assert.equal(ui.$('#b-fw-install').textContent, 'Update to 1.4.0 (pre-release)');
  assert.equal(ui.$('#fw-pre').checked, true);
  await until(() => !ui.$('#b-fw-check').disabled, 'idle');
  toggle(false);
  await until(() => fwText(ui) === '' && ui.$('#b-fw-install').classList.contains('hidden'), 'withdrawn', 6000);
  assert.equal(m.fwPre, false);
  /* refused while an update runs: the box shows what is stored */
  Object.assign(m.fw, { state: 'downloading', total: 1e12 });
  toggle(true);
  await until(() => /update is running/.test(ui.$('#toast').textContent), 'error');
  await until(() => ui.$('#fw-pre').checked === false, 'box restored');
  close(ui);
});

test('expired session: any 401 brings back the login page', async () => {
  const ui = boot({}, '#settings');
  await login(ui);
  await until(() => visible(ui, 'p-settings'), 'settings');
  ui.mock.state.tokens.clear();
  ui.$('#b-flush').click();
  await until(() => visible(ui, 'p-login'), 'login page');
  assert.equal(ui.w.sessionStorage.getItem('eh_token'), null);
  close(ui);
});

test('export / import and logout', async () => {
  const ui = boot({}, '#settings');
  await login(ui);
  await until(() => visible(ui, 'p-settings'), 'settings');
  ui.$('#b-export').click();
  await until(() => ui.w.__downloaded === 'esphole-config.json' || ui.$('#toast').className.includes('err'), 'download');
  assert.equal(ui.w.__downloaded, 'esphole-config.json', ui.$('#toast').textContent);
  /* import: file input change */
  const file = new File([JSON.stringify({ esphole_export: 'x', rules: { allow: ['i.example.com'], deny: [] } })],
    'cfg.json', { type: 'application/json' });
  const inp = ui.$('#f-import');
  Object.defineProperty(inp, 'files', { value: [file], configurable: true });
  inp.dispatchEvent(new ui.w.Event('change'));
  await until(() => ui.mock.state.rules.allow[0] === 'i.example.com', 'imported');
  ui.$('#logout').click();
  await until(() => visible(ui, 'p-login'), 'logged out');
  assert.equal(ui.mock.state.tokens.size, 0);
  close(ui);
});
