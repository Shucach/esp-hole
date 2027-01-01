// mock_device.mjs - a fake EspHole for UI tests and UI development without
// hardware.  The JSON shapes follow main/web.c (checked against
// test/api_contract.json by the tests).
//
//   node web/test/mock_device.mjs [port]     -> http://localhost:8080
//   (password of the mock: "adminpass", setup already done; add ?fresh to
//    the first URL... or start with MOCK_FRESH=1 for the first-run flow)
import { createServer } from 'node:http';
import { readFileSync } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const STATUSES = ['forwarded', 'cached', 'blocked', 'blocked_user', 'blocked_cname', 'local', 'allowed',
  'stale', 'servfail', 'refused', 'invalid'];

/* the real catalog, so that the UI is tested with what the firmware offers */
const catalogC = readFileSync(fileURLToPath(new URL('../../components/eh_app/catalog.c', import.meta.url)), 'utf8');
const hagezi = catalogC.match(/#define HAGEZI "([^"]+)"/)[1];
export const CATALOG = [...catalogC.matchAll(/\{"([^"]+)",\s*(HAGEZI )?"([^"]+)",\s*"([^"]+)",\s*(\d+),\s*(\d+),\s*([01])\}/g)]
  .map(m => ({ name: m[1], url: (m[2] ? hagezi : '') + m[3], about: m[4], domains: +m[5], kb: +m[6], on: m[7] === '1' }));
const FIT_KB = 1241; /* upd_fit_kb() of a C3 slot */
export const OFFERED = CATALOG.filter(c => c.kb <= FIT_KB);

export function createMock(opts = {}) {
  const st = {
    adminPassword: opts.fresh ? null : 'adminpass',
    wifiConfigured: !opts.fresh,
    tokens: new Set(),
    fails: 0,
    lockUntil: 0,
    now: () => Math.floor(Date.now() / 1000),
    blocking: { enabled: true, pauseUntil: 0 },
    settings: {
      hostname: 'esphole', local_domain: 'lan', static_ip: false, ip: '', mask: '', gw: '', tx_power: 8.5,
      upstreams: ['1.1.1.1', '9.9.9.9'], block_mode: 'null', block_ip4: '', block_ip6: '::', block_ttl: 2,
      cache_enabled: true, cache_max_ttl: 86400, cache_neg_ttl: 300, serve_stale: true, block_canary: true,
      bogus_priv: true, local_only: true, cname_inspect: true, tcp_enabled: true, rl_queries: 1000,
      rl_window: 60, upstream_timeout_ms: 1500, qlog_enabled: true, blocking_enabled: true,
      ntp1: 'pool.ntp.org', ntp2: 'time.google.com', tz: 'EET-2EEST,M3.5.0/3,M10.5.0/4',
      update_enabled: true, update_interval_h: 24, update_hour: 3,
    },
    sources: [{ name: 'StevenBlack', url: 'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts',
      enabled: true, format: 'auto', wildcard: false }],
    rules: { allow: ['good.example.com'], deny: ['*.tracker.example'] },
    log: [],
    updates: 0,
    trial: null, // lists being tried: { sources, polls } - finished at the second status poll
    result: 'database updated: 91974 domains',
    wasTrial: false,
    alert: { kind: 'none', list: '', since: 0 }, // like upd_alert_step()
    version: 'mock',
    /* published: what the next check finds; phase of an installation: see fwStep() */
    fw: { state: 'idle', available: '', prerelease: false, usb: false, bytes: 0, total: 0, result: '', event: 'none', event_version: '' },
    fwAuto: true, fwLastCheck: 0, fwNotes: '', fwFails: '', // fwFails: 'download' | 'trial'
    published: { version: '1.3.0', notes: 'Faster <b>lookups</b>.\nFixes.', usb: false },
    fwPre: false, publishedPre: null, // newer pre-release, found only with the option on
    requests: [], // [{method, path, body}] for assertions
  };
  const t0 = st.now();
  const hostile = '<img src=x onerror="window.__xss=1">.evil.example';
  for (let i = 0; i < 130; i++) {
    st.log.unshift({ seq: i + 1, t: t0 - (130 - i) * 5, client: '192.168.1.' + (10 + (i % 3)), type: i % 4 ? 'A' : 'AAAA',
      status: i % 3 === 0 ? 'blocked' : (i % 3 === 1 ? 'forwarded' : 'cached'), ms: i % 50,
      name: i === 129 ? hostile : 'host' + i + '.example.com', trunc: false });
  }

  const ok = (msg) => ({ status: 200, body: msg ? { ok: true, message: msg } : { ok: true } });
  const fail = (status, error) => ({ status, body: { ok: false, error } });
  const authed = (h) => {
    const a = h.authorization || h.Authorization || '';
    return a.startsWith('Bearer ') && st.tokens.has(a.slice(7));
  };
  const statusBody = () => {
    const q = { total: 1234 };
    STATUSES.forEach((s, i) => { q[s] = 10 * (i + 1); });
    q.blocked_all = q.blocked + q.blocked_user + q.blocked_cname;
    Object.assign(q, { upstream_sent: 700, upstream_timeouts: 3, overload: 0, tcp: 5,
      types: { A: 800, AAAA: 300, HTTPS: 100, PTR: 10, SVCB: 0, TXT: 4, SRV: 0, other: 20 } });
    const pause = st.blocking.enabled ? 0 : Math.max(0, st.blocking.pauseUntil - st.now());
    return {
      version: st.version, idf: 'v5.5.7', chip: 'esp32c3', uptime: 3725, time: st.now(), time_synced: true,
      reset_reason: 'power-on', boots: 3,
      heap: { free: 120000, min: 90000, largest: 80000, total: 300000 },
      wifi: { connected: true, ssid: 'HomeNet <5G>', ip: '192.168.1.2', gw: '192.168.1.1', mask: '255.255.255.0',
        rssi: -55, channel: 6, static: false, static_conflict: false, disconnects: 0, last_reason: 0, ap: false,
        ap_ssid: '', mac: 'aa:bb:cc:dd:ee:ff' },
      blocking: { enabled: st.blocking.enabled, pause_left: st.blocking.pauseUntil ? pause : 0 },
      queries: q,
      cache: { used: 40, capacity: 160, hits: 300, misses: 700, evictions: 2, stale: 1, bytes: 12000 },
      pending: 0,
      upstreams: [
        { ip: '1.1.1.1', port: 53, sent: 500, answered: 498, timeouts: 2, errors: 0, rtt: 18, down: false },
        { ip: '9.9.9.9', port: 5353, sent: 200, answered: 150, timeouts: 50, errors: 0, rtt: 40, down: true },
      ],
      db: dbBody(),
      update: updateBody(),
      fw: { ...st.fw },
      rules: { allow: st.rules.allow.length, deny: st.rules.deny.length },
    };
  };
  const dbBody = () => ({ valid: true, domains: 91974, wildcards: 12, bytes: 820000, capacity: 1310720, fit_kb: FIT_KB,
    generation: 4, kind: 'merged', built_at: t0 - 3600, slot: 'B', fallback: true,
    sources: [{ name: 'StevenBlack', valid: 91974, invalid: 0 }] });
  const updateBody = () => ({ running: !!st.trial, trial: !!st.trial || st.wasTrial, state: st.trial ? 'downloading' : 'idle', source: -1, bytes: 0, total: -1, keys: 0,
    last_run: t0 - 3600, last_ok: t0 - 3600, next_run: t0 + 20 * 3600, fails: 0,
    result: st.trial ? '' : st.result, alert: { ...st.alert } });
  const kbOf = s => (CATALOG.find(c => c.url === s.url) || { kb: 0 }).kb;
  /* like updater.c: stored only if the database could be built; a URL with "huge" does not fit */
  function trialStep() {
    if (!st.trial || ++st.trial.polls < 2) return;
    const bad = st.trial.sources.find(s => s.enabled && s.url.includes('huge'));
    if (!bad) { st.sources = st.trial.sources; st.alert = { kind: 'none', list: '', since: 0 }; }
    st.result = bad ? 'not saved: ' + bad.name + ': database capacity exceeded' : 'database updated: 101632 domains';
    st.trial = null;
  }

  /* like fw_update.c, one step per GET of the firmware state */
  function fwStep() {
    const f = st.fw;
    if (f.state === 'checking') {
      const pre = st.fwPre && !!st.publishedPre, p = pre ? st.publishedPre : st.published;
      Object.assign(f, { state: 'idle', available: p ? p.version : '', prerelease: pre, usb: !!p && p.usb, result: p ? (pre ? 'pre-release ' : 'version ') + p.version + ' is available' : 'up to date' });
      st.fwNotes = p ? p.notes : '';
      st.fwLastCheck = st.now();
    } else if (f.state === 'downloading' && f.bytes < f.total) {
      f.bytes += f.total / 2;
    } else if (f.state === 'downloading') {
      if (st.fwFails === 'download') Object.assign(f, { state: 'idle', result: 'not installed: the downloaded file is damaged (checksum)' });
      else f.state = 'restarting';
    } else if (f.state === 'testing' && ++st.fwTests > 1) {
      Object.assign(f, { state: 'idle', event: 'updated' });
    }
  }
  /* the restart at the end of an installation: the sessions are gone */
  st.restart = () => {
    const f = st.fw;
    st.tokens.clear();
    st.fwTests = 0;
    const bad = st.fwFails === 'trial', v = f.available;
    if (!bad) st.version = v;
    Object.assign(f, { state: bad ? 'idle' : 'testing', available: '', prerelease: false, bytes: 0, total: 0, result: '', event: bad ? 'rolled_back' : 'installing', event_version: v });
  };

  function handle(method, url, headers = {}, bodyText = '') {
    const u = new URL(url, 'http://esphole.lan');
    const p = u.pathname;
    let body = {};
    if (bodyText) {
      try { body = JSON.parse(bodyText); } catch { return fail(400, 'invalid JSON'); }
    }
    st.requests.push({ method, path: p, query: u.search, body });
    const setup = !st.adminPassword;
    const need = () => {
      if (setup) return fail(401, 'setup required');
      if (!authed(headers)) return fail(401, 'login required');
      return null;
    };
    const key = method + ' ' + p;
    switch (key) {
      case 'GET /api/auth':
        return { status: 200, body: { setup, auth: authed(headers), wifi_configured: st.wifiConfigured,
          connected: st.wifiConfigured, ap: !st.wifiConfigured, hostname: '', version: st.version } };
      case 'POST /api/login': {
        const wait = st.lockUntil - st.now();
        if (wait > 0) return fail(429, 'too many attempts, wait ' + wait + ' s');
        if (!setup && body.password === st.adminPassword) {
          st.fails = 0;
          const tok = Math.random().toString(16).slice(2).padEnd(32, '0').slice(0, 32);
          st.tokens.add(tok);
          return { status: 200, body: { ok: true, token: tok } };
        }
        st.fails++;
        if (st.fails >= 5) st.lockUntil = st.now() + Math.min(900, 30 << Math.min(5, st.fails - 5));
        return fail(401, 'wrong password');
      }
      case 'POST /api/logout': {
        const a = headers.authorization || '';
        st.tokens.delete(a.slice(7));
        return ok();
      }
      case 'POST /api/setup': {
        if (!setup && !authed(headers)) return fail(401, 'login required');
        if (setup && (!body.admin_password || body.admin_password.length < 8)) {
          return fail(400, 'admin password (8-64 characters) is required');
        }
        if (body.admin_password) { st.adminPassword = body.admin_password; st.tokens.clear(); }
        if (body.ssid) st.wifiConfigured = true;
        return ok(body.ssid ? 'saved; connecting to "' + body.ssid + '"' : 'saved');
      }
      case 'GET /api/setup/scan':
        if (!setup && !authed(headers)) return fail(401, 'login required');
        return { status: 200, body: { networks: [
          { ssid: 'HomeNet', rssi: -50, channel: 6, auth: 'WPA2' },
          { ssid: 'HomeNet', rssi: -70, channel: 11, auth: 'WPA2' },
          { ssid: '<b>Neighbour</b>', rssi: -80, channel: 1, auth: 'open' }] } };
    }
    const denied = need();
    if (denied) return denied;
    switch (key) {
      case 'GET /api/status': trialStep(); return { status: 200, body: statusBody() };
      case 'GET /api/history': {
        const total = Array.from({ length: 144 }, (_, i) => (i * 7) % 50);
        return { status: 200, body: { slot_s: 600, time: st.now(), uptime: 3725, total,
          blocked: total.map(v => Math.floor(v / 3)) } };
      }
      case 'GET /api/top':
        return { status: 200, body: {
          domains: [{ name: 'www.example.com', count: 50 }, { name: '<script>x</script>', count: 3 }],
          blocked: [{ name: 'ads.example.net', count: 20 }],
          clients: [{ ip: '192.168.1.10', count: 70, blocked: 20 }] } };
      case 'GET /api/log': {
        const n = Math.min(500, Math.max(1, Number(u.searchParams.get('n')) || 100));
        const before = Number(u.searchParams.get('before')) || 0;
        const f = u.searchParams.get('filter');
        const q = (u.searchParams.get('q') || '').toLowerCase();
        const entries = st.log.filter(e => (!before || e.seq < before) &&
          (f !== 'blocked' || e.status.startsWith('blocked')) && (f !== 'allowed' || !e.status.startsWith('blocked')) &&
          (!q || e.name.includes(q))).slice(0, n);
        return { status: 200, body: { enabled: st.settings.qlog_enabled, entries } };
      }
      case 'POST /api/log/clear': st.log = []; return ok('log cleared');
      case 'POST /api/cache/flush': return ok('cache flushed');
      case 'GET /api/settings': return { status: 200, body: { ...st.settings } };
      case 'POST /api/settings': {
        const s = { ...st.settings, ...body };
        delete s.sources;
        if (!/^[a-z0-9-]{1,31}$/.test(s.hostname)) return fail(400, "hostname: 1-31 chars a-z 0-9 '-'");
        if (!Array.isArray(s.upstreams) || !s.upstreams.length) return fail(400, 'at least one upstream DNS server is required');
        for (const k of ['block_ttl', 'tx_power', 'rl_queries', 'upstream_timeout_ms']) {
          if (typeof s[k] !== 'number') return fail(400, k + ' must be a number');
        }
        st.settings = s;
        return ok('saved');
      }
      case 'GET /api/lists':
        return { status: 200, body: {
          sources: st.sources.map((s, i) => ({ ...s, kb: kbOf(s), meta: { valid: i ? 0 : 91974, invalid: 0, bytes: i ? 0 : 2770000,
            http: 200, checked_at: t0 - 600, updated_at: i ? 0 : t0 - 3600, error: i ? 'HTTP 404' : '', sha256: 'ab'.repeat(32) } })),
          catalog: OFFERED.map(({ on, ...c }) => c), max_sources: 4, update_enabled: st.settings.update_enabled, update_interval_h: st.settings.update_interval_h, update_hour: st.settings.update_hour,
          db: dbBody(), update: updateBody() } };
      case 'POST /api/lists': {
        if (body.seen) {
          if (st.alert.kind === 'dropped') st.alert = { kind: 'none', list: '', since: 0 };
          return ok('message closed');
        }
        if (body.sources) {
          if (body.sources.length > 4) return fail(400, 'at most 4 sources');
          for (const s of body.sources) if (!/^https:\/\/./.test(s.url)) return fail(400, 'only https:// URLs are allowed');
          if (st.trial) return fail(400, 'not saved: an update is running, try again when it is finished');
          const need = body.sources.filter(s => s.enabled).reduce((n, s) => n + kbOf(s), 0);
          if (need > FIT_KB) return fail(400, 'not saved: the selected lists need about ' + need + ' KB, the database holds ' + FIT_KB + ' KB. Switch some lists off');
          const isNew = s => s.enabled && !st.sources.some(o => o.enabled && o.url === s.url && o.format === s.format && o.wildcard === s.wildcard);
          st.wasTrial = body.sources.some(isNew);
          if (st.wasTrial) st.trial = { sources: body.sources, polls: 0 }; else st.sources = body.sources;
        }
        if ('update_enabled' in body) st.settings.update_enabled = body.update_enabled;
        if ('update_interval_h' in body) st.settings.update_interval_h = body.update_interval_h;
        if ('update_hour' in body) st.settings.update_hour = body.update_hour;
        return ok(st.trial ? 'checking the new lists, they are saved if they fit' : 'saved');
      }
      case 'POST /api/update': st.updates++; return ok('update started');
      case 'GET /api/firmware':
        fwStep();
        return { status: 200, body: { version: st.version, supported: true, auto_check: st.fwAuto, allow_prerelease: st.fwPre, last_check: st.fwLastCheck, notes: st.fwNotes, fw: { ...st.fw } } };
      case 'POST /api/firmware':
        if (typeof body.auto_check === 'boolean') { st.fwAuto = body.auto_check; return ok('saved'); }
        if (typeof body.allow_prerelease === 'boolean') {
          if (st.fw.state !== 'idle') return fail(400, 'a firmware update is running, try again when it is finished');
          st.fwPre = body.allow_prerelease;
          if (!st.fwPre && st.fw.prerelease) Object.assign(st.fw, { available: '', prerelease: false, usb: false, result: '' });
          return ok('saved');
        }
        if (body.action === 'seen') { st.fw.event = 'none'; return ok('message closed'); }
        if (!['check', 'install'].includes(body.action)) return fail(400, 'action, auto_check or allow_prerelease required');
        if (st.fw.state !== 'idle' || st.trial) return fail(400, 'another update is running, try again when it is finished');
        if (body.action === 'check') { st.fw.state = 'checking'; return ok('looking for a new version'); }
        if (!st.fw.available || st.fw.usb || body.version !== st.fw.available) return fail(400, 'this version is not available, check for updates first');
        Object.assign(st.fw, { state: 'downloading', bytes: 0, total: 1100000 });
        return ok('update started');
      case 'GET /api/rules': return { status: 200, body: { allow: [...st.rules.allow], deny: [...st.rules.deny], max: 256 } };
      case 'POST /api/rules': {
        const l = st.rules[body.list];
        if (!l || !body.op) return fail(400, 'list (allow|deny) and op required');
        const valid = d => /^(\*\.)?([a-z0-9_-]+\.)+[a-z0-9_-]+$/i.test(d || '');
        if (body.op === 'add') {
          if (!valid(body.domain)) return fail(400, 'invalid domain');
          if (l.includes(body.domain)) return ok('already present');
          l.push(body.domain);
          return ok('added');
        }
        if (body.op === 'remove') {
          const i = l.indexOf(body.domain);
          if (i < 0) return fail(400, 'not found');
          l.splice(i, 1);
          return ok('removed');
        }
        if (body.op === 'set') {
          const items = String(body.text || '').split(/[\n,]/).map(s => s.trim()).filter(s => s && !s.startsWith('#'));
          st.rules[body.list] = items.filter(valid);
          return ok(st.rules[body.list].length + ' rules saved, ' + (items.length - st.rules[body.list].length) + ' rejected');
        }
        return fail(400, 'unknown operation');
      }
      case 'POST /api/blocking':
        if (typeof body.enabled !== 'boolean') return fail(400, 'enabled required');
        st.blocking.enabled = body.enabled;
        st.blocking.pauseUntil = !body.enabled && body.pause ? st.now() + body.pause : 0;
        return ok(body.enabled ? 'blocking enabled' : 'blocking disabled');
      case 'GET /api/check': {
        const d = u.searchParams.get('domain');
        if (!d) return fail(400, 'domain required');
        const blocked = d.startsWith('ads.');
        return { status: 200, body: { domain: d, status: blocked ? 'blocked' : 'forwarded', blocked,
          reason: blocked ? 'blocklist' : 'not listed' } };
      }
      case 'POST /api/password':
        if (body.old !== st.adminPassword) return fail(400, 'current password is wrong');
        if (!body.new || body.new.length < 8) return fail(400, 'new password must be 8-64 characters');
        st.adminPassword = body.new;
        st.tokens.clear();
        return ok('password changed, please log in again');
      case 'POST /api/reboot':
        if (st.fw.state === 'testing') return fail(409, 'the new firmware is still being tested, try again in a minute');
        return ok('restarting');
      case 'POST /api/factory-reset':
        if (body.confirm !== 'RESET') return fail(400, 'confirm must be "RESET"');
        return ok('factory reset; the device restarts in setup mode');
      case 'GET /api/export':
        return { status: 200, body: { esphole_export: 'mock', settings: { ...st.settings }, sources: st.sources,
          rules: { allow: st.rules.allow, deny: st.rules.deny } } };
      case 'POST /api/import':
        if (!body.esphole_export) return fail(400, 'not an EspHole export file');
        if (body.settings) Object.assign(st.settings, body.settings);
        if (body.sources) st.sources = body.sources;
        if (body.rules) st.rules = { allow: body.rules.allow || [], deny: body.rules.deny || [] };
        return ok('configuration imported');
      case 'GET /api/diag':
        return { status: 200, body: { flash_size: 4194304, psram: 0, reset_reason: 'power-on', boots: 3, tx_power: 8.5,
          heap: { free: 120000, min: 90000, largest: 80000, internal_free: 120000 },
          tasks: [{ name: 'dns_udp', prio: 6, stack_free: 2100 }, { name: 'httpd', prio: 4, stack_free: 900 }],
          coredump: { present: false } } };
      case 'POST /api/coredump/erase': return ok('core dump erased');
    }
    return fail(404, 'not found');
  }

  return { state: st, handle };
}

/* fetch() replacement for jsdom / tests */
export function mockFetch(mock) {
  return async (url, o = {}) => {
    const headers = {};
    for (const [k, v] of Object.entries(o.headers || {})) headers[k.toLowerCase()] = v;
    const r = mock.handle(o.method || 'GET', String(url), headers, o.body || '');
    const text = JSON.stringify(r.body);
    return {
      ok: r.status >= 200 && r.status < 300, status: r.status,
      json: async () => JSON.parse(text), text: async () => text,
      blob: async () => new Blob([text], { type: 'application/json' }),
    };
  };
}

/* ---- stand-alone server for UI development --------------------------------- */
const here = path.dirname(fileURLToPath(import.meta.url));
if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const port = Number(process.argv[2] || 8080);
  const mock = createMock({ fresh: !!process.env.MOCK_FRESH });
  const types = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css' };
  createServer(async (req, res) => {
    if (req.url.startsWith('/api/')) {
      let body = '';
      try { for await (const c of req) body += c; } catch { return; } /* client gave up */
      const headers = Object.fromEntries(Object.entries(req.headers).map(([k, v]) => [k.toLowerCase(), v]));
      const r = mock.handle(req.method, req.url, headers, body);
      res.writeHead(r.status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(r.body));
      return;
    }
    const f = req.url === '/' || !path.extname(req.url.split('?')[0]) ? '/index.html' : req.url.split('?')[0];
    if (!['/index.html', '/app.js', '/style.css'].includes(f)) { res.writeHead(404); res.end(); return; }
    res.writeHead(200, { 'Content-Type': types[path.extname(f)] });
    res.end(await readFile(path.join(here, '..', f)));
  }).listen(port, '127.0.0.1', () => console.log('mock EspHole on http://127.0.0.1:' + port + ' (password: adminpass)'));
}
