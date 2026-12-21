'use strict';
// The fourth round of outside reviews: browser reports that alert once, say
// what they can and cannot show, tell you what to do, keep their storage in
// bounds and refuse what is not a report; a change record and an evidence
// report; and a supply chain that does not trust a moving tag.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const { spawn, execFileSync } = require('child_process');
const R = require('../src/reports');
const { reportFindings } = require('../src/csp');

const BIN = path.join(__dirname, '..', 'bin', 'scriptwatch.js');
const ROOT = path.join(__dirname, '..');
const run = (args, cwd, env = {}) => new Promise(res => {
  const c = spawn(process.execPath, [BIN, ...args], { cwd, env: { ...process.env, ...env } });
  let out = ''; c.stdout.on('data', d => out += d); c.stderr.on('data', d => out += d);
  c.on('close', code => res({ code, out }));
});
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'sw4-'));
const lockWith = (dir, extra = {}) => {
  const f = path.join(dir, 'scriptwatch.lock.json');
  fs.writeFileSync(f, JSON.stringify({ version: 3, taken_at: '2026-12-20T00:00:00Z', pages: { 'https://shop.example/checkout': { final_url: 'https://shop.example/checkout', scripts: [{ key: 'https://cdn.example/a.js', src: 'https://cdn.example/a.js', host: 'cdn.example', sha256: 'a'.repeat(64), bytes: 1, names_hosts: [] }], inline: [], inline_names_hosts: [], targets: [], csp: {}, headers: {} } }, ...extra }));
  return f;
};
const row = (blocked, time = new Date().toISOString()) => ({ time, page: 'https://shop.example/checkout', blocked, directive: 'connect-src', disposition: 'report' });

test('report findings say they may come from one browser, and say what to do', () => {
  const f = reportFindings({ pages: {} }, [row('https://evil.example/c'), row('https://evil.example/c')]);
  assert.strictEqual(f[0].level, 'critical');
  assert.match(f[0].detail, /may come from one browser/);
  assert.match(f[0].steps, /DevTools > Network/);
  assert.match(f[0].steps, /scriptwatch reports allow evil\.example/);
  assert.doesNotMatch(f[0].steps, /scriptwatch accept/);
  assert.deepStrictEqual(reportFindings({ pages: {}, report_allowed: { 'evil.example': 'ours' } }, [row('https://evil.example/c'), row('https://evil.example/c')]), []);
});

test('reports check alerts once, reminds, then says clear', async () => {
  const dir = tmp();
  lockWith(dir);
  const store = path.join(dir, 'scriptwatch-reports');
  fs.mkdirSync(store);
  const today = new Date().toISOString().slice(0, 10);
  fs.writeFileSync(path.join(store, `reports-${today}.ndjson`), [row('https://evil.example/c'), row('https://evil.example/c')].map(x => JSON.stringify(x)).join('\n') + '\n');
  const heard = [];
  const hook = http.createServer((req, res) => { let b = ''; req.on('data', d => b += d); req.on('end', () => { try { heard.push(JSON.parse(b).text); } catch (_) {} res.end('ok'); }); });
  await new Promise(r => hook.listen(0, '127.0.0.1', r));
  const w = `http://127.0.0.1:${hook.address().port}/`;
  try {
    for (let i = 0; i < 3; i++) { const r = await run(['reports', 'check', '--webhook', w], dir); assert.strictEqual(r.code, 1, r.out); assert.doesNotMatch(r.out, /run: scriptwatch accept/); assert.match(r.out, /accept does not clear these/); }
    assert.strictEqual(heard.length, 1, 'the same reports were announced more than once: ' + heard.join(' | '));
    assert.match(heard[0], /new problem/);
    const r = await run(['reports', 'check', '--webhook', w, '--remind-hours', '0'], dir);
    assert.strictEqual(r.code, 1);
    assert.strictEqual(heard.length, 2); assert.match(heard[1], /reminder/);
    await run(['reports', 'allow', 'evil.example', 'our own collector'], dir);
    assert.strictEqual((await run(['reports', 'check', '--webhook', w], dir)).code, 0);
    assert.strictEqual(heard.length, 3); assert.match(heard[2], /all clear/);
  } finally { hook.close(); }
});

test('the report folder rotates, expires old days and stops at its limit', () => {
  const dir = tmp();
  const day = 86400e3, now = Date.parse('2026-12-20T12:00:00Z');
  const s = new R.Store(dir, { retentionDays: 3, rotateMb: 1, maxMb: 3 });
  // old days
  for (const d of ['2026-12-10', '2026-12-16', '2026-12-18']) fs.writeFileSync(path.join(dir, `reports-${d}.ndjson`), JSON.stringify(row('https://x.example/', d + 'T00:00:00Z')) + '\n');
  s.tidy(now);
  assert.deepStrictEqual(R.listFiles(dir).map(f => f.day), ['2026-12-18'], 'days past the retention stay');
  const big = Array.from({ length: 3000 }, () => row('https://x.example/' + 'p'.repeat(300), '2026-12-20T12:00:00Z'));
  for (let i = 0; i < 5; i++) s.append(big, now);
  const files = R.listFiles(dir).filter(f => f.day === '2026-12-20');
  assert.ok(files.length >= 2, 'today did not rotate: ' + files.map(f => f.name).join(','));
  const u = R.usage(dir, { maxMb: 3 });
  assert.ok(u.bytes <= 3 * 1048576, 'over the limit: ' + u.bytes);
  assert.ok(s.dropped > 0, 'a full folder must drop, not grow');
  assert.ok(!fs.existsSync(path.join(dir, 'reports-2026-12-18.ndjson')), 'the oldest day goes first when full');
  assert.strictEqual(s.health().full, true);
});

test('reports are read one line at a time, only from the days asked for', async () => {
  const dir = tmp();
  fs.writeFileSync(path.join(dir, 'reports-2026-12-01.ndjson'), JSON.stringify(row('https://old.example/', '2026-12-01T00:00:00Z')) + '\n');
  fs.writeFileSync(path.join(dir, 'reports-2026-12-20.ndjson'), 'not json\n' + JSON.stringify(row('https://new.example/', '2026-12-20T10:00:00Z')) + '\n');
  const seen = [];
  const n = await R.readRows(dir, Date.parse('2026-12-19T00:00:00Z'), r => seen.push(r.blocked));
  assert.deepStrictEqual(n, { read: 1, unreadable: 1 });
  assert.deepStrictEqual(seen, ['https://new.example/']);
  const src = fs.readFileSync(path.join(ROOT, 'src', 'reports.js'), 'utf8');
  assert.match(src, /createReadStream/);
});

test('the receiver answers only its own address, only reports, and serves a summary only with the token', async () => {
  const dir = tmp();
  const lockF = lockWith(dir);
    const child = spawn(process.execPath, [BIN, 'reports', 'serve', '--port', '0', '--host', '127.0.0.1', '--max-mb', '5'], { cwd: dir, env: { ...process.env, SCRIPTWATCH_READ_TOKEN: 'readtok' } });
  try {
    let banner = '';
    await new Promise((r, j) => { child.stdout.on('data', d => { banner += d; if (/read token/.test(banner)) r(); }); child.on('exit', c => j(new Error('receiver exited ' + c + ': ' + banner))); });
    const port = Number(banner.match(/on port (\d+)/)[1]);
    const secret = fs.readFileSync(path.join(dir, 'scriptwatch-reports', '.path-secret'), 'utf8').trim();
    assert.ok(secret.length >= 20, 'no path secret was made');
    assert.match(banner, new RegExp('/r/' + secret));
    const base = `http://127.0.0.1:${port}`;
    const rep = JSON.stringify({ 'csp-report': { 'document-uri': 'https://shop.example/checkout', 'blocked-uri': 'https://evil.example/c', 'effective-directive': 'connect-src' } });
    const post = (p, body, type = 'application/csp-report') => fetch(base + p, { method: 'POST', headers: { 'content-type': type }, body });
    assert.strictEqual((await post('/', rep)).status, 404, 'a post to the wrong address was taken');
    assert.strictEqual((await post('/r/wrong', rep)).status, 404);
    assert.strictEqual((await post(`/r/${secret}`, rep, 'text/plain')).status, 415, 'a body that is not a report type was taken');
    assert.strictEqual((await post(`/r/${secret}`, '{"hello":"world"}')).status, 400, 'JSON that is not a CSP report was taken');
    assert.strictEqual((await post(`/r/${secret}`, rep)).status, 204);
    assert.strictEqual((await post(`/r/${secret}`, rep, 'application/reports+json')).status, 400, 'a Reporting API body must be an array of csp-violation');
    assert.strictEqual((await post(`/r/${secret}`, JSON.stringify([{ type: 'csp-violation', url: 'https://shop.example/checkout', body: { documentURL: 'https://shop.example/checkout', blockedURL: 'https://evil.example/d', effectiveDirective: 'connect-src' } }]), 'application/reports+json')).status, 204);
    const h = await (await fetch(base + '/health')).json();
    assert.strictEqual(h.ok, true); assert.strictEqual(h.max_mb, 5); assert.ok(h.rejected_since_start >= 3);
    assert.strictEqual((await fetch(`${base}/r/${secret}/summary`)).status, 401, 'the summary was served without the token');
    assert.strictEqual((await fetch(`${base}/r/${secret}/summary`, { headers: { Authorization: 'Bearer nope' } })).status, 401);
    const sum = await (await fetch(`${base}/r/${secret}/summary`, { headers: { Authorization: 'Bearer readtok' } })).json();
    assert.strictEqual(sum.rows.reduce((n, x) => n + x.count, 0), 2);
    const r = await run(['reports', 'check', '--lock', lockF, '--from', `${base}/r/${secret}/summary`], dir, { SCRIPTWATCH_READ_TOKEN: 'readtok' });
    assert.strictEqual(r.code, 1, r.out); assert.match(r.out, /evil\.example/);
    const bad = await run(['reports', 'check', '--lock', lockF, '--from', `${base}/r/${secret}/summary`], dir, { SCRIPTWATCH_READ_TOKEN: 'wrong' });
    assert.strictEqual(bad.code, 3, 'an unreadable receiver must not look clean: ' + bad.out);
  } finally { child.kill(); }
});

test('accept, note and reports allow leave a change record; evidence prints it', async () => {
  const dir = tmp();
  lockWith(dir);
  await run(['note', 'https://cdn.example/a.js', 'Analytics, owner: Sam'], dir, { GITHUB_ACTOR: 'sam' });
  await run(['reports', 'allow', 'collect.example', 'our collector'], dir, { GITHUB_ACTOR: 'kim' });
  const lock = JSON.parse(fs.readFileSync(path.join(dir, 'scriptwatch.lock.json'), 'utf8'));
  assert.deepStrictEqual(lock.audit.map(a => [a.by, a.action]), [['sam', 'note'], ['kim', 'reports_allow']]);
  const ev = await run(['evidence'], dir);
  assert.strictEqual(ev.code, 0, ev.out);
  for (const want of [/# scriptwatch evidence/, /Analytics, owner: Sam/, /collect\.example/, /\| .* \| sam \| note \|/, /PCI DSS 4\.0 6\.4\.3/, /SOC 2 CC8\.1/, /does not by itself make anyone compliant/]) assert.match(ev.out, want);
  assert.doesNotMatch(ev.out, /\bis compliant\b|certif/i);
  const j = JSON.parse((await run(['evidence', '--json'], dir)).out);
  assert.strictEqual(j.changes.length, 2);
});

// Found by the public benchmark on a BigCommerce store: three scripts in the
// page carry a per-visit session blob, visit id and bot-protection token.
test('per-visit tokens in page code are not a change, on desktop or phone; new phone-only code still is', async () => {
  const { snapshot, compare } = require('../src');
  let n = 0;
  const page = (ua, extra = '') => {
    n++;
    const tok = Buffer.from(String(1797822181 + n)).toString('base64');
    return `<html><head><script>window.__CF$cv$params={r:'${(n * 7919).toString(16).padStart(16, 'a')}',t:'${tok}',u:'${'0'.repeat(20)}${n}'};</script>
<script>(function(){function d(b){return atob(b)} window.bodl=JSON.parse(d("${Buffer.from(JSON.stringify({ session: 'x'.repeat(30) + n })).toString('base64')}"));})();</script>
<script>var x=new XMLHttpRequest();x.open('POST','https://bes.example.com/nobot');x.send('{"visit_id":"9ab8a5f9-7baf-4d84-9b93-${String(n).padStart(12, '0')}","timestamp":"2026-12-21T03:03:0${n % 10}.77Z"}');</script>${extra}</head><body>ok</body></html>`;
  };
  let phoneExtra = '';
  const srv = http.createServer((req, res) => {
    const phone = /iPhone/.test(req.headers['user-agent'] || '');
    res.setHeader('content-type', 'text/html');
    res.end(page(req.headers['user-agent'], phone ? phoneExtra : ''));
  });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${srv.address().port}/`;
  try {
    const opts = { allowPrivate: true, compareAgents: true, strict: true };
    const lock = await snapshot([url], opts);
    const quiet = compare(lock, await snapshot([url], opts), opts).filter(f => f.level !== 'info');
    assert.deepStrictEqual(quiet.map(f => f.code), [], JSON.stringify(quiet));
    phoneExtra = `<script>var h=['c','o','l'].join('')+'lect';fetch('https://'+h+'.example/x')</script>`;
    const hid = compare(lock, await snapshot([url], opts), opts).filter(f => f.level !== 'info').map(f => f.code);
    assert.ok(hid.includes('phone_inline_differs'), 'new phone-only code that builds an address must stay HIGH: ' + hid);
  } finally { srv.close(); }
});
