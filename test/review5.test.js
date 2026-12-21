'use strict';
// The fifth outside review (0.4.2) found one kind of failure in two places: scriptwatch said
// "all clear" after a run that could not read what it was checking, and a receiver outage never
// reached the webhook. The rule these tests hold, for every input: a problem is resolved only by a
// run that read everything; anything that could not be read is a problem of its own, alerted once,
// reminded, and followed by a message when checking works again.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const { spawn } = require('child_process');

const BIN = path.join(__dirname, '..', 'bin', 'scriptwatch.js');
const tmp = () => fs.mkdtempSync(path.join(os.tmpdir(), 'sw5-'));
const run = (args, cwd, env = {}) => new Promise(res => {
  const c = spawn(process.execPath, [BIN, ...args], { cwd, env: { ...process.env, ...env } });
  let out = ''; c.stdout.on('data', d => out += d); c.stderr.on('data', d => out += d);
  c.on('close', code => res({ code, out }));
});
const listen = (srv) => new Promise(r => srv.listen(0, '127.0.0.1', () => r(`http://127.0.0.1:${srv.address().port}`)));
function hook() {
  const got = [];
  const srv = http.createServer((req, res) => { let b = ''; req.on('data', c => b += c); req.on('end', () => { try { got.push(JSON.parse(b).text); } catch (_) {} res.end('ok'); }); });
  return { srv, got };
}
const lock = (dir) => {
  fs.writeFileSync(path.join(dir, 'scriptwatch.lock.json'), JSON.stringify({ version: 3, taken_at: '2026-12-20T00:00:00Z', pages: { 'https://shop.example/checkout': { final_url: 'https://shop.example/checkout', scripts: [], inline: [], inline_names_hosts: [], targets: [], csp: {}, headers: {} } } }));
};
const row = (blocked) => JSON.stringify({ time: new Date().toISOString(), page: 'https://shop.example/checkout', blocked, directive: 'connect-src', disposition: 'report' }) + '\n';

test('a damaged report line never gives an all clear, and the open incident stays open', async () => {
  const dir = tmp(); lock(dir);
  const rep = path.join(dir, 'r'); fs.mkdirSync(rep);
  const today = new Date().toISOString().slice(0, 10);
  const file = path.join(rep, `reports-${today}.ndjson`);
  const h = hook(); const hookUrl = await listen(h.srv);
  try {
    fs.writeFileSync(file, row('https://evil.example/c') + row('https://evil.example/c'));
    let r = await run(['reports', 'check', '--in', rep, '--webhook', hookUrl], dir);
    assert.strictEqual(r.code, 1, r.out);
    assert.strictEqual(h.got.length, 1); assert.match(h.got[0], /new problem/);
    // The reviewer's case: the window now holds only a line cut off mid-write.
    fs.writeFileSync(file, '{"time":"2026-12-21T00:00:00Z","blo');
    r = await run(['reports', 'check', '--in', rep, '--webhook', hookUrl], dir);
    assert.strictEqual(r.code, 3, 'an unreadable window is incomplete, not clean: ' + r.out);
    assert.match(r.out, /could not be read/);
    assert.match(r.out, /evil\.example[\s\S]*not re-checked/, 'the open incident is still listed');
    assert.ok(h.got.every(t => !/all clear/.test(t)), 'sent an all clear: ' + h.got.join(' | '));
    const st = JSON.parse(fs.readFileSync(path.join(dir, 'scriptwatch.lock.reports-state.json'), 'utf8'));
    assert.ok(Object.values(st.findings).some(f => f.code !== 'reports_rows_unreadable'), 'the incident left the state file');
    // A readable window with nothing in it is a real recovery.
    fs.writeFileSync(file, '');
    r = await run(['reports', 'check', '--in', rep, '--webhook', hookUrl], dir);
    assert.strictEqual(r.code, 0, r.out);
    assert.match(h.got[h.got.length - 1], /all clear/);
  } finally { h.srv.close(); }
});

test('a receiver outage reaches the webhook once, then a reminder, then a recovery message', async () => {
  const dir = tmp(); lock(dir);
  let up = false;
  const recv = http.createServer((req, res) => {
    if (!up) { res.writeHead(503); return res.end(); }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ since_hours: 168, read: 0, unreadable: 0, health: { used_pct: 1 }, rows: [] }));
  });
  const from = await listen(recv) + '/r/secret/summary';
  const h = hook(); const hookUrl = await listen(h.srv);
  const env = { SCRIPTWATCH_READ_TOKEN: 't' };
  try {
    let r = await run(['reports', 'check', '--from', from, '--webhook', hookUrl], dir, env);
    assert.strictEqual(r.code, 3, r.out);
    assert.strictEqual(h.got.length, 1, 'the outage did not reach the webhook');
    assert.match(h.got[0], /could not read the browser reports/);
    r = await run(['reports', 'check', '--from', from, '--webhook', hookUrl], dir, env);
    assert.strictEqual(h.got.length, 1, 'the same outage was sent twice');
    r = await run(['reports', 'check', '--from', from, '--webhook', hookUrl, '--remind-hours', '0'], dir, env);
    assert.strictEqual(h.got.length, 2); assert.match(h.got[1], /reminder/);
    up = true;
    r = await run(['reports', 'check', '--from', from, '--webhook', hookUrl], dir, env);
    assert.strictEqual(r.code, 0, r.out);
    assert.strictEqual(h.got.length, 3); assert.match(h.got[2], /all clear[\s\S]*checking works again/);
  } finally { recv.close(); h.srv.close(); }
});

test('an outage while an incident is open keeps it open, and recovery says it is still open', async () => {
  const dir = tmp(); lock(dir);
  let mode = 'evil';
  const recv = http.createServer((req, res) => {
    if (mode === 'down') { res.writeHead(503); return res.end(); }
    res.writeHead(200, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ read: 2, unreadable: 0, health: { used_pct: 1 }, rows: [{ page: 'https://shop.example/checkout', blocked: 'https://evil.example/c', directive: 'connect-src', disposition: 'report', count: 2 }] }));
  });
  const from = await listen(recv) + '/r/secret/summary';
  const h = hook(); const hookUrl = await listen(h.srv);
  const env = { SCRIPTWATCH_READ_TOKEN: 't' };
  try {
    assert.strictEqual((await run(['reports', 'check', '--from', from, '--webhook', hookUrl], dir, env)).code, 1);
    mode = 'down';
    const r = await run(['reports', 'check', '--from', from, '--webhook', hookUrl], dir, env);
    assert.strictEqual(r.code, 3);
    assert.match(r.out, /evil\.example/);
    mode = 'evil';
    assert.strictEqual((await run(['reports', 'check', '--from', from, '--webhook', hookUrl], dir, env)).code, 1);
    assert.match(h.got[h.got.length - 1], /checking works again[\s\S]*evil\.example/);
    assert.ok(h.got.every(t => !/all clear/.test(t)));
  } finally { recv.close(); h.srv.close(); }
});

test('a page that cannot be read never clears a script change found earlier', async () => {
  const st = { app: 'app()', down: false };
  const srv = http.createServer((req, res) => {
    if (st.down) { res.writeHead(500); return res.end(); }
    if (req.url === '/app.js') { res.writeHead(200, { 'Content-Type': 'application/javascript' }); return res.end(st.app); }
    res.writeHead(200, { 'Content-Type': 'text/html' }); res.end('<html><body><script src="/app.js"></script></body></html>');
  });
  const url = await listen(srv) + '/';
  const h = hook(); const hookUrl = await listen(h.srv);
  const dir = tmp();
  try {
    assert.strictEqual((await run(['init', url, '--allow-private'], dir)).code, 0);
    st.app = 'changed()';
    assert.strictEqual((await run(['check', '--webhook', hookUrl], dir)).code, 1);
    st.down = true;
    const r = await run(['check', '--webhook', hookUrl], dir);
    assert.strictEqual(r.code, 3, r.out);
    assert.match(r.out, /not re-checked/);
    assert.ok(h.got.every(t => !/all clear/.test(t)), h.got.join(' | '));
    const s = JSON.parse(fs.readFileSync(path.join(dir, 'scriptwatch.lock.state.json'), 'utf8'));
    assert.ok(Object.values(s.findings).some(f => f.code === 'script_changed'), 'the script change was dropped');
  } finally { srv.close(); h.srv.close(); }
});

test('setup turns on the strict checks and the phone comparison; --basic does not', async () => {
  const srv = http.createServer((req, res) => { res.writeHead(200, { 'Content-Type': 'text/html' }); res.end('<html><body><script>app()</script></body></html>'); });
  const url = await listen(srv) + '/';
  try {
    for (const [extra, on] of [[[], true], [['--basic'], false]]) {
      const dir = tmp();
      const r = await run(['setup', url, '--allow-private', ...extra], dir);
      assert.strictEqual(r.code, 0, r.out);
      const wf = fs.readFileSync(path.join(dir, '.github', 'workflows', 'scriptwatch.yml'), 'utf8');
      const check = wf.slice(wf.indexOf('\n  check:'));
      assert.strictEqual(/strict: true/.test(check), on, wf);
      assert.strictEqual(/compare-agents: true/.test(check), on);
      const lk = JSON.parse(fs.readFileSync(path.join(dir, 'scriptwatch.lock.json'), 'utf8'));
      assert.strictEqual(lk.compare_agents === true, on, 'the lock has no phone baseline to compare with');
      assert.strictEqual(lk.require_accept_reason, true);
      assert.match(r.out, /SCRIPTWATCH_WEBHOOK/);
    }
  } finally { srv.close(); }
});
