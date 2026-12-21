'use strict';
// How well a run watched is reported apart from what it found (0.4.5): a health block in --json,
// a line under the findings and in webhook alerts, "incomplete since" kept across runs, and two
// commands that need no scan (status) or check the setup (doctor).
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');

const BIN = path.join(__dirname, '..', 'bin', 'scriptwatch.js');
// Not spawnSync: the test's own server must keep answering while the command runs.
const run = (args, cwd) => new Promise(res => execFile(process.execPath, [BIN, ...args], { cwd, encoding: 'utf8', timeout: 60000 }, (e, stdout, stderr) => res({ status: e ? (typeof e.code === 'number' ? e.code : 99) : 0, stdout, stderr })));

test('health, incomplete since, status and doctor', async () => {
  let down = false;
  const hooks = [];
  const srv = http.createServer((req, res) => {
    if (req.url === '/') { res.writeHead(200, { 'content-type': 'text/html' }); return res.end('<script src="/a.js"></script><script src="/b.js"></script>'); }
    if (req.url === '/hook') { let b = ''; req.on('data', c => b += c); req.on('end', () => { hooks.push(JSON.parse(b).text); res.end('ok'); }); return; }
    if (req.url === '/b.js' && down) { res.writeHead(500); return res.end(); }
    res.writeHead(200, { 'content-type': 'application/javascript' }); res.end('run()');
  });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${srv.address().port}`;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sw-health-'));
  try {
    assert.strictEqual((await run(['init', base + '/', '--allow-private', '--strict'], dir)).status, 0);
    let r = await run(['check', '--json', '--state', 'st.json'], dir);
    assert.strictEqual(r.status, 0, r.stderr);
    let j = JSON.parse(r.stdout);
    assert.deepStrictEqual(j.findings, []);
    assert.strictEqual(j.health.complete, true);
    assert.deepStrictEqual(j.health.scripts, { read: 2, total: 2 });
    assert.strictEqual(j.health.rules, 'strict');
    assert.strictEqual(j.health.incomplete_since, null);

    down = true;
    r = await run(['check', '--json', '--state', 'st.json', '--webhook', base + '/hook'], dir);
    assert.strictEqual(r.status, 3);
    j = JSON.parse(r.stdout);
    assert.strictEqual(j.health.complete, false);
    assert.deepStrictEqual(j.health.scripts, { read: 1, total: 2 });
    const since = j.health.incomplete_since;
    assert.ok(since);
    assert.match(hooks[hooks.length - 1], /Read 1 of 1 page\(s\) and 1 of 2 script\(s\)/);
    // A second incomplete run keeps the first time.
    r = await run(['check', '--json', '--state', 'st.json'], dir);
    assert.strictEqual(JSON.parse(r.stdout).health.incomplete_since, since);
    r = await run(['status', '--state', 'st.json'], dir);
    assert.strictEqual(r.status, 0);
    assert.match(r.stdout, /incomplete since/);
    assert.match(r.stdout, /1 page\(s\), 2 script\(s\), strict rules/);
    // A complete run clears it, and the text output carries the line.
    down = false;
    r = await run(['check', '--state', 'st.json'], dir);
    assert.strictEqual(r.status, 0);
    assert.match(r.stdout, /Read 1 of 1 page\(s\) and 2 of 2 script\(s\), strict rules/);
    assert.ok(!JSON.parse(fs.readFileSync(path.join(dir, 'st.json'), 'utf8')).incomplete_since);

    r = await run(['doctor', '--json'], dir);
    j = JSON.parse(r.stdout);
    assert.strictEqual(j.ok, true, r.stdout);
    assert.ok(j.checks.some(c => /answers \(200/.test(c.what)));
    r = await run(['doctor', '--lock', 'missing.json'], dir);
    assert.strictEqual(r.status, 2);
    assert.match(r.stdout, /FAIL {2}no lock file/);
  } finally { srv.close(); fs.rmSync(dir, { recursive: true, force: true }); }
});
