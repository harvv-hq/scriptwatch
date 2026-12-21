'use strict';
// What the second round of outside reviews found in 0.2.0 (2026-12-20), kept as tests.
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const { execFile } = require('child_process');
const { snapshot, compare, exitCodeFor } = require('../src');

const st = {};
const reset = () => Object.assign(st, { wid: 'CABCDEFGHIJ1234567890', csp: null, hsts: 'max-age=31536000; includeSubDomains', pp: 'camera=(), payment=(self)', appStatus: 200, app: 'app()' });
const server = () => new Promise(r => {
  const srv = http.createServer((req, res) => {
    const p = req.url.split('?')[0];
    if (p === '/checkout') {
      const h = { 'content-type': 'text/html' };
      if (st.csp) h['content-security-policy'] = st.csp;
      if (st.hsts) h['strict-transport-security'] = st.hsts;
      if (st.pp) h['permissions-policy'] = st.pp;
      res.writeHead(200, h);
      // A session id that is new on every load, and an account id that is not.
      const sess = crypto.randomBytes(12).toString('hex') + '9z';
      return res.end(`<script src="/assets/app.js"></script><script src="/w.js?wid=${st.wid}&jsession=${sess}"></script>`);
    }
    if (p === '/assets/app.js') { res.writeHead(st.appStatus); return res.end(st.app); }
    if (p === '/w.js') { res.writeHead(200); return res.end('widget()'); }
    res.writeHead(404); res.end();
  });
  srv.listen(0, '127.0.0.1', () => r({ srv, url: `http://127.0.0.1:${srv.address().port}/checkout` }));
});
const P = { allowPrivate: true };
const codes = (f) => f.map(x => x.level + ':' + x.code);

test('second review: headers, a new CSP, unlisted ids, exit 3', async (t) => {
  reset();
  const { srv, url } = await server();
  try {
    const lock = await snapshot([url], P);
    assert.ok(lock.pages[url].varying_params.includes('jsession'), JSON.stringify(lock.pages[url].varying_params));
    assert.deepStrictEqual(compare(lock, await snapshot([url], P)), [], 'a new session id on every load raised something');

    await t.test('a CSP added to a page that had none, naming a new website, fails the build', async () => {
      reset(); st.csp = "script-src 'self' https://evil.example";
      const f = compare(lock, await snapshot([url], P));
      assert.ok(codes(f).includes('high:csp_allows_new_host'), codes(f).join(','));
      assert.strictEqual(exitCodeFor(f), 1);
    });
    await t.test('a CSP added that names only the page itself is a note', async () => {
      reset(); st.csp = "default-src 'self'";
      assert.strictEqual(exitCodeFor(compare(lock, await snapshot([url], P))), 0);
    });
    await t.test('Strict-Transport-Security removed: HIGH', async () => {
      reset(); st.hsts = null;
      assert.ok(codes(compare(lock, await snapshot([url], P))).includes('high:header_changed'));
    });
    await t.test('Permissions-Policy loosened: HIGH', async () => {
      reset(); st.pp = 'camera=*, payment=*';
      assert.ok(codes(compare(lock, await snapshot([url], P))).includes('high:header_changed'));
    });
    await t.test('an account id under a name scriptwatch does not know (?wid=) swapped: HIGH', async () => {
      reset(); st.wid = 'CZZZZZZZZZZ9999999999';
      const f = compare(lock, await snapshot([url], P));
      assert.deepStrictEqual(codes(f), ['high:script_id_changed']);
    });
    await t.test('a script that cannot be read is exit 3, not a finding', async () => {
      reset(); st.appStatus = 503;
      const f = compare(lock, await snapshot([url], P));
      assert.deepStrictEqual(codes(f), ['high:script_not_checked']);
      assert.strictEqual(exitCodeFor(f), 3);
    });
    await t.test('a real change and an unreadable script together: exit 1', async () => {
      reset(); st.appStatus = 503; st.wid = 'CZZZZZZZZZZ9999999999';
      assert.strictEqual(exitCodeFor(compare(lock, await snapshot([url], P))), 1);
    });
    await t.test('a lock written by 0.1.0 (version 2) still loads and says to accept', async () => {
      reset();
      const old = JSON.parse(JSON.stringify(lock));
      old.version = 2;
      for (const p of Object.values(old.pages)) { delete p.csp; delete p.headers; delete p.varying_params; delete p.read_twice; for (const s of p.scripts) delete s.masked; }
      const f = compare(old, await snapshot([url], P));
      assert.deepStrictEqual(codes(f), ['info:baseline_predates']);
    });
  } finally { srv.close(); }
});

test('the webhook hears once, then a reminder, then all clear', async () => {
  reset();
  const { srv, url } = await server();
  const got = [];
  // Only well-formed alerts are counted: an empty or stray request (a proxy, a
  // keep-alive probe) must not crash the catcher or the count (outside review, 0.2.1).
  const stray = [];
  const hook = http.createServer((req, res) => { let b = ''; req.on('data', c => { b += c; }); req.on('end', () => { try { const j = JSON.parse(b); if (j && typeof j.text === 'string') got.push(j.text); else stray.push(b); } catch (_) { stray.push(b); } res.end('ok'); }); });
  await new Promise(r => hook.listen(0, '127.0.0.1', r));
  const hookUrl = `http://127.0.0.1:${hook.address().port}/`;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sw-hook-'));
  const bin = path.join(__dirname, '..', 'bin', 'scriptwatch.js');
  const run = (...a) => new Promise(r => execFile(process.execPath, [bin, ...a], { cwd: dir }, (err, out, e) => r({ code: err ? err.code : 0, out: out + e })));
  try {
    assert.strictEqual((await run('init', url, '--allow-private')).code, 0);
    assert.strictEqual((await run('check', '--webhook', hookUrl)).code, 0);
    assert.strictEqual(got.length, 0, 'a clean first run sent something');
    st.app = 'changed()';
    assert.strictEqual((await run('check', '--webhook', hookUrl)).code, 1);
    assert.strictEqual(got.length, 1);
    assert.match(got[0], /1 new problem/);
    assert.match(got[0], /id [0-9a-f]{12}, first seen/);
    assert.strictEqual((await run('check', '--webhook', hookUrl)).code, 1, 'still red');
    assert.strictEqual(got.length, 1, 'the same open problem was sent again within the reminder time');
    assert.strictEqual((await run('check', '--webhook', hookUrl, '--remind-hours', '0')).code, 1);
    assert.strictEqual(got.length, 2);
    assert.match(got[1], /reminder: 1 problem/);
    st.app = 'app()';
    assert.strictEqual((await run('check', '--webhook', hookUrl)).code, 0);
    assert.strictEqual(got.length, 3);
    assert.match(got[2], /all clear/);
    assert.strictEqual((await run('check', '--webhook', hookUrl)).code, 0);
    assert.strictEqual(got.length, 3, 'all clear was sent twice');
  } finally { srv.close(); hook.close(); }
});

test('setup writes browser and strict into the workflow', async () => {
  reset();
  const { srv, url } = await server();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sw-setup-'));
  const bin = path.join(__dirname, '..', 'bin', 'scriptwatch.js');
  try {
    // --browser would need Chrome to record; the workflow text is what is checked here, so record plainly
    // and read what setup would write for both flags.
    const r = await new Promise(res => execFile(process.execPath, [bin, 'setup', url, '--allow-private', '--strict'], { cwd: dir }, (err, out, e) => res({ code: err ? err.code : 0, out: out + e })));
    assert.strictEqual(r.code, 0, r.out);
    const wf = fs.readFileSync(path.join(dir, '.github/workflows/scriptwatch.yml'), 'utf8');
    assert.match(wf, /strict: true/);
    assert.doesNotMatch(wf, /browser: true/);
    const { WORKFLOW } = require('../src/workflow');
    const both = WORKFLOW('l.json', { browser: true, strict: true }, { ref: 'v1.0.0', pinned: false, version: '1.0.0' });
    assert.strictEqual((both.match(/^ {10}browser: true$/mg) || []).length, 2, 'setup no longer carries --browser into both jobs');
    // The Action also turns browser mode on from the lock file.
    assert.match(fs.readFileSync(path.join(__dirname, '..', 'action.yml'), 'utf8'), /\.browser===true\?0:1/);
  } finally { srv.close(); }
});
