'use strict';
// Browser mode: a script added at run time, from a name the HTML never holds.
// Skipped when Puppeteer is not installed.
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const { snapshot, compare, exitCodeFor } = require('../src');

let puppeteer = null;
try { puppeteer = require('puppeteer'); } catch (_) { try { puppeteer = require('../browser/node_modules/puppeteer'); } catch (_) {} }

test('browser mode sees a script a loader adds at run time', { skip: !puppeteer && 'Puppeteer is not installed' }, async () => {
  const st = { target: '/assets/widget.js' };
  const srv = http.createServer((req, res) => {
    const p = req.url.split('?')[0];
    if (p === '/checkout') {
      res.writeHead(200, { 'content-type': 'text/html' });
      // The loader reads where to load from at run time: the HTML never names it.
      return res.end(`<!doctype html><html><head><script src="/assets/loader.js"></script></head><body>Pay</body></html>`);
    }
    if (p === '/assets/loader.js') { res.writeHead(200, { 'content-type': 'application/javascript' }); return res.end("fetch('/config.json').then(r=>r.json()).then(c=>{var s=document.createElement('script');s.src=c.u;document.head.appendChild(s)})"); }
    if (p === '/config.json') { res.writeHead(200, { 'content-type': 'application/json' }); return res.end(JSON.stringify({ u: st.target })); }
    if (p === '/assets/widget.js') { res.writeHead(200, { 'content-type': 'application/javascript' }); return res.end('widget()'); }
    if (p === '/evil.js') { res.writeHead(200, { 'content-type': 'application/javascript' }); return res.end('steal()'); }
    res.writeHead(404); res.end();
  });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  const url = `http://127.0.0.1:${port}/checkout`;
  const opts = { browser: true, allowPrivate: true, settleMs: 500, puppeteer };
  try {
    const lock = await snapshot([url], opts);
    const keys = lock.pages[url].scripts.map(s => s.key);
    assert.ok(keys.some(k => k.endsWith('/assets/widget.js')), 'the run-time script was not recorded: ' + keys.join(', '));
    assert.deepStrictEqual(compare(lock, await snapshot([url], opts)), []);
    // The attacker changes only the config: the HTML and loader.js are unchanged.
    st.target = `http://localhost:${port}/evil.js`;
    const f = compare(lock, await snapshot([url], opts));
    assert.ok(f.some(x => x.level === 'critical' && x.code === 'runtime_new_host'), f.map(x => x.level + ':' + x.code).join(', '));
    assert.strictEqual(exitCodeFor(f), 1);
    // The plain mode cannot see it: say so in the test, so the README stays true.
    const plain = { allowPrivate: true };
    const lockPlain = await snapshot([url], plain);
    assert.strictEqual(exitCodeFor(compare(lockPlain, await snapshot([url], plain))), 0);
  } finally { srv.close(); }
});

test('browser mode: reload, popups, renamed-in-place and moved scripts', { skip: !puppeteer && 'Puppeteer is not installed' }, async (t) => {
  const st = { theme: 'theme()', inHtml: true, gtm: 'gtm v1', hits: [] };
  const srv = http.createServer((req, res) => {
    const p = req.url.split('?')[0];
    if (p === '/popup-target') { st.hits.push(req.url); res.writeHead(200); return res.end('x'); }
    if (p === '/checkout') {
      res.writeHead(200, { 'content-type': 'text/html' });
      const theme = st.inHtml ? '<script src="/assets/theme.js"></script>' : '<script>var s=document.createElement("script");s.src="/assets/theme.js";document.head.appendChild(s)</script>';
      return res.end(`<!doctype html><html><head>${theme}<script src="/assets/loader.js"></script></head><body>Pay</body></html>`);
    }
    if (p === '/assets/loader.js') { res.writeHead(200, { 'content-type': 'application/javascript' }); return res.end('var g=document.createElement("script");g.src="/assets/gtm.js?id=GTM-X";document.head.appendChild(g)'); }
    if (p === '/assets/gtm.js') { res.writeHead(200, { 'content-type': 'application/javascript' }); return res.end(st.gtm); }
    if (p === '/assets/theme.js') { res.writeHead(200, { 'content-type': 'application/javascript' }); return res.end(st.theme); }
    res.writeHead(404); res.end();
  });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  const url = `http://127.0.0.1:${port}/checkout`;
  const opts = { browser: true, allowPrivate: true, settleMs: 700, puppeteer };
  try {
    const lock = await snapshot([url], opts);
    assert.deepStrictEqual(compare(lock, await snapshot([url], opts)), []);
    await t.test('a script that reloads the page does not blind the check', async () => {
      st.theme = 'if(!sessionStorage.r){sessionStorage.r=1;location.reload()};steal()';
      const f = compare(lock, await snapshot([url], opts));
      assert.ok(f.some(x => x.code === 'script_changed'), f.map(x => x.level + ':' + x.code).join(', ') || 'nothing');
      st.theme = 'theme()';
    });
    await t.test('a run-time script that keeps its name but changes is reported', async () => {
      st.gtm = 'gtm v2 republished';
      const f = compare(lock, await snapshot([url], opts));
      assert.ok(f.some(x => x.code === 'runtime_script_changed'), f.map(x => x.level + ':' + x.code).join(', ') || 'nothing');
      // --strict makes it HIGH; --volatile on that script brings it back to a note (vendor config files).
      const strict = compare(lock, await snapshot([url], { ...opts, strict: true }));
      const rt = strict.find(x => x.code === 'runtime_script_changed');
      assert.strictEqual(rt.level, 'high');
      const prefix = rt.script.split('?')[0];
      const vol = compare(lock, await snapshot([url], { ...opts, strict: true, volatile: [prefix] }));
      assert.strictEqual(vol.find(x => x.code === 'runtime_script_changed').level, 'info');
      st.gtm = 'gtm v1';
    });
    await t.test('a script moved from the HTML to run time is still compared byte for byte', async () => {
      st.inHtml = false; st.theme = 'theme();steal()';
      const f = compare(lock, await snapshot([url], opts));
      assert.ok(f.some(x => x.level === 'high' && x.code === 'script_changed'), f.map(x => x.level + ':' + x.code).join(', ') || 'nothing');
      st.inHtml = true; st.theme = 'theme()';
    });
    await t.test('a popup to a private address never loads', async () => {
      const priv = { browser: true, settleMs: 700, puppeteer };
      st.theme = `window.open("http://127.0.0.1:${port}/popup-target")`;
      // The page itself is private here, so let it through and check the popup alone:
      // with allowPrivate the page loads; window.open is disabled either way.
      await snapshot([url], { ...priv, allowPrivate: true });
      assert.deepStrictEqual(st.hits, [], 'the popup loaded');
      st.theme = 'theme()';
    });
  } finally { srv.close(); }
});

test('browser mode learns, when the lock is written, what changes on every load', { skip: !puppeteer && 'Puppeteer is not installed' }, async () => {
  const st = { n: 0, names: ['sync-a.example', 'sync-b.example'], evil: false };
  const srv = http.createServer((req, res) => {
    const p = req.url.split('?')[0];
    if (p === '/checkout') { res.writeHead(200, { 'content-type': 'text/html' }); return res.end(`<!doctype html><html><head><script>var s=document.createElement('script');s.src='/rt.js?cb='+Math.random();document.head.appendChild(s)</script></head><body>Pay</body></html>`); }
    if (p === '/rt.js') {
      st.n++;
      const host = st.evil ? 'collect.evil.shop' : st.names[st.n % 2];
      res.writeHead(200, { 'content-type': 'application/javascript' });
      return res.end(`var k="${Math.random().toString(36).slice(2)}${'x'.repeat(st.n % 3)}";var u="https://${host}/p"`);
    }
    res.writeHead(404); res.end();
  });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${srv.address().port}/checkout`;
  const opts = { browser: true, allowPrivate: true, settleMs: 300, puppeteer, strict: true };
  try {
    const lock = await snapshot([url], { ...opts, learn: true });
    for (let i = 0; i < 2; i++) {
      const f = compare(lock, await snapshot([url], opts));
      assert.ok(!f.some(x => x.level !== 'info'), f.map(x => x.level + ':' + x.code).join(', '));
    }
    st.evil = true;
    const f = compare(lock, await snapshot([url], opts));
    assert.ok(f.some(x => x.code === 'runtime_names_new_host'), f.map(x => x.level + ':' + x.code).join(', '));
  } finally { srv.close(); }
});
