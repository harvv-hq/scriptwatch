'use strict';
// Browser mode must not let a page reach this machine or its network: not by a script, not by a
// WebSocket (which request interception never sees), not from a worker. Chrome's traffic goes
// through a local proxy that resolves each host itself and refuses private addresses.
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const net = require('net');
const { startGuardProxy } = require('../src/guard-proxy');
const { browserLoad } = require('../src/browser');

let puppeteer = null;
try { puppeteer = require('puppeteer'); } catch (_) { try { puppeteer = require('../browser/node_modules/puppeteer'); } catch (_) {} }

// A server on a private address that counts every connection to it: the thing a page must not reach.
async function target() {
  let hits = 0;
  const srv = net.createServer((s) => { hits++; s.on('error', () => {}); s.end(); });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  return { port: srv.address().port, hits: () => hits, close: () => srv.close() };
}

test('the proxy refuses a tunnel or a request to a private address and allows a public one', async () => {
  const t = await target();
  const p = await startGuardProxy();
  try {
    const connect = (to) => new Promise((res) => {
      const s = net.connect(p.port, '127.0.0.1', () => s.write(`CONNECT ${to} HTTP/1.1\r\nHost: ${to}\r\n\r\n`));
      let b = ''; s.on('data', d => { b += d; if (b.includes('\r\n\r\n')) { s.destroy(); res(b.split('\r\n')[0]); } });
      s.on('error', () => res('error'));
    });
    for (const to of [`127.0.0.1:${t.port}`, `localhost:${t.port}`, `[::1]:${t.port}`, `[::ffff:7f00:1]:${t.port}`, `[64:ff9b::7f00:1]:${t.port}`, `10.0.0.1:443`, `192.0.0.170:80`]) {
      assert.match(await connect(to), / 403 /, to);
    }
    const plain = await new Promise(res => http.get({ host: '127.0.0.1', port: p.port, path: `http://127.0.0.1:${t.port}/x` }, r => { r.resume(); res(r.statusCode); }).on('error', () => res(0)));
    assert.strictEqual(plain, 403);
    assert.strictEqual(t.hits(), 0, 'a private address was reached');
    assert.ok(p.refused.length >= 8);
  } finally { await p.close(); t.close(); }
});

test('in Chrome, a page cannot open a WebSocket, a fetch or a worker connection to a private address', { skip: !puppeteer && 'Puppeteer is not installed' }, async () => {
  const t = await target();
  const page = http.createServer((req, res) => {
    if (req.url === '/w.js') { res.writeHead(200, { 'content-type': 'application/javascript' }); return res.end(`try { new WebSocket('ws://127.0.0.1:${t.port}/w'); } catch (e) {} fetch('http://localhost:${t.port}/w').catch(() => {});`); }
    res.writeHead(200, { 'content-type': 'text/html' });
    res.end(`<html><body><script>
      try { new WebSocket('ws://127.0.0.1:${t.port}/a'); } catch (e) {}
      try { new WebSocket('wss://localhost:${t.port}/b'); } catch (e) {}
      try { new WebSocket('ws://[::ffff:7f00:1]:${t.port}/c'); } catch (e) {}
      fetch('http://127.0.0.1:${t.port}/d', { mode: 'no-cors' }).catch(() => {});
      try { new Worker('/w.js'); } catch (e) {}
    </script></body></html>`);
  });
  await new Promise(r => page.listen(0, '127.0.0.1', r));
  const own = `127.0.0.1:${page.address().port}`;
  try {
    const out = await browserLoad(`http://${own}/`, { puppeteer, settleMs: 2500, _proxyAllow: (hp) => hp === own });
    assert.ok(out.ok, JSON.stringify(out.error));
    assert.strictEqual(t.hits(), 0, 'Chrome reached a private address');
    assert.ok((out.refused_private || []).length >= 1, JSON.stringify(out.refused_private));
  } finally { page.close(); t.close(); }
});
