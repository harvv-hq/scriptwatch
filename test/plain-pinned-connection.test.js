'use strict';
// Plain mode connects to the address it checked. Before 0.4.5 it checked a name and then let
// fetch() resolve the name again, so an answer that changed in between got through.
const test = require('node:test');
const assert = require('node:assert');
const net = require('net');
const { fetchText } = require('../src/fetch');

test('a name whose connection lookup answers with a private address is refused, and nothing connects', async () => {
  let hits = 0;
  const srv = net.createServer((s) => { hits++; s.end('HTTP/1.1 200 OK\r\ncontent-length: 2\r\n\r\nok'); });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const port = srv.address().port;
  try {
    // The name does not resolve for the early check (so it passes), and the lookup the
    // connection uses answers 127.0.0.1: the shape of an answer that changed in between.
    const r = await fetchText(`http://rebind.invalid:${port}/x`, { _lookup: (h, o, cb) => cb(null, [{ address: '127.0.0.1', family: 4 }]) });
    assert.strictEqual(r.ok, false);
    assert.match(r.error, /private_address/);
    assert.strictEqual(hits, 0, 'connected to a private address');
    // Allowed, the same lookup does connect: the test can see a connection.
    const ok = await fetchText(`http://rebind.invalid:${port}/x`, { allowPrivate: true, _lookup: (h, o, cb) => cb(null, [{ address: '127.0.0.1', family: 4 }]) });
    assert.strictEqual(ok.ok, true, JSON.stringify(ok.error));
    assert.strictEqual(ok.body.toString(), 'ok');
    assert.strictEqual(hits, 1);
  } finally { srv.close(); }
});

test('gzip and brotli bodies are decoded, and the size cap holds', async () => {
  const zlib = require('zlib');
  const http = require('http');
  const srv = http.createServer((req, res) => {
    const body = Buffer.from('x'.repeat(5000));
    if (req.url === '/br') { res.writeHead(200, { 'content-encoding': 'br' }); return res.end(zlib.brotliCompressSync(body)); }
    if (req.url === '/gz') { res.writeHead(200, { 'content-encoding': 'gzip' }); return res.end(zlib.gzipSync(body)); }
    res.writeHead(200); res.end(body);
  });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const b = `http://127.0.0.1:${srv.address().port}`;
  try {
    for (const p of ['/br', '/gz', '/plain']) {
      const r = await fetchText(b + p, { allowPrivate: true });
      assert.strictEqual(r.ok, true, p); assert.strictEqual(r.body.length, 5000, p);
    }
    const big = await fetchText(b + '/plain', { allowPrivate: true, maxBytes: 1000 });
    assert.strictEqual(big.ok, false); assert.match(big.error, /larger than/);
  } finally { srv.close(); }
});
