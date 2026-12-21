'use strict';
// A proxy on this machine that every connection Chrome makes in browser mode goes through. Request
// interception sees page requests but not WebSockets, and not what a worker opens; this sees all
// of them. It resolves each host itself, refuses one that resolves to a private address, and
// connects to the address it checked (so a name cannot resolve to a public address for the check
// and a private one for the connection).
const http = require('http');
const net = require('net');
const dns = require('dns').promises;
const { privateAddress } = require('./fetch');

async function resolveChecked(host, allow) {
  const h = host.replace(/^\[|\]$/g, '');
  if (allow && allow(host)) return { address: h };
  if (await privateAddress(h)) return { refused: true };
  if (net.isIP(h)) return { address: h };
  try {
    const all = await dns.lookup(h, { all: true });
    for (const a of all) if (await privateAddress(a.address)) return { refused: true };
    return all.length ? { address: all[0].address } : { refused: true };
  } catch (_) { return { refused: true }; }
}

function splitHostPort(s, def) {
  const m = /^\[([^\]]+)\](?::(\d+))?$/.exec(s) || /^([^:]+)(?::(\d+))?$/.exec(s);
  return m ? { host: m[1], port: Number(m[2] || def) } : null;
}

// Starts the proxy. `allow(hostPort)` lets a test reach its own local server. Returns
// { port, refused: [host...], close() }.
async function startGuardProxy({ allow } = {}) {
  const refused = [];
  const ok = (hp) => allow && allow(hp);
  const server = http.createServer(async (req, res) => {
    let u;
    try { u = new URL(req.url); } catch (_) { res.writeHead(400); return res.end(); }
    if (u.protocol !== 'http:') { res.writeHead(400); return res.end(); }
    const port = Number(u.port || 80);
    const r = await resolveChecked(u.hostname, () => ok(`${u.hostname}:${port}`));
    if (r.refused) { refused.push(u.hostname); res.writeHead(403); return res.end(); }
    const headers = { ...req.headers };
    delete headers['proxy-connection'];
    const up = http.request({ host: r.address, port, method: req.method, path: u.pathname + u.search, headers, servername: u.hostname }, (ur) => { res.writeHead(ur.statusCode, ur.headers); ur.pipe(res); });
    up.on('error', () => { try { res.writeHead(502); res.end(); } catch (_) {} });
    req.pipe(up);
  });
  const tunnel = async (target, defPort, sock, head, firstBytes) => {
    const t = splitHostPort(target, defPort);
    if (!t) { sock.end('HTTP/1.1 400 Bad Request\r\n\r\n'); return; }
    const r = await resolveChecked(t.host, () => ok(`${t.host}:${t.port}`));
    if (r.refused) { refused.push(t.host); sock.end('HTTP/1.1 403 Forbidden\r\n\r\n'); return; }
    const up = net.connect(t.port, r.address, () => {
      if (firstBytes) up.write(firstBytes); else sock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head && head.length) up.write(head);
      up.pipe(sock); sock.pipe(up);
    });
    up.on('error', () => sock.destroy());
    sock.on('error', () => up.destroy());
  };
  // HTTPS and WebSockets (ws:// and wss://) arrive as CONNECT.
  server.on('connect', (req, sock, head) => tunnel(req.url, 443, sock, head, null));
  // A plain ws:// upgrade sent to the proxy as an absolute URL.
  server.on('upgrade', (req, sock, head) => {
    let u; try { u = new URL(req.url); } catch (_) { return sock.destroy(); }
    const lines = [`${req.method} ${u.pathname}${u.search} HTTP/1.1`];
    for (let i = 0; i < req.rawHeaders.length; i += 2) if (!/^proxy-/i.test(req.rawHeaders[i])) lines.push(`${req.rawHeaders[i]}: ${req.rawHeaders[i + 1]}`);
    tunnel(u.host, 80, sock, head, lines.join('\r\n') + '\r\n\r\n');
  });
  server.on('clientError', (e, sock) => sock.destroy());
  await new Promise((res, rej) => { server.once('error', rej); server.listen(0, '127.0.0.1', res); });
  return { port: server.address().port, refused, close: () => new Promise(r => { server.close(() => r()); setTimeout(r, 500); }) };
}

module.exports = { startGuardProxy };
