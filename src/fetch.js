'use strict';
// Downloads a page or a script the way a browser would ask for it.
// Redirects are followed by hand (at most 5), every body is capped, and
// nothing is ever run.

const dns = require('dns').promises;
const net = require('net');

const DEFAULT_UA = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36';

// A page we read can name any address. Refuse the ones that reach the machine
// running the check or its network (cloud metadata, localhost, the office LAN)
// unless the person asked for it with --allow-private.
const PRIVATE = new net.BlockList();
for (const [a, b] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 3]]) PRIVATE.addSubnet(a, b, 'ipv4');
// 64:ff9b:1::/48 is NAT64 for a local network only (RFC 8215).
for (const [a, b] of [['::', 128], ['::1', 128], ['64:ff9b:1::', 48], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8]]) PRIVATE.addSubnet(a, b, 'ipv6');

// The IPv4 address inside an IPv6 one: ::ffff:a.b.c.d (IPv4 written as IPv6) and 64:ff9b::/96
// (NAT64, RFC 6052). Both are judged as the IPv4 address they carry. Blocking 64:ff9b::/96 whole
// would refuse every public site on an IPv6-only network with DNS64, which answers with it.
function embeddedV4(addr) {
  if (net.isIP(addr) !== 6) return null;
  const sa = new net.SocketAddress({ address: addr, family: 'ipv6' }).address;
  const parts = expand(sa);
  if (!parts) return null;
  const mapped = parts.slice(0, 5).every(x => x === 0) && parts[5] === 0xffff;
  const nat64 = parts[0] === 0x64 && parts[1] === 0xff9b && parts.slice(2, 6).every(x => x === 0);
  if (!mapped && !nat64) return null;
  return [parts[6] >> 8, parts[6] & 255, parts[7] >> 8, parts[7] & 255].join('.');
}
function expand(a) {
  let s = a.toLowerCase();
  const v4 = /(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(s);
  if (v4) s = s.slice(0, v4.index) + ((+v4[1] << 8) | +v4[2]).toString(16) + ':' + ((+v4[3] << 8) | +v4[4]).toString(16);
  const [head, tail] = s.split('::');
  const h = head ? head.split(':') : [], t = tail !== undefined && tail ? tail.split(':') : [];
  const fill = s.includes('::') ? 8 - h.length - t.length : 0;
  const all = [...h, ...Array(fill).fill('0'), ...t].map(x => parseInt(x, 16));
  return all.length === 8 && all.every(x => x >= 0 && x <= 0xffff) ? all : null;
}

async function privateAddress(host) {
  const h = host.replace(/^\[|\]$/g, '');
  let addrs;
  if (net.isIP(h)) addrs = [{ address: h, family: net.isIP(h) }];
  else { try { addrs = await dns.lookup(h, { all: true }); } catch (_) { return null; } }
  for (const a of addrs) {
    // (A BlockList rule for ::ffff:0:0/96 would match every IPv4 address.)
    const addr = embeddedV4(a.address) || a.address;
    const fam = net.isIP(addr) === 6 ? 'ipv6' : 'ipv4';
    if (PRIVATE.check(addr, fam)) return addr;
  }
  return null;
}
// Large single-page apps ship one script over 5 MB (seen on a public store, 2026-12-20).
const MAX_BYTES = 16 * 1024 * 1024;
const MAX_REDIRECTS = 5;

// A download that connects to the address it checked. fetch() resolves the name again when it
// connects, so a name that answers with a public address for the check and a private one for the
// connection would get through; here the check is the lookup the connection itself uses.
function checkedLookup(opts) {
  const resolve = opts._lookup || ((h, o, cb) => require('dns').lookup(h, o, cb));
  return (hostname, o, cb) => {
    resolve(hostname, { all: true }, (err, addrs) => {
      if (err) return cb(err);
      const list = (Array.isArray(addrs) ? addrs : [{ address: addrs, family: net.isIP(addrs) }]);
      if (!opts.allowPrivate) {
        for (const a of list) {
          const v4 = embeddedV4(a.address) || a.address;
          if (PRIVATE.check(v4, net.isIP(v4) === 6 ? 'ipv6' : 'ipv4')) { const e = new Error(privateMessage(v4)); e.code = 'private_address'; e.refused = v4; return cb(e); }
        }
      }
      if (!list.length) { const e = new Error('no address'); e.code = 'ENOTFOUND'; return cb(e); }
      if (o && o.all) return cb(null, list.map(a => ({ address: a.address, family: a.family || net.isIP(a.address) })));
      return cb(null, list[0].address, list[0].family || net.isIP(list[0].address));
    });
  };
}

// Connections are kept open and reused for the same host, as fetch() does. A pooled connection was
// checked when it was opened, and the two pools (private allowed or not) are never shared.
const AGENTS = {};
function agentFor(protocol, opts) {
  const k = protocol + (opts.allowPrivate ? 'p' : '') + (opts._lookup ? 't' : '');
  if (opts._lookup) return false;
  if (!AGENTS[k]) { const m = protocol === 'https:' ? require('https') : require('http'); AGENTS[k] = new m.Agent({ keepAlive: true, maxSockets: 8, timeout: 30000 }); }
  return AGENTS[k];
}

function pinnedFetch(href, init, opts) {
  return new Promise((resolve, reject) => {
    const u = new URL(href);
    const mod = u.protocol === 'https:' ? require('https') : require('http');
    const zlib = require('zlib');
    const req = mod.request({
      protocol: u.protocol, hostname: u.hostname.replace(/^\[|\]$/g, ''), port: u.port || undefined, path: u.pathname + u.search, method: 'GET',
      headers: { ...init.headers, 'Accept-Encoding': 'gzip, deflate, br' }, lookup: checkedLookup(opts), agent: agentFor(u.protocol, opts),
    }, (res) => {
      const headers = new Headers();
      for (const [k, v] of Object.entries(res.headers)) headers.set(k, Array.isArray(v) ? v.join(', ') : String(v));
      const enc = String(res.headers['content-encoding'] || '').toLowerCase();
      const stream = enc === 'gzip' ? res.pipe(zlib.createGunzip()) : enc === 'br' ? res.pipe(zlib.createBrotliDecompress()) : enc === 'deflate' ? res.pipe(zlib.createInflate()) : res;
      resolve({
        status: res.statusCode, headers,
        // Read with a cap, as readCapped does for fetch().
        _read: (max) => new Promise((ok, bad) => {
          const chunks = []; let total = 0;
          stream.on('data', (c) => { total += c.length; if (total > max) { req.destroy(); bad(new Error(`larger than ${Math.round(max / 1048576)} MB`)); } else chunks.push(c); });
          stream.on('end', () => ok(Buffer.concat(chunks)));
          stream.on('error', bad);
        }),
        arrayBuffer: () => new Promise((ok) => { stream.resume(); stream.on('end', () => ok(new ArrayBuffer(0))); stream.on('error', () => ok(new ArrayBuffer(0))); }),
      });
    });
    const timer = setTimeout(() => { const e = new Error('timeout'); e.name = 'TimeoutError'; req.destroy(e); }, opts.timeoutMs || 15000);
    req.on('error', (e) => { clearTimeout(timer); reject(e.name === 'TimeoutError' ? e : Object.assign(e, { cause: { code: e.code } })); });
    req.on('close', () => clearTimeout(timer));
    req.end();
  });
}

// 198.18.0.0/15 and 192.0.0.0/24 for a public name: a proxy, VPN or filtering app on this machine
// answers for it. Refused all the same; the message says why.
function privateMessage(addr) {
  return addr && /^(198\.1[89]|192\.0\.0)\./.test(addr) ? `private_address ${addr}: a proxy, VPN or filtering app on this machine answers for this site; run on GitHub, or turn that off` : 'private_address';
}

async function readCapped(res, max) {
  if (res._read) return res._read(max);
  const reader = res.body && res.body.getReader ? res.body.getReader() : null;
  if (!reader) return Buffer.from(await res.arrayBuffer()).subarray(0, max);
  const chunks = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > max) { try { await reader.cancel(); } catch (_) {} throw new Error(`larger than ${Math.round(max / 1048576)} MB`); }
    chunks.push(Buffer.from(value));
  }
  return Buffer.concat(chunks);
}

/**
 * fetchText(url, { userAgent, accept, timeoutMs, fetchImpl, referer })
 * -> { ok, status, url (final), contentType, body (Buffer), error }
 */
async function fetchText(url, opts = {}) {
  const doFetch = opts.fetchImpl || ((href, init) => pinnedFetch(href, init, opts));
  let current = url;
  try { opts = { ...opts, startedHttps: new URL(url).protocol === 'https:' }; } catch (_) {}
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    let u;
    try { u = new URL(current); } catch (_) { return { ok: false, error: 'bad_url', url: current }; }
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return { ok: false, error: 'not_http', url: current };
    if (hop > 0 && opts.startedHttps && u.protocol === 'http:') return { ok: false, error: 'redirect_to_http', url: current };
    const priv = !opts.allowPrivate && await privateAddress(u.hostname);
    if (priv) return { ok: false, error: privateMessage(priv), url: current };
    let res;
    for (let attempt = 0; ; attempt++) {
    try {
      res = await doFetch(u.href, {
        redirect: 'manual',
        headers: {
          'User-Agent': opts.userAgent || DEFAULT_UA,
          Accept: opts.accept || '*/*',
          'Accept-Language': 'en-US,en;q=0.9',
          ...(opts.referer ? { Referer: opts.referer } : {}),
        },
        signal: AbortSignal.timeout(opts.timeoutMs || 15000),
      });
    } catch (e) {
      if (e.code === 'private_address' || (e.cause && e.cause.code === 'private_address')) return { ok: false, error: privateMessage(e.refused), url: u.href };
      return { ok: false, error: e.name === 'TimeoutError' ? 'timeout' : (e.cause && e.cause.code) || e.message, url: u.href };
    }
    // A store that rate-limits a burst of downloads (429) or is briefly busy
    // (503) is asked again, at most twice, waiting what it asks for (up to 10 s).
    if ((res.status === 429 || res.status === 503) && attempt < 2 && !opts.noRetry) {
      const ra = Number(res.headers.get('retry-after'));
      try { await res.arrayBuffer(); } catch (_) {}
      await new Promise(rs => setTimeout(rs, Math.min(10, ra > 0 ? ra : 1.5 * 2 ** attempt) * 1000));
      continue;
    }
    break;
    }
    if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
      current = new URL(res.headers.get('location'), u).href;
      continue;
    }
    let body;
    try { body = await readCapped(res, opts.maxBytes || MAX_BYTES); } catch (e) { return { ok: false, status: res.status, error: e.message, url: u.href }; }
    const csp = { header: res.headers.get('content-security-policy'), report_only: res.headers.get('content-security-policy-report-only') };
    const headers = {};
    for (const [k, v] of res.headers) headers[k.toLowerCase()] = v;
    return { ok: res.status >= 200 && res.status < 300, status: res.status, url: u.href, contentType: res.headers.get('content-type') || '', csp, headers, body };
  }
  return { ok: false, error: 'too_many_redirects', url: current };
}

module.exports = { fetchText, privateAddress, embeddedV4, DEFAULT_UA };
