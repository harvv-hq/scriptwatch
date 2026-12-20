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
for (const [a, b] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.168.0.0', 16], ['198.18.0.0', 15], ['224.0.0.0', 3]]) PRIVATE.addSubnet(a, b, 'ipv4');
for (const [a, b] of [['::', 128], ['::1', 128], ['fc00::', 7], ['fe80::', 10], ['ff00::', 8]]) PRIVATE.addSubnet(a, b, 'ipv6');

async function privateAddress(host) {
  const h = host.replace(/^\[|\]$/g, '');
  let addrs;
  if (net.isIP(h)) addrs = [{ address: h, family: net.isIP(h) }];
  else { try { addrs = await dns.lookup(h, { all: true }); } catch (_) { return null; } }
  for (const a of addrs) {
    // IPv4 written as IPv6 (::ffff:10.0.0.1) is judged as the IPv4 address.
    // (A BlockList rule for ::ffff:0:0/96 would match every IPv4 address.)
    const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/i.exec(a.address);
    const addr = mapped ? mapped[1] : a.address;
    const fam = net.isIP(addr) === 6 ? 'ipv6' : 'ipv4';
    if (PRIVATE.check(addr, fam)) return addr;
  }
  return null;
}
// Large single-page apps ship one script over 5 MB (seen on a public store, 2026-12-20).
const MAX_BYTES = 16 * 1024 * 1024;
const MAX_REDIRECTS = 5;

async function readCapped(res, max) {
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
  const doFetch = opts.fetchImpl || fetch;
  let current = url;
  try { opts = { ...opts, startedHttps: new URL(url).protocol === 'https:' }; } catch (_) {}
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    let u;
    try { u = new URL(current); } catch (_) { return { ok: false, error: 'bad_url', url: current }; }
    if (u.protocol !== 'https:' && u.protocol !== 'http:') return { ok: false, error: 'not_http', url: current };
    if (hop > 0 && opts.startedHttps && u.protocol === 'http:') return { ok: false, error: 'redirect_to_http', url: current };
    const priv = !opts.allowPrivate && await privateAddress(u.hostname);
    if (priv) return { ok: false, error: /^198\.1[89]\./.test(priv) ? `private_address ${priv}: a proxy or VPN app on this machine answers for this site ("fake IP" mode); run on GitHub, or turn that off` : 'private_address', url: current };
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

module.exports = { fetchText, privateAddress, DEFAULT_UA };
