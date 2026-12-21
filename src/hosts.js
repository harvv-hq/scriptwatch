'use strict';
const TLDS = require('./tlds');
// Which hosts does a piece of JavaScript name? A skimmer has to send the card
// somewhere, and the usual tell is a script that starts naming a host it never
// named before. This finds plain "https://host" and "//host" text; code that
// builds the name from pieces will not be seen (see the README).

const PATH_CHARS = /[a-z0-9@._~%\/+-]/;

// Hosts that serve anyone's code or files: the package or bucket after the
// host is what is judged (cdn.jsdelivr.net/npm/pkg, storage.googleapis.com/bucket).
// The number is how many path segments name it.
const OPEN_CDN = { 'cdn.jsdelivr.net': 2, 'fastly.jsdelivr.net': 2, 'unpkg.com': 1, 'esm.sh': 1, 'cdn.skypack.dev': 1, 'raw.githubusercontent.com': 1,
  'gitcdn.link': 2, 'cdnjs.cloudflare.com': 3, 'cdn.statically.io': 2, 'rawcdn.githack.com': 1, 'raw.githack.com': 1, 'gist.githubusercontent.com': 1,
  'storage.googleapis.com': 1, 'storage.cloud.google.com': 1, 's3.amazonaws.com': 1, 'firebasestorage.googleapis.com': 3 };

// '@scope/pkg@1.2' keeps the scope and drops the version.
function pathKey(host, path) {
  const segs = OPEN_CDN[host];
  const parts = String(path).split('/').filter(Boolean).slice(0, segs).map(p => p.replace(/(.)@[^/]*$/, '$1'));
  return parts.length ? host + '/' + parts.join('/') : host;
}

// Minified code often writes "https:\/\/host" or "\u002f\u002f"; undo those
// first. "https:host" (no slashes) is also a valid URL to fetch().
function unescape(t) {
  return t.replace(/\\\//g, '/').replace(/\\u002f/gi, '/').replace(/\\x2f/gi, '/');
}

// What a JavaScript string literal means once it runs: \xNN, \uNNNN, \u{N} and \\.
function decodeJs(t) {
  return t.replace(/\\(x[0-9a-fA-F]{2}|u[0-9a-fA-F]{4}|u\{[0-9a-fA-F]{1,6}\}|\\|\/)/g, (m, e) => {
    if (e === '\\' || e === '/') return e;
    const n = parseInt(e[1] === '{' ? e.slice(2, -1) : e.slice(1), 16);
    try { return n > 0x10ffff ? m : String.fromCodePoint(n); } catch (_) { return m; }
  });
}

// The end of an address's authority: what the URL parser stops at, plus the
// characters that end a string or an argument in code.
const AUTH_END = /[\/?#\\\s"'`()<>,;{}\[\]|^]/;

// Read the host the way a browser's URL parser does: after the last @ of the
// authority, without the port, percent-decoded, and an international name as
// punycode. Returns { host, hidden } where hidden says the address used a
// form that a text search misses (userinfo, percent-encoding).
function readAuthority(s, i) {
  // An IPv6 literal, [2001:db8::1]: read to the closing bracket and check it as an address.
  if (s[i] === '[') {
    const close = s.indexOf(']', i);
    const inner = close > i ? s.slice(i + 1, close) : '';
    if (close > i && close - i < 60 && require('net').isIP(inner) === 6) {
      let k = close + 1;
      if (s[k] === ':') { k++; while (/\d/.test(s[k] || '')) k++; }
      return { host: '[' + inner.toLowerCase() + ']', hidden: false, end: k };
    }
  }
  let k = i;
  while (k < s.length && k - i < 300 && !AUTH_END.test(s[k])) k++;
  let auth = s.slice(i, k), hidden = false;
  const at = auth.lastIndexOf('@');
  if (at >= 0) { auth = auth.slice(at + 1); hidden = true; }
  auth = auth.replace(/:\d*$/, '');
  if (/%[0-9a-f]{2}/i.test(auth)) { try { auth = decodeURIComponent(auth); hidden = true; } catch (_) {} }
  auth = auth.replace(/\.+$/, '').toLowerCase();
  let host = auth;
  // Full-width and ideographic dots (U+3002, U+FF0E, U+FF61) are dots to the URL parser.
  if (/[^\x00-\x7f]/.test(auth)) host = require('url').domainToASCII(auth.replace(/[\u3002\uff0e\uff61]/g, '.')) || '';
  if (!/^[a-z0-9.-]+$/.test(host)) host = '';
  return { host, hidden, end: k };
}

// Every address a piece of code names, read as a browser would read it.
// `hidden` lists the addresses (as host) that only show up after decoding
// string escapes or backslashes, or that carry userinfo or a percent-encoded
// host: ways a skimmer hides where it sends data from a plain text search.
function addressScan(text) {
  const raw = String(text);
  const plain = scan(unescape(raw), false);
  const decoded = decodeJs(raw);
  const full = decoded === raw ? plain : scan(decoded, true);
  const hidden = new Set(full.hidden);
  for (const h of full.hosts) if (!plain.hosts.has(h)) hidden.add(h);
  for (const h of plain.hosts) full.hosts.add(h);
  return { hosts: full.hosts, hidden: [...hidden].filter(Boolean).sort() };
}

function scan(text, decoded) {
  // Browsers read a backslash after http(s): or ws(s): as a slash.
  // "https:host" (no slashes) is a valid URL to fetch(). In decoded text (what the string is when
  // it runs), browsers also read a backslash after http(s): or ws(s): as a slash; in the raw source
  // a backslash starts an escape, which only the decoded pass can read.
  const slashes = decoded ? /(https?|wss?):[\\\/]*(?=[^\\\/])/gi : /(https?|wss?):\/*(?=[^\/])/gi;
  let s = text.replace(slashes, (m, p) => p + '://');
  const backslashed = decoded && s !== text.replace(/(https?|wss?):\/*(?=[^\/])/gi, (m, p) => p + '://');
  if (decoded) s = s.replace(/(["'`(])\\[\\\/]|(["'`(])\/\\/g, (m, a, b) => (a || b) + '//');
  const out = new Set(), hidden = new Set();
  let i = 0;
  for (;;) {
    const j = s.indexOf('//', i);
    if (j < 0) break;
    i = j + 2;
    const before = s.slice(Math.max(0, j - 6), j).toLowerCase();
    // "https://x", "http://x", "wss://x", or a quoted protocol-relative "//x".
    if (!/(https?|wss?):$/.test(before) && !/["'`(]$/.test(before)) continue;
    const r = readAuthority(s, i);
    const host = r.host;
    if (!looksLikeHost(host)) continue;
    if (r.hidden || backslashed) hidden.add(host);
    const k = r.end;
    if (OPEN_CDN[host] && s[k] === '/') {
      let e = k;
      const low = s.toLowerCase();
      while (e < s.length && e - k < 300 && PATH_CHARS.test(low[e])) e++;
      const key = pathKey(host, low.slice(k, e));
      out.add(key); if (hidden.has(host)) hidden.add(key);
    } else out.add(host);
  }
  return { hosts: out, hidden: [...hidden] };
}

function hostsIn(text) { return addressScan(text).hosts; }

function looksLikeHost(h) {
  if (/^\[[0-9a-f:.]+\]$/.test(h)) return true;
  if (h.length < 4 || h.indexOf('.') < 1 || h.startsWith('-')) return false;
  const tld = h.slice(h.lastIndexOf('.') + 1);
  // A real domain ending (IANA's list), or the last part of an IP address.
  return TLDS.has(tld) || /^\d{1,3}$/.test(tld);
}

module.exports = { hostsIn, addressScan, decodeJs, OPEN_CDN, pathKey };
