'use strict';
const TLDS = require('./tlds');
// Which hosts does a piece of JavaScript name? A skimmer has to send the card
// somewhere, and the usual tell is a script that starts naming a host it never
// named before. This finds plain "https://host" and "//host" text; code that
// builds the name from pieces will not be seen (see the README).

const HOST_CHARS = /[a-z0-9.-]/;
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

function hostsIn(text) {
  const s = unescape(String(text).toLowerCase()).replace(/(https?|wss?):(?!\/)/g, '$1://');
  const out = new Set();
  let i = 0;
  for (;;) {
    const j = s.indexOf('//', i);
    if (j < 0) break;
    i = j + 2;
    const before = s.slice(Math.max(0, j - 6), j);
    // "https://x", "http://x", "wss://x", or a quoted protocol-relative "//x".
    if (!/(https?|wss?):$/.test(before) && !/["'`(]$/.test(before)) continue;
    let k = i;
    while (k < s.length && k - i < 253 && HOST_CHARS.test(s[k])) k++;
    const host = s.slice(i, k).replace(/\.+$/, '');
    if (!looksLikeHost(host)) continue;
    if (OPEN_CDN[host] && s[k] === '/') {
      let e = k;
      while (e < s.length && e - k < 300 && PATH_CHARS.test(s[e])) e++;
      out.add(pathKey(host, s.slice(k, e)));
    } else out.add(host);
  }
  return out;
}

function looksLikeHost(h) {
  if (h.length < 4 || h.indexOf('.') < 1 || h.startsWith('-')) return false;
  const tld = h.slice(h.lastIndexOf('.') + 1);
  // A real domain ending (IANA's list), or the last part of an IP address.
  return TLDS.has(tld) || /^\d{1,3}$/.test(tld);
}

module.exports = { hostsIn, OPEN_CDN, pathKey };
