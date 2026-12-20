'use strict';
// Which hosts does a piece of JavaScript name? A skimmer has to send the card
// somewhere, and the usual tell is a script that starts naming a host it never
// named before. This finds plain "https://host" and "//host" text; code that
// builds the name from pieces will not be seen (see the README).

const HOST_CHARS = /[a-z0-9.-]/;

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
    if (looksLikeHost(host)) out.add(host);
  }
  return out;
}

function looksLikeHost(h) {
  if (h.length < 4 || h.indexOf('.') < 1 || h.startsWith('-')) return false;
  const tld = h.slice(h.lastIndexOf('.') + 1);
  return /^[a-z]{2,24}$/.test(tld) || /^\d{1,3}$/.test(tld);
}

module.exports = { hostsIn };
