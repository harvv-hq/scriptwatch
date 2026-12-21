'use strict';
// scriptwatch: fingerprint every script a page loads, then say what changed.
//
//   snapshot(urls, opts)      -> a lock object (what the pages load today)
//   compare(lock, snapshot)   -> findings, worst first
//
// A change keeps showing until someone looks and accepts it (writes the new
// snapshot as the lock), the same way a failed test stays red.

const crypto = require('crypto');
const { extractScripts } = require('./html');
const { fetchText, DEFAULT_UA } = require('./fetch');
const { hostsIn, addressScan, OPEN_CDN, pathKey } = require('./hosts');
const { registrable } = require('./psl');

const LOCK_VERSION = 3;
// --compare-agents reads every page and script a second time as this phone. A
// skimmer that targets phones, or serves a clean copy to desktop scanners,
// shows up as a script that differs, or one that only phones are given.
const MOBILE_UA = 'Mozilla/5.0 (iPhone; CPU iPhone OS 18_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.5 Mobile/15E148 Safari/604.1';
const LEVELS = { critical: 3, high: 2, info: 1 };
const MAX_SCRIPTS = 1500;
// Query parameters that only bust caches. Anything else in a script URL
// (?id=G-XXXX, ?container=...) names WHAT runs, so it stays in the key.
const CACHE_PARAMS = new Set(['v', 'ver', 'version', '_', 't', 'ts', 'cb', 'cachebust', 'hash', 'rev']);

// Query parameters that name an account or a container. Their value says WHICH
// pixel or tag runs, so it stays in the key even when it looks random: a
// skimmer can swap a store's long pixel id for its own and keep the bytes.
const ID_PARAMS = new Set(['id', 'sdkid', 'pixel', 'pixelid', 'pixel_id', 'key', 'apikey', 'api_key', 'account', 'accountid', 'account_id',
  'site', 'siteid', 'site_id', 'shop', 'store', 'storeid', 'store_id', 'tid', 'tracking_id', 'trackingid', 'measurement_id', 'client',
  'clientid', 'client_id', 'code', 'container', 'containerid', 'gtm', 'appid', 'app_id', 'app', 'publisher', 'pubid', 'pid', 'partner',
  'partnerid', 'merchant', 'merchantid', 'merchant_id', 'org', 'orgid', 'tenant', 'workspace', 'project', 'token_id', 'brand', 'uid']);

// Hosts that appear in code as documentation, licences or XML namespaces,
// not as somewhere data is sent. A change that names only these is HIGH, not CRITICAL.
const DOC_HOSTS = ['w3.org', 'www.w3.org', 'schema.org', 'opensource.org', 'mozilla.org', 'developer.mozilla.org', 'mdn.io', 'ietf.org',
  'tools.ietf.org', 'datatracker.ietf.org', 'apache.org', 'www.apache.org', 'github.com', 'npmjs.com', 'www.npmjs.com', 'npms.io',
  'stackoverflow.com', 'wikipedia.org', 'en.wikipedia.org', 'react.dev', 'reactjs.org', 'fb.me', 'jquery.org', 'jquery.com', 'lodash.com',
  'babeljs.io', 'webpack.js.org', 'tc39.es', 'whatwg.org', 'html.spec.whatwg.org', 'creativecommons.org', 'json-schema.org', 'ogp.me',
  'purl.org', 'xmlns.com', 'example.com', 'example.org', 'feross.org', 'momentjs.com', 'vuejs.org', 'angular.io', 'getbootstrap.com'];
const isDocHost = (h) => { const x = String(h).toLowerCase(); return DOC_HOSTS.includes(x) || /^(docs?|developers?|dev-docs|wiki|specs?|api-docs|help|support|learn)\./.test(x); };
// Said beside every "names" finding: a website in code is a reference, not proof that data went there.
const NAMED = '(named in the code; scriptwatch reads code, it cannot see whether data is sent there)';

// Security headers 11.6.1 asks about besides CSP. Removed or changed is HIGH.
const SECURITY_HEADERS = ['strict-transport-security', 'permissions-policy', 'x-frame-options', 'x-content-type-options', 'referrer-policy',
  'cross-origin-opener-policy', 'cross-origin-embedder-policy', 'cross-origin-resource-policy'];
// Findings that say a check could not be done, not that something changed. Alone, they exit 3.
// A finding with one of these codes means scriptwatch could not check something. A run with one
// never counts as all clear, and the problems it could not re-check stay open.
const INCOMPLETE_CODES = new Set(['page_not_checked', 'script_not_checked', 'page_baseline_missing', 'too_many_scripts', 'reports_unreadable', 'reports_rows_unreadable']);

const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

// A value that is a session id, a timestamp or a random token says nothing
// about which script runs (dynamicyield puts a new jsession in every load).
function looksRandom(v) {
  if (/^\d{10,}$/.test(v)) return true;
  return v.length >= 16 && /^[A-Za-z0-9_.~-]+$/.test(v) && /\d/.test(v) && /[A-Za-z]/.test(v);
}

// Random-looking values left out of a script's name, by parameter. Kept in the
// lock so a value that stays put while the page is read twice, then changes,
// can be told apart from a per-visit session id (an account id under a name
// ID_PARAMS does not know, such as ?wid=).
// A value that is a hash, a hex token or a timestamp is never an account id,
// even when it stays put between two reads (a per-hour token, a content hash).
const notAnId = (v) => /^[0-9a-f]{24,}$/i.test(v) || /^\d{10,}$/.test(v) || /^[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\./.test(v);

function maskedParams(abs, extraIgnore = []) {
  let u;
  try { u = new URL(abs); } catch (_) { return {}; }
  const out = {};
  for (const [k, v] of u.searchParams) if (!CACHE_PARAMS.has(k.toLowerCase()) && !extraIgnore.includes(k) && !ID_PARAMS.has(k.toLowerCase()) && looksRandom(v)) out[k] = v;
  return out;
}

// The code with what changes per visitor taken out: string contents and
// numbers. Request ids, session ids, CSRF tokens, prices and timestamps live
// there; code a skimmer adds does not. Hosts are still read from the raw text.
function codeShape(text, keepStrings = false) {
  // Only what looks generated is taken out: tokens of 16 or more letters mixed
  // with digits (UUIDs included), hex ids of 6 or more, numbers, and string
  // literals over 200 characters (page data such as Next.js payloads). Words
  // in code and short strings stay, so a selector moved from the newsletter
  // field to the card field is still a change. A plain loop: a regex over a
  // multi-megabyte run overflows V8's stack.
  const t = String(text);
  const n = Math.min(t.length, 16 * 1024 * 1024);
  const out = [];
  const word = (c) => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 45;
  const pushRun = (run, digit, letter) => {
    if (digit && letter && (run.length >= 16 || (run.length >= 6 && /^[0-9a-f]+$/i.test(run)))) out.push('T');
    else if (digit && !letter) out.push('0');
    else if (digit) out.push(run.replace(/[0-9]+/g, '0'));
    else out.push(run);
  };
  let i = 0;
  while (i < n) {
    const c = t.charCodeAt(i);
    if (c === 34 || c === 39 || c === 96) {
      // A string: " and ' end at the line's end at the latest, ` at 100,000 characters.
      let k = i + 1;
      const lim = c === 96 ? Math.min(n, i + 100000) : n;
      while (k < lim) { const d = t.charCodeAt(k); if (d === 92) { k += 2; continue; } if (d === c || (c !== 96 && d === 10)) break; k++; }
      // keepStrings (the strict shape of a script file): a long string, or a token over 40
      // characters, is kept as it is, so a payload swapped into one is a code change.
      // One generated token (letters and digits, no spaces) is still a value: a payload in that form
      // only runs if the file decodes it, and a file that starts decoding is HIGH on every path.
      if (keepStrings && (k - i - 1 > 40)) {
        const inner = t.slice(i + 1, k);
        // Inside a kept string, numbers and generated tokens are taken out as in code (a cache-buster
        // in a URL, ?cb=1797841200000, changes every five minutes on a Shopify app proxy).
        const masked = inner.replace(/[A-Za-z0-9_-]+/g, (run) => { const d = /\d/.test(run), l = /[A-Za-z]/.test(run); return d && l && (run.length >= 16 || (run.length >= 6 && /^[0-9a-f]+$/i.test(run))) ? 'T' : d && !l ? '0' : d ? run.replace(/[0-9]+/g, '0') : run; });
        out.push(/^[A-Za-z0-9+\/_=.-]+$/.test(inner) && /\d/.test(inner) && /[A-Za-z]/.test(inner) ? t[i] + 'T' + t[i] : t[i] + masked + t[i]);
        i = k + 1; continue;
      }
      if (k - i - 1 > 200) { out.push('"L"'); i = k + 1; continue; }
      // A short string that is one generated token (base64 of a timestamp,
      // a signed value): 12 or more token characters with a digit, no spaces.
      const inner = t.slice(i + 1, k);
      if (k < n && inner.length >= 12 && /^[A-Za-z0-9+\/_=.-]+$/.test(inner) && /\d/.test(inner) && /[A-Za-z]/.test(inner) && !/\.[a-z]{2,}(\/|$)/i.test(inner)) { out.push(t[i] + 'T' + t[i]); i = k + 1; continue; }
      out.push(t[i]); i++;
      continue;
    }
    if (!word(c)) { out.push(t[i]); i++; continue; }
    const s0 = i; let digit = false, letter = false;
    while (i < n && word(t.charCodeAt(i))) { const d = t.charCodeAt(i); if (d >= 48 && d <= 57) digit = true; else if (d !== 95 && d !== 45) letter = true; i++; }
    pushRun(t.slice(s0, i), digit, letter);
  }
  return out.join('');
}
const shapeOf = (text) => sha256(Buffer.from(codeShape(text)));
// A list that grew or shrank by token-shaped items (a preload list) is data, not code.
// A run of the same item (after masking: "T","T","T" or the same URL with its token taken out) is
// one item, so a list that grew or shrank is data, not code.
const strictShapeOf = (text) => sha256(Buffer.from(codeShape(text, true).replace(/((["'`])[^"'`\n]{0,300}\2)(?:\s*,\s*\1)+/g, '$1*')));

// The words a vendor file's code uses (names and words of 4 or more letters, strings included),
// stored as short hashes. Google rebuilding a Tag Manager container renames its short keys and keeps
// its words; code added to it brings words it never used (a function, a field name, a new call).
const WORD_FILE = (src) => isVolatile(DEFAULT_VOLATILE, src) || /[?&]id=GTM-/i.test(src);
function wordsOf(text) {
  const t = String(text).slice(0, 16 * 1024 * 1024);
  const set = new Set();
  for (const m of t.matchAll(/[A-Za-z_$][A-Za-z_$]{3,}/g)) set.add(sha256(Buffer.from(m[0])).slice(0, 6));
  return [...set].sort().join('');
}
const wordList = (w) => (w ? w.match(/.{6}/g) || [] : []);
// How many words the new code uses that the old did not; null when either side has no words.
function newWordCount(o, s) {
  if (typeof o.words !== 'string' || typeof s.words !== 'string') return null;
  const before = new Set(wordList(o.words));
  return wordList(s.words).filter((w) => !before.has(w)).length;
}

// Loaders their vendors rebuild several times a day. A change is a note unless
// it names a website the page never used. Turn off with --no-default-volatile.
const DEFAULT_VOLATILE = [
  'https://www.googletagmanager.com/gtag/js',
  'https://www.googletagmanager.com/gtm.js',
  'https://connect.facebook.net/signals/config/',
  'https://connect.facebook.net/en_US/fbevents.js',
  'https://bat.bing.com/bat.js',
  'https://analytics.tiktok.com/i18n/pixel/',
  // Added 2026-12-21 from the public benchmark: each changed within three hours on a store that
  // changed nothing. They are per-account settings files the vendor rebuilds (ad tag settings,
  // cookie banner settings, A/B test bundles, a tracking pixel's settings). A change is a note;
  // one that names a new website, or starts decoding text or building an address, is not.
  'https://bat.bing.com/p/action/',
  'https://consent.cookiebot.com/',
  'https://cdn.intelligems.io/',
  'https://static.runconverge.com/pixels/',
];

// A file that did not decode text or build addresses when the lock was
// written and does now. Locks from before 0.3 recorded no shape and so no
// verdict either; for them this stays quiet (the upgrade note says so).
// An address this version names in a hidden form (userinfo, string escapes, backslashes, a
// percent-encoded host) that the recorded version did not. Checked before every rule that makes a
// change a note, even when the host itself is known: hiding an address is the skimmer's move.
function newlyHides(o, s) {
  const was = new Set(o.hides_address || []);
  return (s.hides_address || []).filter(h => !was.has(h));
}

function newlyBuilds(o, s) {
  return !!(s.builds_address && !o.builds_address && o.shape !== undefined);
}

// Bot protection served from the store's own address, rebuilt every few
// minutes: Kasada (/<uuid>/<uuid>/p.js or ips.js) and Akamai Bot Manager (five
// or more random path segments, no file name). Treated like DEFAULT_VOLATILE.
// A Google Tag Manager container served from the store's own address (Google's tag gateway):
// it is gtm.js under another name, and it changes whenever someone publishes in Tag Manager.
function isFirstPartyTagManager(src, pageHost) {
  let u; try { u = new URL(src); } catch (_) { return false; }
  if (pageHost && siteOf(u.host) !== siteOf(pageHost)) return false;
  return /^GTM-[A-Z0-9]{4,10}$/.test(u.searchParams.get('id') || '');
}

function isBotDefense(src, pageHost) {
  let u; try { u = new URL(src); } catch (_) { return false; }
  if (pageHost && siteOf(u.host) !== siteOf(pageHost)) return false;
  if (/^\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\/(p|ips)\.js$/i.test(u.pathname)) return true;
  // Akamai Bot Manager's script, /akam/13/59af23dc (seen on the benchmark, 2026-12-21).
  if (!u.search && /^\/akam\/\d{1,3}\/[0-9a-f]{6,16}$/i.test(u.pathname)) return true;
  const segs = u.pathname.split('/').filter(Boolean);
  // Its sensor under a store-chosen folder: one short folder, then one long random name.
  if (!u.search && segs.length === 2 && /^[A-Za-z0-9_-]{60,}$/.test(segs[1]) && /[A-Z]/.test(segs[1]) && /[a-z]/.test(segs[1]) && /\d/.test(segs[1]) && /^[A-Za-z0-9_-]{2,16}$/.test(segs[0])) return true;
  return !u.search && segs.length >= 5 && !/\.[a-z0-9]{1,5}$/i.test(u.pathname) && segs.every(x => /^[A-Za-z0-9_-]{2,24}$/.test(x)) && segs.filter(x => /[A-Z]/.test(x) && /[a-z]/.test(x)).length >= 3;
}

// A path segment that is only a long number (a build time) is a cache-buster.
const PATH_BUSTER = /^v?\d{10,}$/;

function scriptKey(abs, extraIgnore = [], keepRandom = false) {
  let u;
  try { u = new URL(abs); } catch (_) { return abs; }
  const keep = [];
  for (const [k, v] of u.searchParams) if (!CACHE_PARAMS.has(k.toLowerCase()) && !extraIgnore.includes(k) && (keepRandom || ID_PARAMS.has(k.toLowerCase()) || !looksRandom(v))) keep.push([k, v]);
  keep.sort((a, b) => (a[0] + '=' + a[1] < b[0] + '=' + b[1] ? -1 : 1));
  const q = keep.map(([k, v]) => encodeURIComponent(k) + '=' + encodeURIComponent(v)).join('&');
  // Akamai Bot Manager renames its script (/akam/13/<id>) every few hours; it is one script.
  const pathname = /^\/akam\/\d{1,3}\/[0-9a-f]{6,16}$/i.test(u.pathname) ? u.pathname.replace(/[0-9a-f]+$/i, '*') : u.pathname.split('/').map(seg => (PATH_BUSTER.test(seg) ? '*' : seg)).join('/');
  return u.origin + pathname + (q ? '?' + q : '');
}

function hostOf(abs) { try { return new URL(abs).host; } catch (_) { return ''; } }

// The registrable part of a host (b.clarity.ms -> clarity.ms), from the Public Suffix List, so a
// vendor's own subdomains are not a new host (src/psl.js).
// Hosts where anyone can sign up for a subdomain: evil.myshopify.com is not
// the same company as shop.myshopify.com. A subset of the public suffix
// list's private section, the platforms skimmers are known to use.
const SHARED = ['myshopify.com', 'cloudfront.net', 'github.io', 'githubusercontent.com', 'herokuapp.com', 'vercel.app', 'netlify.app',
  'pages.dev', 'workers.dev', 'r2.dev', 'amazonaws.com', 'appspot.com', 'azurewebsites.net', 'azureedge.net', 'blob.core.windows.net',
  'web.app', 'firebaseapp.com', 'firebaseio.com', 'blogspot.com', 'wordpress.com', 'wixsite.com', 'squarespace.com', 'glitch.me',
  'onrender.com', 'fly.dev', 'ngrok.io', 'ngrok-free.app', 'ngrok.app', 'repl.co', 'replit.dev', 'surge.sh', 'b-cdn.net',
  'akamaized.net', 'fastly.net', 'edgekey.net', 'trycloudflare.com', 'deno.dev', 'webflow.io', 'framer.app', 'carrd.co',
  'gitlab.io', 'bitbucket.io', 'cloudfunctions.net', 'run.app', 'digitaloceanspaces.com', 'ondigitalocean.app', 'up.railway.app',
  'railway.app', 'supabase.co', 'cyclic.app', 'pythonanywhere.com', 'weebly.com', 'tumblr.com', 'jimdosite.com', 'shopifypreview.com',
  // Cloud storage and static hosting anyone can rent (googleapis.com would otherwise make evil.storage.googleapis.com
  // the same company as ajax.googleapis.com). Added 2026-12-20.
  'googleapis.com', 'googleusercontent.com', 'storage.cloud.google.com', 'firebasestorage.app', 'web.core.windows.net', 'file.core.windows.net',
  'dfs.core.windows.net', 'queue.core.windows.net', 'table.core.windows.net', 'azurestaticapps.net', 'azurefd.net', 'trafficmanager.net',
  'cloudapp.net', 'cloudapp.azure.com', 'r2.cloudflarestorage.com', 'backblazeb2.com', 'wasabisys.com', 'linodeobjects.com',
  'oraclecloud.com', 'aliyuncs.com', 'myqcloud.com', 'cdn77.org', 'bunnycdn.com', 'stackpathcdn.com', 'kxcdn.com', 'gcore.lu',
  'pipedream.net', 'webhook.site', 'requestcatcher.com', 'beeceptor.com', 'hookbin.com', 'requestbin.net', 'ipfs.io', 'dweb.link',
  'pinata.cloud', 'nftstorage.link', 'w3s.link', 'codepen.io', 'jsfiddle.net', 'stackblitz.io', 'csb.app', 'neocities.org'];

// What a script source is judged by: its host, or host plus package on a public CDN.
function hostKey(abs) {
  let u;
  try { u = new URL(abs); } catch (_) { return String(abs).slice(0, 40); }
  if (u.protocol === 'data:') return 'data:';
  if (!OPEN_CDN[u.hostname]) return u.host;
  return pathKey(u.hostname, u.pathname);
}

function siteOf(host) {
  if (String(host).includes('/')) return String(host);
  const raw = String(host).toLowerCase();
  if (raw.startsWith('[')) return raw.slice(0, raw.indexOf(']') + 1) || raw;
  const h = raw.split(':')[0];
  if (SHARED.some(sfx => h === sfx || h.endsWith('.' + sfx))) return h;
  if (/^[\d.]+$/.test(h) || h.includes(']')) return h;
  return registrable(h);
}
function knownSet(hosts) {
  const exact = new Set(hosts);
  const sites = new Set([...exact].map(siteOf));
  return { has: (h) => exact.has(h) || sites.has(siteOf(h)), add: (h) => { exact.add(h); sites.add(siteOf(h)); } };
}

// Does a body match an integrity="sha384-..." attribute? null when there is none.
function sriMatches(integrity, body) {
  if (!integrity) return null;
  let any = false;
  for (const p of integrity.trim().split(/\s+/)) {
    const dash = p.indexOf('-');
    if (dash < 0) continue;
    const alg = p.slice(0, dash).toLowerCase();
    if (!['sha256', 'sha384', 'sha512'].includes(alg)) continue;
    any = true;
    if (crypto.createHash(alg).update(body).digest('base64') === p.slice(dash + 1).split('?')[0]) return true;
  }
  return any ? false : null;
}

async function pool(items, size, fn) {
  const out = new Array(items.length);
  let next = 0;
  async function worker() { while (next < items.length) { const i = next++; out[i] = await fn(items[i], i); } }
  await Promise.all(Array.from({ length: Math.min(size, items.length) }, worker));
  return out;
}

// A page that is really a bot wall says nothing about the shop's scripts.
function looksLikeChallenge(html) {
  const head = html.slice(0, 20000).toLowerCase();
  return /cf-chl-|challenge-platform|<title>just a moment\.\.\.|attention required! \| cloudflare|px-captcha|_incapsula_resource|captcha-delivery\.com/.test(head);
}

// Code that puts a web address together from pieces or decodes one at run
// time, the way a skimmer hides where it sends the card from a text search.
function buildsAddress(text) {
  const t = String(text).slice(0, 200000);
  return /["'`](?:https?:)?\/\/["'`]\s*\+/.test(t) || /\batob\s*\(/.test(t) || /String\.fromCharCode\s*\(/.test(t) || /\bfromCodePoint\s*\(/.test(t)
    // A quoted address cut off inside its host ('https://ev' + 'il.example'): the rest is added at run time.
    || /["'`](?:https?:|wss?:)?\/\/(?!localhost["'`])[a-z0-9-]{1,63}["'`]/i.test(t)
    || /\.join\(\s*["'`]\.["'`]\s*\)/.test(t) || /\beval\s*\(/.test(t) || /new\s+Function\s*\(/.test(t)
    || /(?:\\x[0-9a-f]{2}){6,}/i.test(t) || /(?:\\u00[0-9a-f]{2}){6,}/i.test(t) || /\.reverse\(\)\.join\(\s*["'`]{2}\s*\)/.test(t);
}

// Nonces change on every load by design; the rest of a policy should not.
// What one response says about the page's security headers and CSP.
function headerReading(raw, csp) {
  const out = {};
  for (const h of SECURITY_HEADERS) out[h] = raw && raw[h] ? String(raw[h]).replace(/\s+/g, ' ').trim().toLowerCase() : null;
  out['csp:header'] = normCsp(csp && csp.header);
  out['csp:report_only'] = normCsp(csp && csp.report_only);
  return out;
}

function normCsp(v) {
  if (!v) return null;
  return String(v).replace(/'nonce-[^']*'/gi, "'nonce-*'").replace(/\s+/g, ' ').trim() || null;
}

// The websites a policy lets the page load from or send to. Current Magecart
// kits do not turn CSP off, they add their host to it (Report URI, 2026-12).
const CSP_DIRECTIVES = new Set(['default-src', 'script-src', 'script-src-elem', 'script-src-attr', 'connect-src', 'form-action', 'frame-src',
  'child-src', 'worker-src', 'img-src', 'style-src', 'font-src', 'media-src', 'object-src', 'manifest-src', 'navigate-to', 'prefetch-src']);
function cspHosts(policy) {
  const out = new Set();
  for (const d of String(policy || '').split(';')) {
    const [name, ...vals] = d.trim().split(/\s+/);
    if (!CSP_DIRECTIVES.has(String(name).toLowerCase())) continue;
    for (const v of vals) {
      if (/^'/.test(v) || /^[a-z-]+:$/i.test(v)) continue;
      if (v === '*') { out.add('*'); continue; }
      const m = /^(?:[a-z][a-z0-9+.-]*:\/\/)?(\*\.)?([a-z0-9.-]+\.[a-z]{2,}|\d{1,3}(?:\.\d{1,3}){3})(?::[0-9*]+)?/i.exec(v);
      if (m) out.add((m[1] || '') + m[2].toLowerCase());
    }
  }
  return out;
}

function scriptRow(s, body, finalUrl, integrity, ignore) {
  const masked = maskedParams(s.src, ignore);
  const row = { key: s.key, src: s.src, host: hostOf(s.src), kind: s.kind, ...(Object.keys(masked).length ? { masked } : {}) };
  const finalHost = hostOf(finalUrl || s.src);
  const sri = sriMatches(integrity, body);
  return {
    ...row,
    ...(finalHost && finalHost !== row.host ? { served_from: finalHost } : {}),
    sha256: sha256(body),
    bytes: body.length,
    integrity: integrity || null,
    ...(sri === false ? { integrity_mismatch: true } : {}),
    ...(() => { const a = addressScan(body.toString('utf8')); return { names_hosts: [...a.hosts].sort(), ...(a.hidden.length ? { hides_address: a.hidden } : {}) }; })(),
    shape: shapeOf(body.toString('latin1')),
    shape_strict: strictShapeOf(body.toString('latin1')),
    ...(WORD_FILE(s.src) ? { words: wordsOf(body.toString('latin1')) } : {}),
    ...(buildsAddress(body.toString('utf8')) ? { builds_address: true } : {}),
  };
}

async function snapshotPage(url, opts) {
  let page;
  let loaded = null;
  if (opts.browser) {
    try { loaded = await require('./browser').browserLoad(url, opts); } catch (e) { return { error: 'browser: ' + e.message.slice(0, 200), final_url: url }; }
    // Chrome sometimes drops the page's own HTML after it loads (a redirect to
    // www, a streamed response). The scripts it saw are kept; the HTML, its
    // headers and CSP are read again directly from where Chrome ended up.
    if (!loaded.ok && loaded.error === 'page_html_unreadable' && loaded.scripts && loaded.scripts.length) {
      const direct = await fetchText(loaded.finalUrl || url, { ...opts, accept: 'text/html,application/xhtml+xml' });
      if (direct.ok) loaded = { ...loaded, ok: true, error: null, status: direct.status, html: direct.body.toString('utf8'), csp: direct.csp, headers: direct.headers, html_read_directly: true };
    }
    if (!loaded.ok) return { error: loaded.error || `status ${loaded.status}`, final_url: loaded.finalUrl || url };
    page = { url: loaded.finalUrl, body: Buffer.from(loaded.html || '') };
  } else {
    page = await fetchText(url, { ...opts, accept: 'text/html,application/xhtml+xml' });
    if (!page.ok) return { error: page.error || `status ${page.status}`, final_url: page.url || url };
  }
  const html = page.body.toString('utf8');
  if (looksLikeChallenge(html)) return { error: 'bot_challenge', final_url: page.url };
  const { base, external, inline, targets, metaCsp } = extractScripts(html);
  const pageCsp = (loaded ? loaded.csp : page.csp) || {};
  const rawHeaders = (loaded ? loaded.headers : page.headers) || {};
  const headers = {};
  for (const h of SECURITY_HEADERS) if (rawHeaders[h]) headers[h] = String(rawHeaders[h]).replace(/\s+/g, ' ').trim().toLowerCase();
  const csp = { header: normCsp(pageCsp.header), report_only: normCsp(pageCsp.report_only), meta: metaCsp.map(normCsp).filter(Boolean) };
  let resolveFrom = page.url;
  if (base) { try { resolveFrom = new URL(base, page.url).href; } catch (_) {} }
  // Read the page's HTML a second time: a random-looking query value that
  // differs between the two reads is per-visit (a session id). One that stays
  // put is part of what runs, so a later change to it is reported.
  let varying = null;
  const again = await fetchText(page.url, { ...opts, accept: 'text/html,application/xhtml+xml' });
  // Some edges send a header on one response and not the next (Shopify's
  // Report-Only policy, 2026-12-20). Every value seen in three reads is normal.
  const third = await fetchText(page.url, { ...opts, accept: 'text/html,application/xhtml+xml', noRetry: true });
  const readings = [headerReading(rawHeaders, pageCsp), ...[again, third].filter(x => x.ok).map(x => headerReading(x.headers, x.csp))];
  const headerSeen = {};
  for (const k of Object.keys(readings[0])) headerSeen[k] = [...new Set(readings.map(x => x[k]))].sort((a, b) => String(a).localeCompare(String(b)));
  let altInline = [];
  if (third.ok && !looksLikeChallenge(third.body.toString('utf8'))) altInline.push(...extractScripts(third.body.toString('utf8')).inline);
  if (again.ok && !looksLikeChallenge(again.body.toString('utf8'))) {
    varying = new Set();
    const byPath = new Map();
    const note = (src, from) => { try { const u = new URL(src, from); const k = u.origin + u.pathname; const m = maskedParams(u.href, opts.ignoreParams); if (!byPath.has(k)) byPath.set(k, []); byPath.get(k).push(m); } catch (_) {} };
    for (const sc of external) note(sc.src, resolveFrom);
    const second = extractScripts(again.body.toString('utf8'));
    altInline.push(...second.inline);
    for (const sc of second.external) note(sc.src, resolveFrom);
    for (const ms of byPath.values()) {
      const names = new Set(ms.flatMap(m => Object.keys(m)));
      for (const n of names) if (new Set(ms.map(m => m[n])).size > 1) varying.add(n);
    }
  }
  const seen = new Set();
  const list = [];
  // Rows are told apart by their full address (cache-busters aside), so two
  // scripts that differ only in a random-looking id are both downloaded.
  const addRow = (abs, integrity, kind) => {
    const full = scriptKey(abs, opts.ignoreParams, true);
    if (seen.has(full)) return false;
    seen.add(full);
    list.push({ key: scriptKey(abs, opts.ignoreParams), full, src: abs, integrity, kind });
    return true;
  };
  for (const s of external) {
    let abs;
    try { abs = new URL(s.src, resolveFrom).href; } catch (_) { continue; }
    addRow(abs, s.integrity, s.kind);
  }
  let phoneInline = null;
  if (opts.compareAgents) {
    const mob = await fetchText(page.url, { ...opts, userAgent: MOBILE_UA, accept: 'text/html,application/xhtml+xml' });
    if (mob.ok && !looksLikeChallenge(mob.body.toString('utf8'))) {
      const mx = extractScripts(mob.body.toString('utf8'));
      // By shape: per-visit tokens in the page (a session blob, a visit id, a
      // bot-protection token) differ on every load and are not phone-only code.
      const desk = new Set(inline.map(x => shapeOf(x.text)));
      phoneInline = mx.inline.filter(x => !desk.has(shapeOf(x.text))).map(x => ({ sha256: sha256(Buffer.from(x.text)), shape: shapeOf(x.text), bytes: Buffer.byteLength(x.text), ...((buildsAddress(x.text) || addressScan(x.text).hidden.length > 0) ? { builds_address: true } : {}) }));
      for (const sc of mx.external) {
        let abs;
        try { abs = new URL(sc.src, resolveFrom).href; } catch (_) { continue; }
        addRow(abs, sc.integrity, 'mobile');
      }
    }
  }
  // In browser mode, every script Chrome downloaded, including ones added
  // while the page ran, is a row; a script in the HTML that Chrome did not
  // download (a preload, a nomodule copy) is still fetched below.
  const fromBrowser = new Map();
  if (loaded) {
    for (const b of loaded.scripts) {
      if (!/^https?:/.test(b.url)) continue;
      const full = scriptKey(b.url, opts.ignoreParams, true);
      if (!fromBrowser.has(full)) fromBrowser.set(full, b);
      addRow(b.url, null, 'runtime');
    }
  }
  // Two rows that would share a name keep their full addresses instead.
  const byKey = new Map();
  for (const s of list) byKey.set(s.key, (byKey.get(s.key) || 0) + 1);
  for (const s of list) if (byKey.get(s.key) > 1) s.key = s.full;
  let truncated = 0;
  if (list.length > MAX_SCRIPTS) { truncated = list.length - MAX_SCRIPTS; list.length = MAX_SCRIPTS; }
  if (loaded && loaded.truncated) truncated += loaded.truncated;
  const readOne = async (s) => {
    const row = { key: s.key, src: s.src, host: hostOf(s.src), kind: s.kind };
    if (!/^https?:/.test(s.src)) return { ...row, error: 'not_http' };
    const b = fromBrowser.get(s.full);
    // A script added at run time is recorded as Chrome got it. A script named
    // in the HTML is downloaded plainly, as in the plain mode, so cookies and
    // personalised answers do not make it look changed on every run.
    if (s.kind === 'runtime') {
      if (b && b.body) return scriptRow(s, b.body, b.finalUrl, null, opts.ignoreParams);
      return { ...row, error: (b && b.error) || 'no_body' };
    }
    const r = await fetchText(s.src, { ...opts, referer: page.url, ...(s.kind === 'mobile' ? { userAgent: MOBILE_UA } : {}) });
    // A link to a file that is gone (404, 410) is the page's own state, not a
    // failed check: it is recorded, and reported if it starts serving code.
    if (!r.ok && (r.status === 404 || r.status === 410) && !r.error) return { ...row, missing: r.status, sha256: null, bytes: 0, names_hosts: [] };
    if (!r.ok) return { ...row, error: r.error || `status ${r.status}` };
    const out = scriptRow(s, r.body, r.url, s.integrity, opts.ignoreParams);
    if (opts.compareAgents && s.kind !== 'mobile') {
      const m = await fetchText(s.src, { ...opts, referer: page.url, userAgent: MOBILE_UA });
      // Only a difference a second desktop download does not also show: a file
      // that differs on every request is not treating phones differently.
      const d2 = m.ok && sha256(m.body) !== out.sha256 ? await fetchText(s.src, { ...opts, referer: page.url, noRetry: true }) : null;
      // Websites only the phone's copy names, not either desktop copy: reported even when the
      // desktop file changes on every download, since that is no reason to stop looking.
      const deskHosts = new Set([...out.names_hosts, ...(d2 && d2.ok ? hostsIn(d2.body.toString('utf8')) : [])]);
      const phoneOnly = m.ok && sha256(m.body) !== out.sha256 ? [...hostsIn(m.body.toString('utf8'))].filter(h => !deskHosts.has(h)).sort() : [];
      if (d2 && d2.ok && sha256(d2.body) === out.sha256 && shapeOf(m.body.toString('latin1')) !== out.shape) out.differs_by_agent = { bytes_desktop: out.bytes, bytes_phone: m.body.length, phone_names_hosts: phoneOnly };
      else if (phoneOnly.length) out.differs_by_agent = { bytes_desktop: out.bytes, bytes_phone: m.body.length, phone_names_hosts: phoneOnly, desktop_varies: true };
    }
    return out;
  };
  const scripts = await pool(list, opts.concurrency || 6, readOne);
  // Rate-limited in the burst (a CDN's bot rule): read those again one at a
  // time, with a pause, before calling the run incomplete.
  const limited = scripts.map((r, i) => (r && /status (429|503)/.test(r.error || '') ? i : -1)).filter(i => i >= 0);
  if (limited.length && !opts.noRetry) {
    await new Promise(rs => setTimeout(rs, 4000));
    for (const i of limited) { scripts[i] = await readOne(list[i]); await new Promise(rs => setTimeout(rs, 750)); }
  }
  // When a lock is written (init, accept): download each file once more. One
  // that differs at once is rebuilt per visitor, and a later change to it is a
  // note unless it names a website the page never used.
  if (opts.learn) {
    await pool(scripts.map((x, i) => i).filter(i => scripts[i] && scripts[i].sha256 && list[i].kind !== 'runtime' && list[i].kind !== 'mobile'), opts.concurrency || 6, async (i) => {
      const r2 = await fetchText(list[i].src, { ...opts, referer: page.url, noRetry: true });
      if (r2.ok && sha256(r2.body) !== scripts[i].sha256 && shapeOf(r2.body.toString('latin1')) !== scripts[i].shape) scripts[i].changes_every_load = true;
    });
  }
  // In browser mode the page is loaded in Chrome once more when a lock is
  // written. A script Chrome got differently the second time is rebuilt per
  // visitor; hosts the second load reached, or its scripts name, count as
  // known, so an ad network's rotating sync chain is learned, not reported.
  let runtimeAltHosts = [];
  if (opts.learn && loaded) {
    let again2 = null;
    try { again2 = await require('./browser').browserLoad(url, opts); } catch (_) { again2 = null; }
    if (again2 && again2.ok) {
      const second = new Map();
      for (const b of again2.scripts) if (b.body) { second.set(scriptKey(b.url, opts.ignoreParams, true), b.body); const k = scriptKey(b.url, opts.ignoreParams); if (!second.has(k)) second.set(k, b.body); }
      for (let i = 0; i < scripts.length; i++) {
        const row = scripts[i]; if (!row || !row.sha256 || list[i].kind !== 'runtime') continue;
        const b2 = second.get(list[i].full) || second.get(list[i].key);
        if (b2 && sha256(b2) !== row.sha256 && shapeOf(b2.toString('latin1')) !== row.shape) row.changes_every_load = true;
      }
      const alt = new Set();
      for (const b of again2.scripts) {
        if (!/^https?:/.test(b.url)) continue;
        alt.add(hostKey(b.url));
        if (b.body) for (const h of hostsIn(b.body.toString('latin1'))) alt.add(h);
      }
      runtimeAltHosts = [...alt].sort().slice(0, 2000);
    }
  }
  const inlineHosts = new Set();
  // Code in the page from both reads: a script injected into some responses
  // only (an APM agent) is known from the start.
  const inlineHidden = new Set();
  for (const s of [...inline, ...altInline]) { const a = addressScan(s.text); for (const h of a.hosts) inlineHosts.add(h); for (const h of a.hidden) inlineHidden.add(h); }
  const firstShapes = new Set(inline.map(x => shapeOf(x.text)));
  const inlineAlt = [...new Set(altInline.map(x => shapeOf(x.text)).filter(x => !firstShapes.has(x)))];
  const targetRows = new Map();
  for (const t of targets) {
    let host;
    const raw = t.url || '';
    if (/^data:/i.test(raw)) host = 'data:' + raw.slice(5, raw.search(/[;,]/) > 5 ? raw.search(/[;,]/) : 30).toLowerCase();
    else if (/^(javascript|about|mailto|tel|blob):/i.test(raw)) continue;
    else { try { host = hostKey(new URL(raw, resolveFrom).href); } catch (_) { continue; } }
    targetRows.set(t.kind + ' ' + host, { kind: t.kind, host });
  }
  return {
    final_url: page.url,
    base: base || null,
    csp,
    headers,
    read_twice: !!varying,
    ...(phoneInline ? { phone_only_inline: phoneInline } : {}),
    ...(varying ? { varying_params: [...varying].sort() } : {}),
    ...(truncated ? { truncated } : {}),
    targets: [...targetRows.values()].sort((a, b) => (a.kind + a.host < b.kind + b.host ? -1 : 1)),
    scripts: scripts.sort((a, b) => (a.key < b.key ? -1 : 1)),
    inline: inline.map(s => ({ sha256: sha256(Buffer.from(s.text)), shape: shapeOf(s.text), bytes: Buffer.byteLength(s.text), kind: s.kind, ...(buildsAddress(s.text) ? { builds_address: true } : {}) }))
      .sort((a, b) => (a.sha256 < b.sha256 ? -1 : 1)),
    inline_names_hosts: [...inlineHosts].sort(),
    ...(inlineHidden.size ? { inline_hides_address: [...inlineHidden].sort() } : {}),
    header_seen: headerSeen,
    ...(inlineAlt.length ? { inline_alt: inlineAlt } : {}),
    ...(runtimeAltHosts.length ? { runtime_alt_hosts: runtimeAltHosts } : {}),
  };
}

/** Reads every page now. Never throws for a network failure. */
async function snapshot(urls, opts = {}) {
  const pages = {};
  for (const url of urls) pages[url] = await snapshotPage(url, opts);
  return {
    version: LOCK_VERSION,
    taken_at: new Date().toISOString(),
    user_agent: opts.userAgent || (opts.browser ? null : DEFAULT_UA),
    ...(opts.volatile && opts.volatile.length ? { volatile: opts.volatile } : {}),
    ...(opts.strict ? { strict: true } : {}),
    ...(opts.compareAgents ? { compare_agents: true } : {}),
    pages,
  };
}

function finding(level, code, page, detail, extra = {}) { return { level, code, page, detail, ...extra }; }

function isVolatile(prefixes, key) {
  return prefixes.some(prefix => key.startsWith(prefix));
}

/**
 * A script reported as changed is downloaded up to twice more. If a copy
 * matches the lock exactly, the file is served in more than one version (CDN
 * edges, A/B builds) and the change is a note, as long as the new version
 * names no new website and decodes nothing the old one did not. A skimmer in
 * some loads that names its website, or decodes one, stays an alarm.
 */
async function confirmChanges(lock, now, findings, opts = {}) {
  const out = [];
  for (const f of findings) {
    if (!(f.level === 'high' && (f.code === 'script_changed' || f.code === 'runtime_script_changed') && f.script)) { out.push(f); continue; }
    const old = ((lock.pages[f.page] || {}).scripts || []).find(x => x.src === f.script);
    const cur = ((now.pages[f.page] || {}).scripts || []).find(x => x.src === f.script);
    if (!old || !cur || (cur.builds_address && !old.builds_address)) { out.push(f); continue; }
    let match = false;
    for (let i = 0; i < 2 && !match; i++) {
      const r = await fetchText(f.script, { allowPrivate: opts.allowPrivate === true || lock.allow_private === true, userAgent: opts.userAgent || lock.user_agent || undefined, referer: f.page, noRetry: true });
      if (r.ok && sha256(r.body) === old.sha256) match = true;
    }
    // Strict: a copy that matches the lock means the new version is served some of the time, which
    // is how a skimmer that loads on some visits looks. It stays HIGH and says so.
    if (match && (lock.strict === true || now.strict === true)) { out.push({ ...f, detail: f.detail + '; it also served the recorded version on a later download, so the new version is served only some of the time', served_in_versions: true }); continue; }
    out.push(match ? { ...f, level: 'info', code: 'script_served_in_versions', detail: `${f.script} is served in more than one version: one download matched the lock, another did not, and the other version names no new website (CDN edges or an A/B build)` } : f);
  }
  return out;
}

/** What a snapshot could not read: pages and scripts. An empty list means it is complete. */
function incomplete(snap) {
  const out = [];
  for (const [url, p] of Object.entries(snap.pages || {})) {
    if (p.error) { out.push(`${url}: the page (${p.error})`); continue; }
    for (const s of p.scripts || []) if (s.error) out.push(`${url}: ${s.src} (${s.error}${/429/.test(s.error) ? ': the site limits how fast it is downloaded; run again later, or with --concurrency 2' : ''})`);
  }
  return out;
}

/**
 * How well this run watched, kept apart from what it found: how much was read, under which rules,
 * and which scripts can only be watched for new websites and decoding (rebuilt on every download).
 * A run with no findings and a short read is not a clean run, and this says so.
 */
function coverage(lock, snap) {
  let pagesRead = 0, scriptsRead = 0, scriptsTotal = 0;
  const rebuilt = new Set();
  const defaultsOn = !(lock.no_default_volatile || snap.no_default_volatile);
  const userVolatile = [...new Set([...(lock.volatile || []), ...(snap.volatile || [])])];
  for (const [url, p] of Object.entries(snap.pages || {})) {
    if (!p.error) pagesRead++;
    const old = (lock.pages || {})[url] || {};
    const pageHost = hostOf(p.final_url || url);
    const before = new Map((old.scripts || []).map(x => [x.key, x]));
    for (const sc of p.scripts || []) {
      scriptsTotal++;
      if (!sc.error) scriptsRead++;
      const o = before.get(sc.key) || {};
      if (sc.changes_every_load || o.changes_every_load || (defaultsOn && isBotDefense(sc.src, pageHost)) || isVolatile(userVolatile, sc.key)) rebuilt.add(sc.src);
    }
  }
  const notRead = incomplete(snap);
  return {
    complete: notRead.length === 0,
    checked_at: snap.taken_at || null,
    rules: (lock.strict === true || snap.strict === true) ? 'strict' : 'basic',
    browser: lock.browser === true || snap.browser === true,
    phone_compared: lock.compare_agents === true || snap.compare_agents === true,
    pages: { read: pagesRead, total: Object.keys(snap.pages || {}).length },
    scripts: { read: scriptsRead, total: scriptsTotal },
    not_read: notRead,
    new_websites_only: [...rebuilt].sort(),
  };
}

/** Everything that differs between the accepted lock and a new snapshot, worst first. */
function compare(lock, now) {
  if (!lock || ![2, LOCK_VERSION].includes(lock.version)) throw new Error('not a scriptwatch lock file this version can read (version ' + (lock && lock.version) + '). Run init again.');
  if (!Object.keys(lock.pages || {}).length) throw new Error('the lock file lists no pages');
  const out = [];
  // --strict (payment pages): a change no rule can explain is HIGH, not a note.
  const strict = lock.strict === true || now.strict === true;
  // Your own --volatile list is your choice; the default vendor list is ours, and in strict mode a
  // code change in one of those files is HIGH (only a change of strings and numbers is a note).
  const userVolatile = [...new Set([...(lock.volatile || []), ...(now.volatile || [])])];
  const defaultsOn = !(lock.no_default_volatile || now.no_default_volatile);
  // Same code: the same shape, and in strict mode the same long strings and long tokens too (a
  // lock from before 0.4.5 has no strict shape, so it is compared by shape until it is accepted).
  const sameCode = (o, s) => {
    if (s.builds_address) return false;
    // Strict, both recorded by 0.4.5 or later: the strict shape decides (it keeps long strings and
    // only folds a run of the same list item into one).
    if (strict && o.shape_strict && s.shape_strict) return o.shape_strict === s.shape_strict;
    return !!(o.shape && s.shape && o.shape === s.shape);
  };
  for (const [url, cur] of Object.entries(now.pages)) {
    const old = lock.pages[url];
    if (!old) { out.push(finding('info', 'page_new', url, 'page is not in the lock file yet; run accept to add it')); continue; }
    if (cur.error) { out.push(finding('high', 'page_not_checked', url, `could not read the page (${cur.error}). Nothing on it was checked.`)); continue; }
    if (old.error) { out.push(finding('high', 'page_baseline_missing', url, 'the lock has no good copy of this page, so nothing was compared; run accept')); continue; }

    if ((old.base || null) !== (cur.base || null)) {
      out.push(finding('critical', 'base_changed', url, `the page's <base href> changed from ${old.base || 'none'} to ${cur.base || 'none'}; relative scripts now load from there`));
    }

    const oldByKey = new Map(old.scripts.map(s => [s.key, s]));
    const curByKey = new Map(cur.scripts.map(s => [s.key, s]));
    if (cur.truncated) out.push(finding('high', 'too_many_scripts', url, `the page loaded more scripts than scriptwatch keeps (${cur.truncated} over the limit), so some were not checked`));
    const pageHost = hostOf(cur.final_url || url);
    const knownHosts = knownSet([pageHost, hostOf(old.final_url || url), ...old.scripts.map(s => hostKey(s.src)), ...old.inline_names_hosts, ...(old.targets || []).map(t => t.host), ...(old.runtime_alt_hosts || [])]);
    for (const s of old.scripts) { for (const h of s.names_hosts || []) knownHosts.add(h); if (s.served_from) knownHosts.add(s.served_from); }

    // Scripts added at run time (browser mode): ad and tag scripts load new
    // files with random names on every visit, so they are judged by host.
    // A run-time script from a host the page never used is the alarm.
    const runtimeHostsReported = new Set();
    for (const s of cur.scripts) {
      const prev = oldByKey.get(s.key);
      if (s.kind !== 'runtime' || (prev && prev.kind !== 'runtime')) continue;
      const hk = hostKey(s.src);
      if (!knownHosts.has(hk) && !runtimeHostsReported.has(siteOf(hk))) {
        runtimeHostsReported.add(siteOf(hk));
        out.push(finding('critical', 'runtime_new_host', url, `while the page ran, it loaded a script from a host it never used: ${s.src}`, { script: s.src, host: s.host }));
      }
      if (s.error) continue;
      const fresh = (s.names_hosts || []).filter(h => !knownHosts.has(h));
      if (prev && !prev.error && prev.sha256 !== s.sha256 && !fresh.length && newlyHides(prev, s).length) {
        out.push(finding('high', 'script_hides_address', url, `${s.src}, added while the page ran, changed and now names ${newlyHides(prev, s).join(', ')} in a hidden form (a user@ part, string escapes, backslashes or a percent-encoded host), which it did not before`, { script: s.src, hidden_hosts: newlyHides(prev, s) }));
      } else if (prev && !prev.error && prev.sha256 !== s.sha256 && !fresh.length && newlyBuilds(prev, s)) {
        out.push(finding('high', 'script_now_builds_address', url, `${s.src}, added while the page ran, changed and now puts a web address together from pieces or decodes text at run time, which it did not do before`, { script: s.src }));
      } else if (prev && !prev.error && prev.sha256 !== s.sha256 && !fresh.length) {
        const pageHost = hostOf(((lock.pages[url] || {}).final_url) || url);
        // Rebuilt on every download (bot protection, a learned per-visit file): its code cannot be
        // compared, so only new websites and decoding are watched (listed in the run's coverage).
        const rebuilt = prev.changes_every_load || (defaultsOn && isBotDefense(s.src, pageHost));
        // A vendor file (Tag Manager, Bing...) is HIGH only for code with new words, as for files.
        const vendor = defaultsOn && (WORD_FILE(s.src) || isFirstPartyTagManager(s.src, pageHost));
        const vendorQuiet = vendor && !newWordCount(prev, s);
        out.push(finding(strict && !sameCode(prev, s) && !rebuilt && !vendorQuiet && !isVolatile(userVolatile, s.key) ? 'high' : 'info', 'runtime_script_changed', url, `${s.src}, added while the page ran, changed (${prev.bytes} to ${s.bytes} bytes)${sameCode(prev, s) ? ' in its strings and numbers only' : ''} and names no new host`, { script: s.src, ...(rebuilt ? { rebuilt: true } : {}) }));
      }
      if (fresh.length) out.push(finding('high', 'runtime_names_new_host', url, `a script added while the page ran names ${fresh.slice(0, 5).join(', ')}${fresh.length > 5 ? ' and more' : ''} ${NAMED}: ${s.src}`, { script: s.src, new_hosts: fresh }));
    }
    const runtimeBefore = old.scripts.filter(s => s.kind === 'runtime').length;
    const runtimeNow = cur.scripts.filter(s => s.kind === 'runtime').length;

    for (const s of cur.scripts) {
      const o = oldByKey.get(s.key);
      // A run-time row is judged above, unless the lock had it in the HTML:
      // a script moved from the HTML to being added at run time is compared byte for byte.
      if (s.kind === 'runtime' && !(o && o.kind !== 'runtime')) continue;
      const newHost = !knownHosts.has(hostKey(s.src));
      if (!o || o.error) {
        if (s.error) {
          out.push(finding(newHost ? 'critical' : 'high', 'script_added_unread', url, `a new script ${newHost ? 'from a host this page never used ' : ''}that could not be downloaded (${s.error}), so what it does is unknown: ${s.src}`, { script: s.src, host: s.host }));
        } else if (newHost) {
          out.push(finding('critical', 'script_added_new_host', url, `a new script from a host this page never used: ${s.src}`, { script: s.src, host: s.host }));
        } else {
          out.push(finding('high', 'script_added', url, `a new script: ${s.src}`, { script: s.src }));
        }
        continue;
      }
      if (s.missing) {
        if (!o.missing) out.push(finding('info', 'script_now_missing', url, `${s.src} now answers ${s.missing}: the page links a file that is gone`, { script: s.src }));
        continue;
      }
      if (o.missing && !s.error) {
        const fresh = (s.names_hosts || []).filter(h => !knownHosts.has(h));
        out.push(finding(fresh.length ? 'critical' : 'high', 'script_now_serves_code', url, `${s.src} answered ${o.missing} when the lock was written and now serves code (${s.bytes} bytes)${fresh.length ? `, naming ${fresh.join(', ')} ${NAMED}` : ''}; a skimmer can take over a dead link`, { script: s.src, ...(fresh.length ? { new_hosts: fresh } : {}) }));
        continue;
      }
      if (s.error) { out.push(finding('high', 'script_not_checked', url, `${s.src}: could not download it (${s.error}), so it was not checked`, { script: s.src })); continue; }
      if (o.masked && s.masked && cur.read_twice && old.read_twice) {
        old.varying_params = old.varying_params || []; cur.varying_params = cur.varying_params || [];
        const varies = new Set([...old.varying_params, ...cur.varying_params]);
        const swapped = Object.keys(o.masked).filter(k => k in s.masked && s.masked[k] !== o.masked[k] && !varies.has(k) && !notAnId(o.masked[k]) && !notAnId(s.masked[k]));
        if (swapped.length) out.push(finding('high', 'script_id_changed', url, `${s.src}: ${swapped.join(', ')} changed from ${swapped.map(k => o.masked[k]).join(', ')}, a value that stayed the same when the page was read twice; an account or pixel id may have been swapped. If it is a token that changes every hour or day, run: scriptwatch accept --ignore-param ${swapped[0]}`, { script: s.src, params: swapped }));
      }
      // New when the lock had no difference, or when the phone's copy names a website it did not.
      const phoneNew = s.differs_by_agent && (!o.differs_by_agent || s.differs_by_agent.phone_names_hosts.some(h => !(o.differs_by_agent.phone_names_hosts || []).includes(h)));
      if (phoneNew) {
        const d = { ...s.differs_by_agent, phone_names_hosts: s.differs_by_agent.phone_names_hosts.filter(h => !knownHosts.has(h) || !o.differs_by_agent) };
        // The store's own code treating phones differently is suspicious; a
        // vendor shipping a phone build (Google Pay does) is not, unless the
        // phone's copy names a new website.
        const ownCode = siteOf(hostOf(s.src)) === siteOf(hostOf(old.final_url || url));
        out.push(finding(d.phone_names_hosts.length ? 'critical' : ownCode ? 'high' : 'info', 'script_differs_by_browser', url, `${s.src} is now served differently to a phone than to a desktop browser (${d.bytes_desktop} and ${d.bytes_phone} bytes)${d.phone_names_hosts.length ? `, and the phone's copy names ${d.phone_names_hosts.join(', ')} ${NAMED}` : ''}; skimmers do this to hide from scanners`, { script: s.src, ...(d.phone_names_hosts.length ? { new_hosts: d.phone_names_hosts } : {}) }));
      }
      if (o.integrity && !s.integrity) out.push(finding('high', 'integrity_removed', url, `${s.src} lost its integrity attribute, so a browser will now run it even if its bytes change`, { script: s.src }));
      if (s.integrity_mismatch && !o.integrity_mismatch) out.push(finding('info', 'integrity_mismatch', url, `${s.src} no longer matches its integrity attribute; browsers will refuse to run it`, { script: s.src }));
      if (s.served_from && s.served_from !== o.served_from && !knownHosts.has(s.served_from)) {
        out.push(finding('critical', 'script_redirects_new_host', url, `${s.src} now redirects to ${s.served_from}`, { script: s.src, host: s.served_from }));
      }
      if (o.sha256 !== s.sha256) {
        const before = new Set(o.names_hosts || []);
        // A vendor's own subdomains (www.clarity.ms naming b.clarity.ms) are not new.
        const ownSites = new Set([siteOf(s.host), ...[...before].map(siteOf)]);
        const fresh = (s.names_hosts || []).filter(h => !before.has(h) && !ownSites.has(siteOf(h)));
        const extra = { script: s.src, bytes_before: o.bytes, bytes_now: s.bytes };
        if (fresh.length && fresh.every(isDocHost)) out.push(finding('high', 'script_changed_names_doc_host', url, `${s.src} changed and now names ${fresh.join(', ')} (usually documentation or a licence, not a destination)`, { ...extra, new_hosts: fresh }));
        else if (fresh.length) out.push(finding('critical', 'script_changed_names_new_host', url, `${s.src} changed and now names ${fresh.join(', ')} ${NAMED}`, { ...extra, new_hosts: fresh }));
        // Checked before any rule that makes a change a note (known vendor,
        // bot protection, rebuilt per visitor, your --volatile list, served in
        // versions): a file that starts decoding text or putting an address
        // together from pieces is how a skimmer hides where it sends data.
        else if (newlyHides(o, s).length) out.push(finding('high', 'script_hides_address', url, `${s.src} changed and now names ${newlyHides(o, s).join(', ')} in a hidden form (a user@ part, string escapes, backslashes or a percent-encoded host), which it did not before; a text search would miss it`, { ...extra, hidden_hosts: newlyHides(o, s) }));
        else if (newlyBuilds(o, s)) out.push(finding('high', 'script_now_builds_address', url, `${s.src} changed and now puts a web address together from pieces or decodes text at run time (atob, fromCharCode, string joins, eval), which it did not do before; a skimmer does this to hide where it sends data`, extra));
        else if (sameCode(o, s)) out.push(finding('info', 'script_values_changed', url, `${s.src} changed only in its strings and numbers (tokens, ids, prices); its code is the same`, extra));
        else if (defaultsOn && isBotDefense(s.src, hostOf(old.final_url || url))) out.push(finding('info', 'volatile_script_changed', url, `${s.src} changed; it is bot protection served from the store's own address (Akamai, Kasada), rebuilt on every download, so only new websites and decoding are watched in it`, { ...extra, rebuilt: true }));
        else if (o.changes_every_load) out.push(finding('info', 'volatile_script_changed', url, `${s.src} changed; it also changed between two downloads when the lock was written, so it is rebuilt per visitor and only new websites and decoding are watched in it`, { ...extra, rebuilt: true }));
        else if (isVolatile(userVolatile, s.key)) out.push(finding('info', 'volatile_script_changed', url, `${s.src} changed (${o.bytes} to ${s.bytes} bytes); it is on your --volatile list, and it names no new host`, extra));
        else if (defaultsOn && (isFirstPartyTagManager(s.src, hostOf(old.final_url || url)) || isVolatile(DEFAULT_VOLATILE, s.key))) {
          const what = isFirstPartyTagManager(s.src, hostOf(old.final_url || url)) ? 'a Google Tag Manager container served from the store\'s own address' : 'a vendor file that is often rebuilt';
          // In strict mode new code is new code, whoever usually ships it: a tag manager or an A/B
          // tool is how a skimmer reaches a checkout. Without --strict it stays a note.
          // Strict: new words in the code are HIGH. The same words rearranged (Google rebuilding the
          // container) is a note. A lock from before 0.4.5 has no words: as before, a note.
          const added = newWordCount(o, s);
          out.push(strict && added
            ? finding('high', 'vendor_script_code_changed', url, `${s.src} changed (${o.bytes} to ${s.bytes} bytes) and its code uses ${added} word(s) it did not use before; it is ${what}, so this is often a publish or a vendor update, but new code is checked whoever ships it`, extra)
            : finding('info', 'volatile_script_changed', url, `${s.src} changed; it is ${what}, and it names no new host${strict && added === 0 ? ' and uses no word its code did not use before' : ''}${strict && added === null ? ' (the lock was written before 0.4.5: run accept once so its code is compared)' : ''}`, extra));
        }
        else out.push(finding('high', 'script_changed', url, `${s.src} changed (${o.bytes} to ${s.bytes} bytes)`, extra));
      }
    }
    if (runtimeBefore || runtimeNow) {
      const added = cur.scripts.filter(s => s.kind === 'runtime' && !oldByKey.has(s.key)).length;
      if (added) out.push(finding('info', 'runtime_files_changed', url, `while the page ran it loaded ${runtimeNow} script files (${runtimeBefore} last time), ${added} with names not seen before, all from hosts it already used`));
    }
    for (const o of old.scripts) if (o.kind !== 'runtime' && !curByKey.has(o.key)) out.push(finding('info', 'script_removed', url, `no longer loaded: ${o.src}`, { script: o.src }));

    // Where the page sends people or data. A form that starts posting to a
    // new host is the classic card skim.
    const oldTargets = new Set((old.targets || []).map(t => t.kind + ' ' + t.host));
    for (const t of cur.targets || []) {
      if (oldTargets.has(t.kind + ' ' + t.host) || knownHosts.has(t.host)) continue;
      const level = t.kind === 'form' ? 'critical' : 'high';
      const what = { form: 'a form now sends to', frame: 'a frame now loads', refresh: 'the page now redirects to', object: 'an embedded object now loads from' }[t.kind];
      out.push(finding(level, 'target_new_host', url, `${what} a host the page never used: ${t.host}`, { kind: t.kind, host: t.host }));
    }

    // The page's Content-Security-Policy, as the server sent it and in <meta> tags.
    const seen = (p, k, single) => (p.header_seen && k in p.header_seen ? p.header_seen[k] : [single || null]);
    const oc = old.csp || {}, cc = cur.csp || {};
    // Only an enforcing policy lets a page load or send anything; Report-Only does not.
    const allowedBefore = new Set([...seen(old, 'csp:header', oc.header), ...(oc.meta || [])].flatMap(p => [...cspHosts(p)]));
    const allowedNow = [...new Set([...seen(cur, 'csp:header', cc.header), ...(cc.meta || [])].flatMap(p => [...cspHosts(p)]))];
    const cspFresh = allowedNow.filter(h => !allowedBefore.has(h) && (h === '*' || !knownHosts.has(h.replace(/^\*\./, ''))));
    const hadPolicy = !!(seen(old, 'csp:header', oc.header).some(Boolean) || (oc.meta || []).length);
    if (old.csp && cspFresh.length) {
      // An edited policy is how current kits get their host in. A policy that
      // appears on a page that had none is usually hardening, but one that
      // names a website the page never used is not, so it still fails the build.
      out.push(finding(hadPolicy ? 'critical' : 'high', 'csp_allows_new_host', url, `the page's Content-Security-Policy ${hadPolicy ? 'now lets' : 'appeared, and lets'} it load from or send to ${cspFresh.join(', ')}, a website it never used`, { new_hosts: cspFresh }));
    }
    const notYet = [old.csp === undefined && 'the Content-Security-Policy', old.headers === undefined && 'security headers (HSTS, Permissions-Policy, X-Frame-Options and others)', old.read_twice === undefined && 'account ids in script addresses', (old.inline || []).some(x => !x.shape) && 'code compared by its shape, so tokens in the page are notes'].filter(Boolean);
    if (notYet.length) out.push(finding('info', 'baseline_predates', url, `your lock file was written by an older scriptwatch, so these are not watched yet: ${notYet.join('; ')}. Look at the page, then run scriptwatch accept to start watching them`, { not_watched: notYet }));
    if (old.headers) {
      for (const h of SECURITY_HEADERS) {
        const was = seen(old, h, (old.headers || {})[h]), now = seen(cur, h, (cur.headers || {})[h]);
        const nv = now.filter(v => !was.includes(v));
        if (!nv.length) continue;
        const a = was.find(v => v) || null, b = nv[0];
        out.push(finding(a ? 'high' : 'info', 'header_changed', url, `the ${h} header ${!b ? 'was removed' : !a ? 'was added' : `changed from "${a.slice(0, 120)}" to "${b.slice(0, 120)}"`}`, { header: h, before: a, now: b }));
      }
    }
    for (const [k, label] of (old.csp ? [['header', 'Content-Security-Policy header'], ['report_only', 'Content-Security-Policy-Report-Only header']] : [])) {
      const was = seen(old, 'csp:' + k, oc[k]), nowSeen = seen(cur, 'csp:' + k, cc[k]);
      const nv = nowSeen.filter(v => !was.includes(v));
      if (!nv.length) continue;
      const ok_ = was.find(v => v) || null, ck = nv[0];
      const what = !ck ? 'was removed' : !ok_ ? 'was added' : 'changed';
      // Report-Only blocks nothing: an added or edited one is a note.
      const lvl = k === 'report_only' ? (ck ? 'info' : 'high') : (ck && !ok_ ? 'info' : 'high');
      out.push(finding(lvl, 'csp_changed', url, `the page's ${label} ${what}${ck && ok_ ? `: ${ck.slice(0, 300)}` : ''}`, { before: ok_, now: ck }));
    }
    if (old.csp && JSON.stringify(oc.meta || []) !== JSON.stringify(cc.meta || [])) {
      const added = !(oc.meta || []).length;
      out.push(finding(added ? 'info' : 'high', 'csp_meta_changed', url, `a Content-Security-Policy in a <meta> tag ${added ? 'was added' : (cc.meta || []).length ? 'changed' : 'was removed'}`, { before: oc.meta || [], now: cc.meta || [] }));
    }

    const oldInlineHosts = new Set(old.inline_names_hosts);
    const freshInline = cur.inline_names_hosts.filter(h => !oldInlineHosts.has(h) && !knownHosts.has(h));
    if (freshInline.length && freshInline.every(isDocHost)) out.push(finding('high', 'inline_names_doc_host', url, `code written into the page now names ${freshInline.join(', ')} (usually documentation, not a destination)`, { new_hosts: freshInline }));
    else if (freshInline.length) out.push(finding('critical', 'inline_names_new_host', url, `code written into the page now names ${freshInline.join(', ')} ${NAMED}`, { new_hosts: freshInline }));
    // Compared by shape when both sides have it (0.3.0 on), so a new request id
    // or token inside the page's code is not a change; new code still is.
    const byShape = old.inline.every(x => x.shape) && cur.inline.every(x => x.shape);
    const ik = (x) => (byShape ? x.shape : x.sha256);
    const oldInline = new Set([...old.inline.map(ik), ...(byShape ? old.inline_alt || [] : [])]);
    const curInline = new Set(cur.inline.map(ik));
    const addedRows = cur.inline.filter(s => !oldInline.has(ik(s)));
    const gone = [...oldInline].filter(h => !curInline.has(h)).length;
    if (cur.phone_only_inline && old.phone_only_inline) {
      const pk = (x) => x.shape || x.sha256;
      const was = new Set([...old.phone_only_inline.map(pk), ...old.phone_only_inline.map(x => x.sha256)]);
      const hid = cur.phone_only_inline.filter(x => x.builds_address && !was.has(pk(x)) && !was.has(x.sha256));
      if (hid.length) out.push(finding('high', 'phone_inline_differs', url, `the page given to a phone has ${hid.length} script(s) a desktop browser is not given, and they put a web address together from pieces or decode one; skimmers do this to hide from scanners`));
    }
    // Counted, not matched: inline code that already did this and only changed
    // its tokens is not new, but one more script doing it is.
    const nb = (rows) => rows.filter(x => x.builds_address).length;
    const extraBuilders = nb(cur.inline) - nb(old.inline);
    if (extraBuilders > 0 && old.read_twice !== undefined) out.push(finding('high', 'inline_builds_address', url, `${extraBuilders} more script(s) in the page now put a web address together from pieces or decode one at run time (string joins, atob, fromCharCode, eval); a skimmer does this to hide where it sends the card`));
    const inlineHid = newlyHides({ hides_address: old.inline_hides_address }, { hides_address: cur.inline_hides_address });
    if (inlineHid.length) out.push(finding('high', 'inline_hides_address', url, `code written into the page now names ${inlineHid.join(', ')} in a hidden form (a user@ part, string escapes, backslashes or a percent-encoded host); a text search would miss it`, { hidden_hosts: inlineHid }));
    const loaders = addedRows.filter(s => /importmap|data|srcdoc/.test(s.kind));
    if (loaders.length) out.push(finding('high', 'inline_loader_changed', url, `${loaders.length} new or changed ${[...new Set(loaders.map(s => s.kind))].join(', ')} script(s) in the page`));
    if (addedRows.length || gone) out.push(finding(strict && addedRows.length ? 'high' : 'info', 'inline_changed', url, `scripts written into the page: ${addedRows.length} new or changed, ${gone} gone (often normal: tokens, prices, A/B tests)`));
  }
  for (const url of Object.keys(lock.pages)) if (!now.pages[url]) out.push(finding('info', 'page_not_watched', url, 'in the lock file but not checked this run'));
  return out.sort((a, b) => LEVELS[b.level] - LEVELS[a.level]);
}

/**
 * The exit code a command line or CI job should use: 1 when something HIGH or
 * CRITICAL changed; 3 when nothing changed that could be checked but a page or
 * script could not be read; 0 otherwise.
 */
function exitCodeFor(findings) {
  const bad = findings.filter(f => LEVELS[f.level] >= LEVELS.high);
  if (bad.some(f => !INCOMPLETE_CODES.has(f.code))) return 1;
  return bad.length ? 3 : 0;
}

/** A short id for a finding, the same on every run while the finding is the same. */
function findingId(f) {
  return sha256(Buffer.from([f.code, f.page, f.script || '', (f.new_hosts || []).join(','), f.header || '', (f.params || []).join(',')].join('|'))).slice(0, 12);
}

module.exports = { codeShape, coverage, scriptRow, confirmChanges, snapshot, compare, exitCodeFor, findingId, INCOMPLETE_CODES, incomplete, hostKey, extractScripts, isBotDefense, isFirstPartyTagManager, DEFAULT_VOLATILE, shapeOf, scriptKey, sriMatches, siteOf, LOCK_VERSION, looksLikeChallenge };
