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
const { hostsIn, OPEN_CDN, pathKey } = require('./hosts');

const LOCK_VERSION = 3;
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
const INCOMPLETE_CODES = new Set(['page_not_checked', 'script_not_checked', 'page_baseline_missing', 'too_many_scripts']);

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
function maskedParams(abs, extraIgnore = []) {
  let u;
  try { u = new URL(abs); } catch (_) { return {}; }
  const out = {};
  for (const [k, v] of u.searchParams) if (!CACHE_PARAMS.has(k.toLowerCase()) && !extraIgnore.includes(k) && !ID_PARAMS.has(k.toLowerCase()) && looksRandom(v)) out[k] = v;
  return out;
}

function scriptKey(abs, extraIgnore = [], keepRandom = false) {
  let u;
  try { u = new URL(abs); } catch (_) { return abs; }
  const keep = [];
  for (const [k, v] of u.searchParams) if (!CACHE_PARAMS.has(k.toLowerCase()) && !extraIgnore.includes(k) && (keepRandom || ID_PARAMS.has(k.toLowerCase()) || !looksRandom(v))) keep.push([k, v]);
  keep.sort((a, b) => (a[0] + '=' + a[1] < b[0] + '=' + b[1] ? -1 : 1));
  const q = keep.map(([k, v]) => encodeURIComponent(k) + '=' + encodeURIComponent(v)).join('&');
  return u.origin + u.pathname + (q ? '?' + q : '');
}

function hostOf(abs) { try { return new URL(abs).host; } catch (_) { return ''; } }

// The registrable part of a host (b.clarity.ms -> clarity.ms), so a vendor's
// own subdomains are not a new host. Close enough for an alarm, not a
// public-suffix list: a few two-part endings are known.
const TWO_PART = new Set(['co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'co.jp', 'ne.jp', 'or.jp', 'co.nz', 'com.br', 'com.mx', 'co.in', 'co.za', 'com.sg', 'com.tr', 'co.kr', 'com.cn', 'com.hk', 'com.tw', 'co.id', 'com.my', 'com.ph']);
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
  // the same company as ajax.googleapis.com). Found by an outside review, 2026-12-20.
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
  const h = String(host).split(':')[0].toLowerCase();
  if (SHARED.some(sfx => h === sfx || h.endsWith('.' + sfx))) return h;
  if (/^[\d.]+$/.test(h) || h.includes(']')) return h;
  const parts = h.split('.');
  if (parts.length <= 2) return h;
  const last2 = parts.slice(-2).join('.');
  return TWO_PART.has(last2) ? parts.slice(-3).join('.') : last2;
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

// Nonces change on every load by design; the rest of a policy should not.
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

function scriptRow(s, body, finalUrl, integrity) {
  const masked = maskedParams(s.src);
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
    names_hosts: [...hostsIn(body.toString('latin1'))].sort(),
  };
}

async function snapshotPage(url, opts) {
  let page;
  let loaded = null;
  if (opts.browser) {
    try { loaded = await require('./browser').browserLoad(url, opts); } catch (e) { return { error: 'browser: ' + e.message.slice(0, 200), final_url: url }; }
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
  if (again.ok && !looksLikeChallenge(again.body.toString('utf8'))) {
    varying = new Set();
    const byPath = new Map();
    const note = (src, from) => { try { const u = new URL(src, from); const k = u.origin + u.pathname; const m = maskedParams(u.href, opts.ignoreParams); if (!byPath.has(k)) byPath.set(k, []); byPath.get(k).push(m); } catch (_) {} };
    for (const sc of external) note(sc.src, resolveFrom);
    const second = extractScripts(again.body.toString('utf8'));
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
  const scripts = await pool(list, opts.concurrency || 6, async (s) => {
    const row = { key: s.key, src: s.src, host: hostOf(s.src), kind: s.kind };
    if (!/^https?:/.test(s.src)) return { ...row, error: 'not_http' };
    const b = fromBrowser.get(s.full);
    // A script added at run time is recorded as Chrome got it. A script named
    // in the HTML is downloaded plainly, as in the plain mode, so cookies and
    // personalised answers do not make it look changed on every run.
    if (s.kind === 'runtime') {
      if (b && b.body) return scriptRow(s, b.body, b.finalUrl, null);
      return { ...row, error: (b && b.error) || 'no_body' };
    }
    const r = await fetchText(s.src, { ...opts, referer: page.url });
    if (!r.ok) return { ...row, error: r.error || `status ${r.status}` };
    return scriptRow(s, r.body, r.url, s.integrity);
  });
  const inlineHosts = new Set();
  for (const s of inline) for (const h of hostsIn(s.text)) inlineHosts.add(h);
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
    ...(varying ? { varying_params: [...varying].sort() } : {}),
    ...(truncated ? { truncated } : {}),
    targets: [...targetRows.values()].sort((a, b) => (a.kind + a.host < b.kind + b.host ? -1 : 1)),
    scripts: scripts.sort((a, b) => (a.key < b.key ? -1 : 1)),
    inline: inline.map(s => ({ sha256: sha256(Buffer.from(s.text)), bytes: Buffer.byteLength(s.text), kind: s.kind }))
      .sort((a, b) => (a.sha256 < b.sha256 ? -1 : 1)),
    inline_names_hosts: [...inlineHosts].sort(),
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
    pages,
  };
}

function finding(level, code, page, detail, extra = {}) { return { level, code, page, detail, ...extra }; }

function isVolatile(prefixes, key) {
  return prefixes.some(prefix => key.startsWith(prefix));
}

/** What a snapshot could not read: pages and scripts. An empty list means it is complete. */
function incomplete(snap) {
  const out = [];
  for (const [url, p] of Object.entries(snap.pages || {})) {
    if (p.error) { out.push(`${url}: the page (${p.error})`); continue; }
    for (const s of p.scripts || []) if (s.error) out.push(`${url}: ${s.src} (${s.error})`);
  }
  return out;
}

/** Everything that differs between the accepted lock and a new snapshot, worst first. */
function compare(lock, now) {
  if (!lock || ![2, LOCK_VERSION].includes(lock.version)) throw new Error('not a scriptwatch lock file this version can read (version ' + (lock && lock.version) + '). Run init again.');
  if (!Object.keys(lock.pages || {}).length) throw new Error('the lock file lists no pages');
  const out = [];
  // --volatile on this run counts, not only what the lock file saved.
  const volatile = [...new Set([...(lock.volatile || []), ...(now.volatile || [])])];
  // --strict (payment pages): a change no rule can explain is HIGH, not a note.
  const strict = lock.strict === true || now.strict === true;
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
    const knownHosts = knownSet([pageHost, hostOf(old.final_url || url), ...old.scripts.map(s => hostKey(s.src)), ...old.inline_names_hosts, ...(old.targets || []).map(t => t.host)]);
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
      if (prev && !prev.error && prev.sha256 !== s.sha256 && !fresh.length) {
        out.push(finding(strict && !isVolatile(volatile, s.key) ? 'high' : 'info', 'runtime_script_changed', url, `${s.src}, added while the page ran, changed (${prev.bytes} to ${s.bytes} bytes) and names no new host`, { script: s.src }));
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
      if (s.error) { out.push(finding('high', 'script_not_checked', url, `${s.src}: could not download it (${s.error}), so it was not checked`, { script: s.src })); continue; }
      if (o.masked && s.masked && cur.varying_params && old.varying_params) {
        const varies = new Set([...old.varying_params, ...cur.varying_params]);
        const swapped = Object.keys(o.masked).filter(k => k in s.masked && s.masked[k] !== o.masked[k] && !varies.has(k));
        if (swapped.length) out.push(finding('high', 'script_id_changed', url, `${s.src}: ${swapped.join(', ')} changed from ${swapped.map(k => o.masked[k]).join(', ')}, a value that stayed the same when the page was read twice; an account or pixel id may have been swapped`, { script: s.src, params: swapped }));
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
        else if (isVolatile(volatile, s.key)) out.push(finding('info', 'volatile_script_changed', url, `${s.src} changed (${o.bytes} to ${s.bytes} bytes); it is on your list of scripts that change often, and it names no new host`, extra));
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
    const oc = old.csp || {}, cc = cur.csp || {};
    const allowedBefore = new Set([oc.header, oc.report_only, ...(oc.meta || [])].flatMap(p => [...cspHosts(p)]));
    const allowedNow = [...new Set([cc.header, cc.report_only, ...(cc.meta || [])].flatMap(p => [...cspHosts(p)]))];
    const cspFresh = allowedNow.filter(h => !allowedBefore.has(h) && (h === '*' || !knownHosts.has(h.replace(/^\*\./, ''))));
    const hadPolicy = !!(oc.header || oc.report_only || (oc.meta || []).length);
    if (old.csp && cspFresh.length) {
      // An edited policy is how current kits get their host in. A policy that
      // appears on a page that had none is usually hardening, but one that
      // names a website the page never used is not, so it still fails the build.
      out.push(finding(hadPolicy ? 'critical' : 'high', 'csp_allows_new_host', url, `the page's Content-Security-Policy ${hadPolicy ? 'now lets' : 'appeared, and lets'} it load from or send to ${cspFresh.join(', ')}, a website it never used`, { new_hosts: cspFresh }));
    }
    if (old.csp === undefined) out.push(finding('info', 'csp_not_in_lock', url, 'the lock file was written by scriptwatch 0.1 and has no Content-Security-Policy or security headers; run accept to start watching them'));
    if (old.headers) {
      for (const h of SECURITY_HEADERS) {
        const a = (old.headers || {})[h] || null, b = (cur.headers || {})[h] || null;
        if (a === b) continue;
        out.push(finding(a ? 'high' : 'info', 'header_changed', url, `the ${h} header ${!b ? 'was removed' : !a ? 'was added' : `changed from "${a.slice(0, 120)}" to "${b.slice(0, 120)}"`}`, { header: h, before: a, now: b }));
      }
    }
    for (const [k, label] of (old.csp ? [['header', 'Content-Security-Policy header'], ['report_only', 'Content-Security-Policy-Report-Only header']] : [])) {
      if ((oc[k] || null) === (cc[k] || null)) continue;
      const what = !cc[k] ? 'was removed' : !oc[k] ? 'was added' : 'changed';
      out.push(finding(cc[k] && !oc[k] ? 'info' : 'high', 'csp_changed', url, `the page's ${label} ${what}${cc[k] && oc[k] ? `: ${cc[k].slice(0, 300)}` : ''}`, { before: oc[k] || null, now: cc[k] || null }));
    }
    if (old.csp && JSON.stringify(oc.meta || []) !== JSON.stringify(cc.meta || [])) {
      const added = !(oc.meta || []).length;
      out.push(finding(added ? 'info' : 'high', 'csp_meta_changed', url, `a Content-Security-Policy in a <meta> tag ${added ? 'was added' : (cc.meta || []).length ? 'changed' : 'was removed'}`, { before: oc.meta || [], now: cc.meta || [] }));
    }

    const oldInlineHosts = new Set(old.inline_names_hosts);
    const freshInline = cur.inline_names_hosts.filter(h => !oldInlineHosts.has(h) && !knownHosts.has(h));
    if (freshInline.length && freshInline.every(isDocHost)) out.push(finding('high', 'inline_names_doc_host', url, `code written into the page now names ${freshInline.join(', ')} (usually documentation, not a destination)`, { new_hosts: freshInline }));
    else if (freshInline.length) out.push(finding('critical', 'inline_names_new_host', url, `code written into the page now names ${freshInline.join(', ')} ${NAMED}`, { new_hosts: freshInline }));
    const oldInline = new Set(old.inline.map(s => s.sha256));
    const curInline = new Set(cur.inline.map(s => s.sha256));
    const addedRows = cur.inline.filter(s => !oldInline.has(s.sha256));
    const gone = [...oldInline].filter(h => !curInline.has(h)).length;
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

module.exports = { snapshot, compare, exitCodeFor, findingId, INCOMPLETE_CODES, incomplete, scriptKey, sriMatches, siteOf, LOCK_VERSION, looksLikeChallenge };
