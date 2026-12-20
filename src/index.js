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
const { hostsIn } = require('./hosts');

const LOCK_VERSION = 2;
const LEVELS = { critical: 3, high: 2, info: 1 };
const MAX_SCRIPTS = 1500;
// Query parameters that only bust caches. Anything else in a script URL
// (?id=G-XXXX, ?container=...) names WHAT runs, so it stays in the key.
const CACHE_PARAMS = new Set(['v', 'ver', 'version', '_', 't', 'ts', 'cb', 'cachebust', 'hash', 'rev']);

const sha256 = (buf) => crypto.createHash('sha256').update(buf).digest('hex');

// A value that is a session id, a timestamp or a random token says nothing
// about which script runs (dynamicyield puts a new jsession in every load).
function looksRandom(v) {
  if (/^\d{10,}$/.test(v)) return true;
  return v.length >= 16 && /^[A-Za-z0-9_.~-]+$/.test(v) && /\d/.test(v) && /[A-Za-z]/.test(v);
}

function scriptKey(abs, extraIgnore = [], keepRandom = false) {
  let u;
  try { u = new URL(abs); } catch (_) { return abs; }
  const keep = [];
  for (const [k, v] of u.searchParams) if (!CACHE_PARAMS.has(k.toLowerCase()) && !extraIgnore.includes(k) && (keepRandom || !looksRandom(v))) keep.push([k, v]);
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
  'railway.app', 'supabase.co', 'cyclic.app', 'pythonanywhere.com', 'weebly.com', 'tumblr.com', 'jimdosite.com', 'shopifypreview.com'];
// Public CDNs that serve anyone's package: the package is the "host".
const OPEN_CDN = { 'cdn.jsdelivr.net': 2, 'fastly.jsdelivr.net': 2, 'unpkg.com': 1, 'esm.sh': 1, 'cdn.skypack.dev': 1, 'raw.githubusercontent.com': 1,
  'gitcdn.link': 2, 'cdnjs.cloudflare.com': 3, 'cdn.statically.io': 2, 'rawcdn.githack.com': 1, 'raw.githack.com': 1, 'gist.githubusercontent.com': 1 };

// What a script source is judged by: its host, or host plus package on a public CDN.
function hostKey(abs) {
  let u;
  try { u = new URL(abs); } catch (_) { return String(abs).slice(0, 40); }
  if (u.protocol === 'data:') return 'data:';
  const segs = OPEN_CDN[u.hostname];
  if (!segs) return u.host;
  const parts = u.pathname.split('/').filter(Boolean).slice(0, segs).map(p => p.replace(/@[^/]*$/, ''));
  return u.host + '/' + parts.join('/');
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

function scriptRow(s, body, finalUrl, integrity) {
  const row = { key: s.key, src: s.src, host: hostOf(s.src), kind: s.kind };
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
  const { base, external, inline, targets } = extractScripts(html);
  let resolveFrom = page.url;
  if (base) { try { resolveFrom = new URL(base, page.url).href; } catch (_) {} }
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
    pages,
  };
}

function finding(level, code, page, detail, extra = {}) { return { level, code, page, detail, ...extra }; }

function isVolatile(lock, key) {
  return (lock.volatile || []).some(prefix => key.startsWith(prefix));
}

/** Everything that differs between the accepted lock and a new snapshot, worst first. */
function compare(lock, now) {
  if (!lock || lock.version !== LOCK_VERSION) throw new Error('not a scriptwatch lock file this version can read (version ' + (lock && lock.version) + '). Run init again.');
  if (!Object.keys(lock.pages || {}).length) throw new Error('the lock file lists no pages');
  const out = [];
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
        out.push(finding('info', 'runtime_script_changed', url, `${s.src}, added while the page ran, changed (${prev.bytes} to ${s.bytes} bytes) and names no new host`, { script: s.src }));
      }
      if (fresh.length) out.push(finding('high', 'runtime_names_new_host', url, `a script added while the page ran names ${fresh.slice(0, 5).join(', ')}${fresh.length > 5 ? ' and more' : ''}: ${s.src}`, { script: s.src, new_hosts: fresh }));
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
        if (fresh.length) out.push(finding('critical', 'script_changed_names_new_host', url, `${s.src} changed and now names ${fresh.join(', ')}`, { ...extra, new_hosts: fresh }));
        else if (isVolatile(lock, s.key)) out.push(finding('info', 'volatile_script_changed', url, `${s.src} changed (${o.bytes} to ${s.bytes} bytes); it is on your list of scripts that change often, and it names no new host`, extra));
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

    const oldInlineHosts = new Set(old.inline_names_hosts);
    const freshInline = cur.inline_names_hosts.filter(h => !oldInlineHosts.has(h) && !knownHosts.has(h));
    if (freshInline.length) out.push(finding('critical', 'inline_names_new_host', url, `code written into the page now names ${freshInline.join(', ')}`, { new_hosts: freshInline }));
    const oldInline = new Set(old.inline.map(s => s.sha256));
    const curInline = new Set(cur.inline.map(s => s.sha256));
    const addedRows = cur.inline.filter(s => !oldInline.has(s.sha256));
    const gone = [...oldInline].filter(h => !curInline.has(h)).length;
    const loaders = addedRows.filter(s => /importmap|data|srcdoc/.test(s.kind));
    if (loaders.length) out.push(finding('high', 'inline_loader_changed', url, `${loaders.length} new or changed ${[...new Set(loaders.map(s => s.kind))].join(', ')} script(s) in the page`));
    if (addedRows.length || gone) out.push(finding('info', 'inline_changed', url, `scripts written into the page: ${addedRows.length} new or changed, ${gone} gone (often normal: tokens, prices, A/B tests)`));
  }
  for (const url of Object.keys(lock.pages)) if (!now.pages[url]) out.push(finding('info', 'page_not_watched', url, 'in the lock file but not checked this run'));
  return out.sort((a, b) => LEVELS[b.level] - LEVELS[a.level]);
}

/** The exit code a command line or CI job should use: 1 when anything high or critical. */
function exitCodeFor(findings) {
  return findings.some(f => LEVELS[f.level] >= LEVELS.high) ? 1 : 0;
}

module.exports = { snapshot, compare, exitCodeFor, scriptKey, sriMatches, siteOf, LOCK_VERSION, looksLikeChallenge };
