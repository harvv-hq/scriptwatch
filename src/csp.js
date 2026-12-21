'use strict';
// The shopper's side, without adding a script to the page.
//
// A Content-Security-Policy in Report-Only mode is a header, not a tag: every
// shopper's browser checks what the page actually loads and sends against it,
// blocks nothing, and posts a report for anything outside it. That is a free
// way to hear from real browsers, including the ones a skimmer shows its
// real copy to while scanners get a clean one.
//
//   suggestCsp(lock, opts)       -> a Report-Only policy built from what the lock recorded
//   parseReport(body, type)      -> the few fields kept from one browser report (no address, no query)
//   reportFindings(lock, rows)   -> findings: websites real browsers reached that the page never used

// siteOf and hostKey live in index.js; read lazily so index.js can require this file too.
const siteOf = (h) => require('./index').siteOf(h);
const hostKeyOf = (u) => require('./index').hostKey(u);

const EXTENSION = /^(chrome|moz|safari|ms-browser|edge)-extension:|^about:|^data:|^blob:/i;

function hostsOfLock(lock) {
  const scripts = new Set(), connect = new Set(), forms = new Set(), frames = new Set();
  const own = new Set();
  for (const [url, p] of Object.entries(lock.pages || {})) {
    try { own.add(new URL(p.final_url || url).host); } catch (_) {}
    for (const s of p.scripts || []) {
      try { const h = new URL(s.src).host; if (h) scripts.add(h); } catch (_) {}
      if (s.served_from) scripts.add(s.served_from);
      for (const h of s.names_hosts || []) if (!h.includes('/')) connect.add(h);
    }
    for (const h of p.inline_names_hosts || []) if (!h.includes('/')) connect.add(h);
    for (const t of p.targets || []) {
      const h = String(t.host).split('/')[0];
      if (!h || h.startsWith('data:')) continue;
      if (t.kind === 'form') forms.add(h); else if (t.kind === 'frame' || t.kind === 'object') frames.add(h);
    }
  }
  return { own, scripts, connect, forms, frames };
}

function list(set, own) {
  return [...set].filter(h => !own.has(h)).sort().map(h => 'https://' + h);
}

/** A Report-Only policy that allows what the lock recorded and reports everything else. */
function suggestCsp(lock, opts = {}) {
  const { own, scripts, connect, forms, frames } = hostsOfLock(lock);
  const hasInline = Object.values(lock.pages || {}).some(p => (p.inline || []).length);
  const d = [];
  d.push(['default-src', ["'self'"]]);
  d.push(['script-src', ["'self'", ...(hasInline ? ["'unsafe-inline'"] : []), ...list(scripts, own)]]);
  d.push(['connect-src', ["'self'", ...list(new Set([...connect, ...scripts]), own)]]);
  d.push(['img-src', ["'self'", 'data:', ...list(new Set([...connect, ...scripts]), own)]]);
  d.push(['frame-src', ["'self'", ...list(frames, own)]]);
  d.push(['form-action', ["'self'", ...list(forms, own)]]);
  if (opts.reportUri) d.push(['report-uri', [opts.reportUri]]);
  if (opts.reportUri) d.push(['report-to', ['scriptwatch']]);
  const policy = d.map(([k, v]) => k + ' ' + v.join(' ')).join('; ');
  const headers = { 'Content-Security-Policy-Report-Only': policy };
  if (opts.reportUri) headers['Reporting-Endpoints'] = `scriptwatch="${opts.reportUri}"`;
  return { policy, headers, inline: hasInline };
}

// Only what is needed to say "a browser reached this website from this page":
// the page and the blocked address without their query strings, the directive,
// and the time. No IP address, cookie, user agent or query value is kept.
function strip(u) {
  if (!u) return null;
  const v = String(u).slice(0, 2048);
  if (/^(inline|eval|wasm-eval|trusted-types-sink|self)$/i.test(v)) return v.toLowerCase();
  try { const x = new URL(v); return x.origin + x.pathname; } catch (_) { return v.split(/[?#]/)[0].slice(0, 300); }
}

/** One browser report body (report-uri or Reporting API) -> zero or more rows. */
function parseReport(body, contentType = '') {
  let j;
  try { j = JSON.parse(String(body).slice(0, 65536)); } catch (_) { return []; }
  // The two shapes browsers send: report-uri posts {"csp-report": {...}} as
  // application/csp-report; the Reporting API posts an array of
  // {"type": "csp-violation", "body": {...}} as application/reports+json.
  const type = String(contentType || '').toLowerCase();
  if (/reports\+json/.test(type) && !Array.isArray(j)) return [];
  if (/csp-report/.test(type) && (Array.isArray(j) || !j || !j['csp-report'])) return [];
  const items = Array.isArray(j) ? j : [j];
  const out = [];
  for (const it of items.slice(0, 50)) {
    const r = it && (it['csp-report'] || (it.type === 'csp-violation' && it.body) || null);
    if (!r || typeof r !== 'object') continue;
    const blocked = r['blocked-uri'] || r.blockedURL || r.blockedUri || '';
    out.push({
      page: strip(r['document-uri'] || r.documentURL || r.documentUri || it.url),
      blocked: strip(blocked),
      directive: String(r['effective-directive'] || r.effectiveDirective || r['violated-directive'] || r.violatedDirective || '').split(' ')[0].slice(0, 40),
      disposition: String(r.disposition || 'report').slice(0, 10),
    });
  }
  return out;
}

/**
 * Findings from stored reports. A website a real browser reached that the
 * page never used is CRITICAL once `min` reports name it (browser extensions
 * inject scripts too, usually on one browser: in a sample of 2.3 million page
 * loads, 12 of 27 newly seen script websites appeared on a single load).
 */
function reportTally(lock, opts = {}) {
  const min = opts.min || 2;
  const { own, scripts, connect, forms, frames } = hostsOfLock(lock);
  const allowed = Object.keys(lock.report_allowed || {});
  const known = new Set([...own, ...scripts, ...connect, ...forms, ...frames, ...allowed].map(siteOf));
  const by = new Map();
  let extensions = 0, inline = 0;
  const add = (r) => {
    if (!r || !r.blocked) return;
    const c = Math.max(1, Math.min(1e9, Number(r.count) || 1));
    if (EXTENSION.test(r.blocked)) { extensions += c; return; }
    if (/^(inline|eval|wasm-eval)$/.test(r.blocked)) { inline += c; return; }
    let host;
    try { host = new URL(r.blocked).host; } catch (_) { return; }
    const hk = hostKeyOf(r.blocked);
    if (known.has(siteOf(hk)) || known.has(siteOf(host))) return;
    const k = siteOf(hk);
    const e = by.get(k) || { host: hk, count: 0, pages: new Set(), directives: new Set(), first: r.first || r.time, last: r.last || r.time };
    e.count += c; if (e.pages.size < 20) e.pages.add(r.page); e.directives.add(r.directive);
    const f = r.first || r.time, l = r.last || r.time;
    if (f && (!e.first || f < e.first)) e.first = f;
    if (l && (!e.last || l > e.last)) e.last = l;
    by.set(k, e);
  };
  return { add, findings: () => tallyFindings(by, min, extensions, inline) };
}

function reportFindings(lock, rows, opts = {}) {
  const t = reportTally(lock, opts);
  for (const r of rows) t.add(r);
  return t.findings();
}

// What to do about a website only shoppers' browsers saw. accept does not
// apply: it records what scriptwatch downloads, and this was never downloaded.
const REPORT_STEPS = (host) => `To find it: open the page in Chrome, DevTools > Network, filter by ${host}, and look at the Initiator column for the script that called it (or search your tag manager for it). If it is yours, run: scriptwatch reports allow ${host} "<why>". If it is not, treat it as an incident: https://harvv.com/magecart?utm_source=github&utm_medium=scriptwatch&utm_campaign=report_finding`;

function tallyFindings(by, min, extensions, inline) {
  const out = [];
  for (const e of [...by.values()].sort((a, b) => b.count - a.count)) {
    const what = [...e.directives].join(', ');
    const pages = [...e.pages].filter(Boolean).slice(0, 3).join(', ');
    if (e.count >= min) out.push({ level: 'critical', code: 'browser_reached_new_host', source: 'reports', page: pages || '(reports)', detail: `browser reports name ${e.host}, a website the page never used: ${e.count} reports (${what}; first ${e.first || '?'}, last ${e.last || '?'}). Reports carry nothing that tells shoppers apart, so they may come from one browser. Look into it.`, steps: REPORT_STEPS(e.host), host: e.host, new_hosts: [e.host], count: e.count });
    else out.push({ level: 'info', code: 'browser_reached_new_host_once', source: 'reports', page: pages || '(reports)', detail: `one browser report names ${e.host} (${what}); often a browser extension, worth a look if it repeats`, host: e.host, count: e.count });
  }
  if (extensions) out.push({ level: 'info', code: 'browser_extension_reports', page: '(reports)', detail: `${extensions} report(s) came from browser extensions and were left out` });
  if (inline) out.push({ level: 'info', code: 'browser_inline_reports', page: '(reports)', detail: `${inline} report(s) were about code in the page itself (inline or eval); a nonce-based policy would tell them apart` });
  return out;
}

module.exports = { suggestCsp, parseReport, reportFindings, reportTally, REPORT_STEPS };
