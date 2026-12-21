'use strict';
// Browser mode: load the page in a real Chrome and record every script it
// downloads, including the ones a tag manager or another script adds while
// the page runs. Needs Puppeteer, which scriptwatch does not install for you:
//   npm install puppeteer
//
// What it records per script is the same row the plain mode writes, so the
// lock file and the comparison are the same.

const { privateAddress } = require('./fetch');
const { startGuardProxy } = require('./guard-proxy');

const MAX_BYTES = 16 * 1024 * 1024;
const MAX_ROWS = 1500;

function loadPuppeteer() {
  try { return require('puppeteer'); } catch (_) {}
  // The pinned copy the GitHub Action installs from browser/package-lock.json.
  try { return require(require('path').join(__dirname, '..', 'browser', 'node_modules', 'puppeteer')); } catch (_) {}
  try { return require('puppeteer-core'); } catch (_) {}
  throw new Error('browser mode needs Puppeteer: npm install puppeteer');
}

/**
 * Returns { scripts: [{ url, status, body (Buffer) | error }], finalUrl, html }
 * for one page. `settleMs` is how long to keep watching after the page loads,
 * since tag managers add scripts late.
 */
async function browserLoad(url, opts = {}) {
  const puppeteer = opts.puppeteer || loadPuppeteer();
  // Every connection goes through the guard proxy unless private addresses are allowed: request
  // interception below does not see WebSockets or what a worker opens. Chrome would skip the proxy
  // for this machine's own addresses (<-loopback> turns that off), and WebRTC is held to the proxy.
  const proxy = opts.allowPrivate ? null : await startGuardProxy({ allow: opts._proxyAllow });
  const args = ['--no-first-run', '--no-default-browser-check'];
  if (proxy) args.push(`--proxy-server=http://127.0.0.1:${proxy.port}`, '--proxy-bypass-list=<-loopback>', '--disable-quic', '--force-webrtc-ip-handling-policy=disable_non_proxied_udp');
  let browser;
  try { browser = await puppeteer.launch({ headless: true, args }); } catch (e) { if (proxy) await proxy.close(); throw e; }
  const seen = new Map();
  try {
    // Popups open with no request blocking of their own: close every page
    // that is not ours, and make window.open do nothing.
    let page = null;
    browser.on('targetcreated', async (t) => {
      if (t.type() !== 'page') return;
      const p = await t.page().catch(() => null);
      if (p && page && p !== page) p.close().catch(() => {});
    });
    page = await browser.newPage();
    await page.evaluateOnNewDocument(() => { window.open = function () { return null; }; });
    if (opts.userAgent) await page.setUserAgent(opts.userAgent);
    await page.setRequestInterception(true);
    page.on('request', async (req) => {
      try {
        const u = new URL(req.url());
        if ((u.protocol === 'http:' || u.protocol === 'https:') && !opts.allowPrivate && !(opts._proxyAllow && opts._proxyAllow(u.host)) && await privateAddress(u.hostname)) {
          if (req.resourceType() === 'script') seen.set(req.url(), { url: req.url(), error: 'private_address' });
          return req.abort('blockedbyclient');
        }
      } catch (_) { /* data:, blob: and the like go through */ }
      req.continue();
    });
    let docHtml = null;
    let docStatus = 0;
    let docCsp = null;
    let docHeaders = {};
    let truncated = 0;
    page.on('response', async (res) => {
      const req = res.request();
      // The page's own HTML is read as it arrives: a script that reloads the
      // page must not leave us with nothing to read. The first one counts.
      if (req.isNavigationRequest() && req.frame() === page.mainFrame() && docHtml === null && !(res.status() >= 300 && res.status() < 400)) {
        docStatus = res.status();
        const h = res.headers();
        docCsp = { header: h['content-security-policy'] || null, report_only: h['content-security-policy-report-only'] || null };
        docHeaders = h;
        docHtml = '';
        try { const b = await res.buffer(); docHtml = b.length > MAX_BYTES ? '' : b.toString('utf8'); } catch (_) { docHtml = ''; }
        return;
      }
      if (req.resourceType() !== 'script') return;
      if (seen.size >= MAX_ROWS && !seen.has(req.url())) { truncated++; return; }
      const len = Number(res.headers()['content-length'] || 0);
      if (len > MAX_BYTES) { seen.set(req.url(), { url: req.url(), error: 'too_large' }); return; }
      const key = req.url();
      if (seen.has(key) && seen.get(key).body) return;
      if (res.status() >= 300 && res.status() < 400) return;
      try {
        const body = await res.buffer();
        if (body.length > MAX_BYTES) { seen.set(req.url(), { url: req.url(), error: 'too_large' }); return; }
        seen.set(key, { url: key, status: res.status(), body, finalUrl: res.url() });
      } catch (e) {
        seen.set(key, { url: key, error: 'no_body' });
      }
    });
    page.on('requestfailed', (req) => {
      if (req.resourceType() === 'script' && !seen.has(req.url())) seen.set(req.url(), { url: req.url(), error: (req.failure() && req.failure().errorText) || 'failed' });
    });
    try {
      await page.goto(url, { waitUntil: 'load', timeout: opts.timeoutMs || 45000 });
    } catch (e) {
      // Some shops never finish loading (a chat widget, a video). Keep what
      // was seen once the page itself arrived; fail only when it never did.
      if (docHtml === null) throw e;
    }
    await new Promise(r => setTimeout(r, opts.settleMs === undefined ? 5000 : opts.settleMs));
    const html = docHtml || '';
    const ok = docStatus >= 200 && docStatus < 300 && html.length > 0;
    return { ok, status: ok ? docStatus : (docStatus || 0), error: ok ? null : (html ? null : 'page_html_unreadable'), finalUrl: page.url(), html, csp: docCsp, headers: docHeaders, truncated, scripts: [...seen.values()], ...(proxy && proxy.refused.length ? { refused_private: [...new Set(proxy.refused)] } : {}) };
  } finally {
    await browser.close().catch(() => {});
    if (proxy) await proxy.close();
  }
}

module.exports = { browserLoad, loadPuppeteer };
