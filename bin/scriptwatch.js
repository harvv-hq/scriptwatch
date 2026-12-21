#!/usr/bin/env node
'use strict';
const fs = require('fs');
const path = require('path');
const VERSION = require('../package.json').version;
const { snapshot, compare, confirmChanges, exitCodeFor, incomplete, findingId, INCOMPLETE_CODES, coverage } = require('../src');

const HELP = `scriptwatch: did a script on your page change?

  scriptwatch setup <url> [<url>...]  init, then write a GitHub Actions workflow that checks every 6 hours
  scriptwatch init <url> [<url>...]   record every script these pages load (writes the lock file)
  scriptwatch check                   read the pages again and report what changed
  scriptwatch accept                  you looked at a change and it is fine: record today's scripts
  scriptwatch show <url>              list the scripts a page loads, without writing anything
  scriptwatch status                  what is watched and what is open, from the files only (no download)
  scriptwatch doctor [--offline]      can this setup work: Node, the lock, Chrome, the page, alert history
  scriptwatch note <url prefix> <why> write down why a script is on the page (kept in the lock file)
  scriptwatch inventory               print every script with its reason, as a table (PCI DSS 6.4.3)
  scriptwatch evidence [--out f.md]   one dated report for an auditor: what is watched, why each script is
                                      there, every accepted change with who and why, and what is open

 Hearing from real shoppers' browsers (nothing added to the page, a header only):
  scriptwatch csp [--report-uri <url>]   a Report-Only Content-Security-Policy built from the lock file
  scriptwatch reports serve              receive the reports browsers send for that policy
  scriptwatch reports check              websites real browsers reached that the page never used
  scriptwatch reports allow <host> <why> a website reports may name, with the reason (kept in the lock file)
  scriptwatch reports status             how full the report folder is
  scriptwatch sri                        integrity="..." attributes for scripts that are safe to pin

Options:
  -v, --version        print the version and exit
  --lock <file>        lock file (default scriptwatch.lock.json)
  --json               print findings as JSON
  --user-agent <ua>    send this User-Agent (default: a current desktop Chrome)
  --webhook <url>      POST {"text": ...} here (Slack, Discord, Teams): once when a problem is new, a reminder
                       while it stays open, and once when everything is clear again
  --remind-hours <n>   hours between reminders for a problem still open (default 24; 0 = every run)
  --state <file>       where alert history is kept (default: next to the lock file, *.state.json)
  --force              let init replace an existing lock file
  --volatile <prefix>  a script URL prefix that changes often (repeat it); a change there is a note
                       unless it names a new host. Saved in the lock file.
  --allow-private      allow pages on private addresses (localhost, 10.x, 192.168.x). Saved in the lock file.
  --ignore-param <n>   a query parameter that is a token, not part of what runs (repeat it). Saved in the lock file.
  --yes                let accept record a change marked CRITICAL
  --reason <text>      with accept or init: what changed and who approved it (kept in the lock file)
  --allow-incomplete   let init and accept write a lock file although a page or script could not be read
  --no-default-volatile  treat the vendor loaders scriptwatch knows rebuild often (Google tag, Meta config) like any script
  --concurrency <n>    downloads at a time (default 6). Lower it for a site that answers 429. Saved in the lock file.
  --compare-agents     also read every page and script as an iPhone; a script served differently, or only to
                       phones, is reported (a way skimmers hide from scanners). Saved in the lock file.
  --strict             for payment pages: any script change no rule explains is HIGH, not a note
                       (scripts added while the page runs, code written into the page). Saved in the lock file.
  --browser            load each page in Chrome and also record scripts added while it runs
                       (needs: npm install puppeteer). Saved in the lock file.

Exit codes:
  0  nothing to look at
  1  something high or critical (check), or a missing reason (inventory --require-reasons)
  2  usage or file error
  3  incomplete: a page or script could not be read, so nothing on it was checked (check), or
     init, accept or show did not finish
  4  check found something and the webhook could not be told`;

function parseArgs(argv) {
  const o = { _: [], lock: 'scriptwatch.lock.json', volatile: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') o.json = true;
    else if (a === '--force') o.force = true;
    else if (a === '--yes') o.yes = true;
    else if (a === '--browser') o.browser = true;
    else if (a === '--allow-private') o.allowPrivate = true;
    else if (a === '--allow-incomplete') o.allowIncomplete = true;
    else if (a === '--strict') o.strict = true;
    else if (a === '--require-reasons') o.requireReasons = true;
    else if (a === '--no-require-reason') o.noRequireReason = true;
    else if (a === '--basic') o.basic = true;
    else if (a === '--compare-agents') o.compareAgents = true;
    else if (a === '--no-default-volatile') o.noDefaultVolatile = true;
    else if (a === '--ignore-param') { if (i + 1 >= argv.length) throw new Error('--ignore-param needs a value'); (o.ignoreParam = o.ignoreParam || []).push(argv[++i]); }
    else if (a === '--volatile') { if (i + 1 >= argv.length) throw new Error('--volatile needs a value'); o.volatile.push(argv[++i]); }
    else if (['--lock', '--user-agent', '--webhook', '--state', '--remind-hours', '--report-uri', '--in', '--min', '--port', '--host', '--since', '--concurrency', '--secret', '--from', '--retention-days', '--rotate-mb', '--max-mb', '--reason', '--out'].includes(a)) {
      if (i + 1 >= argv.length) throw new Error(`${a} needs a value`);
      o[a.slice(2).replace(/-([a-z])/g, (_, c) => c.toUpperCase())] = argv[++i];
    } else if (a === '-h' || a === '--help') o.help = true;
    else if (a === '-v' || a === '--version') o.version = true;
    else if (a === '--offline') o.offline = true;
    else if (a.startsWith('--')) throw new Error(`unknown option ${a}`);
    else o._.push(a);
  }
  return o;
}

const ICON = { critical: 'CRITICAL', high: 'HIGH    ', info: 'info    ' };

// One line on how well the run watched, under the findings (never mixed into them).
function healthLine(h) {
  if (!h) return '';
  const parts = [`Read ${h.pages.read} of ${h.pages.total} page(s) and ${h.scripts.read} of ${h.scripts.total} script(s), ${h.rules} rules${h.browser ? ', in Chrome' : ''}${h.phone_compared ? ', compared with an iPhone' : ''}.`];
  if (!h.complete && h.incomplete_since) parts.push(`Checking has been incomplete since ${h.incomplete_since.slice(0, 16).replace('T', ' ')} UTC.`);
  if (h.new_websites_only.length) parts.push(`${h.new_websites_only.length} script(s) are rebuilt on every download, so only new websites and decoding are watched in them (scriptwatch status lists them).`);
  return parts.join(' ');
}

function print(findings, json, health) {
  if (json) { console.log(JSON.stringify({ findings, ...(health ? { health } : {}) }, null, 2)); return; }
  if (!findings.length) { console.log('No change: every script matches the lock file.'); if (health) console.log(healthLine(health)); return; }
  let page = null;
  for (const f of findings) {
    if (f.page !== page) { page = f.page; console.log(`\n${page}`); }
    console.log(`  ${ICON[f.level]} ${f.detail}`);
  }
  const bad = findings.filter(f => f.level !== 'info');
  const unread = bad.filter(f => INCOMPLETE_CODES.has(f.code));
  const fromReports = bad.filter(f => f.source === 'reports' && !INCOMPLETE_CODES.has(f.code));
  const changes = bad.length - unread.length - fromReports.length;
  if (changes) console.log(`\n${changes} change(s) to look at. If every one is a change you expected, run: scriptwatch accept --reason "<what changed and who approved it>"`);
  for (const f of fromReports) if (f.steps) console.log(`\n${f.steps}`);
  if (fromReports.length && !changes) console.log('accept does not clear these: they come from shoppers\' browsers, not from what scriptwatch downloads.');
  // One line, only when there is something to look at: where the findings are explained.
  if (bad.length - unread.length) console.log('\nWhat each finding means: https://harvv.com/magecart?utm_source=github&utm_medium=scriptwatch&utm_campaign=cli_findings (scriptwatch is free and open source from Harvv)');
  if (unread.length) console.log(`\nCheck incomplete: ${unread.length} page(s) or script(s) could not be read, so nothing on them was checked. Your lock file is unchanged. Run check again when they answer; accept will refuse until then.`);
  if (!bad.length) console.log('\nOnly notes, nothing to look at.');
  if (health) console.log('\n' + healthLine(health));
}

async function webhook(url, text) {
  try {
    const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ text, content: text, allowed_mentions: { parse: [] } }), signal: AbortSignal.timeout(15000) });
    if (!r.ok) { console.error(`webhook answered ${r.status}`); return false; }
    return true;
  } catch (e) { console.error(`webhook failed: ${e.message}`); return false; }
}

// A lock file written while something could not be read would make the
// missing script look normal later. Refuse unless asked.
function refuseIncomplete(snap, o, what) {
  const missing = incomplete(snap);
  if (!missing.length || o.allowIncomplete) return false;
  console.error(`scriptwatch: ${what} did not write ${o.lock}, because these could not be read:`);
  for (const m of missing.slice(0, 20)) console.error(`  ${m}`);
  if (missing.length > 20) console.error(`  and ${missing.length - 20} more`);
  console.error('Try again later. If one of them is always broken, run it again with --allow-incomplete.');
  return true;
}

const { WORKFLOW } = require('../src/workflow');

// Alert history, so a webhook hears about a problem once, then a reminder,
// then "clear" when it goes away. Kept apart from the lock file (it changes
// every run; the lock changes only when you accept).
function readState(file) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch (_) { return { findings: {}, alerting: false, last_notified_at: null }; }
}

// The one rule behind every alert: a problem is only resolved by a run that read everything.
// When a run is incomplete, every problem open before it stays open (it could not be
// re-checked), and it is listed as still open.
function trackFindings(findings, state, now) {
  const bad = findings.filter(f => f.level !== 'info');
  const complete = !bad.some(f => INCOMPLETE_CODES.has(f.code));
  const next = {};
  for (const f of bad) {
    f.id = findingId(f);
    const before = state.findings[f.id];
    f.first_seen = before ? before.first_seen : now;
    next[f.id] = { first_seen: f.first_seen, level: f.level, code: f.code, page: f.page, detail: f.detail };
  }
  const carried = [];
  if (!complete) {
    for (const [id, was] of Object.entries(state.findings)) {
      if (next[id] || INCOMPLETE_CODES.has(was.code)) continue;
      next[id] = was;
      carried.push({ ...was, id, detail: (was.detail || was.code) + ' (not re-checked: this run was incomplete)' });
    }
  }
  const fresh = bad.filter(f => !state.findings[f.id]);
  const gone = Object.keys(state.findings).filter(id => !next[id]);
  const resumed = gone.filter(id => INCOMPLETE_CODES.has(state.findings[id].code)).length;
  return { bad: bad.concat(carried), carried, fresh, cleared: gone.length - resumed, resumed, complete, next };
}

function alertText(kind, bad, fresh, cleared, resumed) {
  const line = (f) => `- [${f.level}] ${f.page}: ${f.detail} (id ${f.id}${f.first_seen ? `, first seen ${f.first_seen.slice(0, 16).replace('T', ' ')} UTC` : ''})`;
  if (kind === 'clear') return `scriptwatch: all clear. Everything was read and nothing is left to look at${cleared ? ` (${cleared} problem(s) resolved)` : ''}${resumed ? '; checking works again' : ''}.`;
  if (kind === 'resumed') return `scriptwatch: checking works again, and everything was read. ${bad.length} problem(s) still open:\n` + bad.slice(0, 10).map(line).join('\n');
  const list = kind === 'new' ? fresh : bad;
  const head = kind === 'new' ? `scriptwatch: ${fresh.length} new problem(s)${bad.length > fresh.length ? `, ${bad.length - fresh.length} still open` : ''}` : `scriptwatch reminder: ${bad.length} problem(s) still open`;
  return head + '\n' + list.slice(0, 10).map(line).join('\n') + (list.length > 10 ? `\n- and ${list.length - 10} more` : '');
}

function readLock(file) {
  let raw;
  try { raw = fs.readFileSync(file, 'utf8'); } catch (_) { throw new Error(`no lock file at ${file}. Start with: scriptwatch init <url>`); }
  return JSON.parse(raw);
}

function writeLock(file, snap) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const tmp = file + '.tmp-' + process.pid;
  fs.writeFileSync(tmp, JSON.stringify(snap, null, 2) + '\n');
  fs.renameSync(tmp, file);
}

// Print, then tell the webhook once when a problem is new, remind while it
// stays open, and say "clear" when it is gone. check and reports check share
// this, each with its own history file.
async function finish(findings, o, stateFile, footer, health) {
  const code = exitCodeFor(findings);
  const keepState = !!(o.webhook || o.state);
  const state = keepState ? readState(stateFile) : { findings: {} };
  const now = new Date().toISOString();
  const t = trackFindings(findings, state, now);
  // Kept only on a change between complete and incomplete, so the file stays quiet.
  const incompleteSince = t.complete ? null : (state.incomplete_since || now);
  if (health) health = { ...health, incomplete_since: keepState ? incompleteSince : null };
  print(findings.concat(t.carried), o.json, health);
  if (footer && !o.json) console.log(footer);
  if (keepState) {
    const remindMs = (o.remindHours === undefined ? 24 : Number(o.remindHours)) * 3600e3;
    let kind = null;
    if (t.fresh.length) kind = 'new';
    else if (t.complete && t.resumed && t.bad.length) kind = 'resumed';
    else if (t.bad.length && (!state.last_notified_at || Date.now() - Date.parse(state.last_notified_at) >= remindMs)) kind = 'remind';
    // "All clear" needs a complete run with nothing open; trackFindings keeps problems open otherwise.
    else if (!t.bad.length && t.complete && state.alerting) kind = 'clear';
    let sent = true;
    if (kind && o.webhook) sent = await webhook(o.webhook, alertText(kind, t.bad, t.fresh, t.cleared, t.resumed) + (health ? '\n' + healthLine(health) : ''));
    // A failed send is tried again next run: the history is not moved on.
    if (sent) {
      // Only what decides the next alert is kept, so the file changes only when
      // something happens (and can be committed without a commit every run).
      const next = { findings: t.next, alerting: t.bad.length > 0, last_notified_at: kind ? now : (state.last_notified_at || null), ...(incompleteSince ? { incomplete_since: incompleteSince } : {}) };
      const text = JSON.stringify(next, null, 2) + '\n';
      let prev = null; try { prev = fs.readFileSync(stateFile, 'utf8'); } catch (_) {}
      if (text !== prev) { fs.mkdirSync(path.dirname(stateFile), { recursive: true }); fs.writeFileSync(stateFile, text); }
    }
    if (!sent) return 4;
  }
  return code;
}

// Every change to what counts as normal is written into the lock file with
// when, who and why, so the lock's own git history is the change record.
function who() {
  return process.env.GITHUB_ACTOR || process.env.USER || process.env.USERNAME || 'unknown';
}
function audit(lock, action, detail) {
  const log = Array.isArray(lock.audit) ? lock.audit : [];
  log.push({ at: new Date().toISOString(), by: who(), action, detail: String(detail).slice(0, 500) });
  lock.audit = log.slice(-500);
}

async function main() {
  const o = parseArgs(process.argv.slice(2));
  const cmd = o._.shift();
  if (o.version || cmd === 'version') { console.log(VERSION); return 0; }
  if (o.help || !cmd) { console.log(HELP); return 0; }
  // setup writes the checks a payment page needs: strict code checks and the phone comparison.
  // On 25 public stores they were quiet 10 minutes later on 23; the other 2 were real changes.
  if (cmd === 'setup' && !o.basic) { o.strict = true; o.compareAgents = true; }
  const opts = { userAgent: o.userAgent, volatile: o.volatile, allowPrivate: o.allowPrivate, browser: o.browser, strict: o.strict, ignoreParams: o.ignoreParam || [], compareAgents: o.compareAgents, learn: true, concurrency: o.concurrency ? Math.max(1, Math.min(16, Number(o.concurrency))) : undefined };
  const file = path.resolve(o.lock);

  if (cmd === 'init' || cmd === 'setup') {
    if (!o._.length) throw new Error(`${cmd} needs at least one URL, for example: scriptwatch ${cmd} https://shop.example.com/cart`);
    if (fs.existsSync(file) && !o.force) throw new Error(`${o.lock} already exists. Use check, or --force to start over.`);
    const snap = await snapshot(o._, opts);
    if (o.allowPrivate) snap.allow_private = true;
    if (o.browser) snap.browser = true;
    if (o.ignoreParam) snap.ignore_params = o.ignoreParam;
    if (o.compareAgents) snap.compare_agents = true;
    if (o.noDefaultVolatile) snap.no_default_volatile = true;
    if (o.concurrency) snap.concurrency = Math.max(1, Math.min(16, Number(o.concurrency)));
    // New locks need a reason on every accept, so the change record always says why.
    if (!o.noRequireReason) snap.require_accept_reason = true;
    for (const [url, p] of Object.entries(snap.pages)) {
      console.log(p.error ? `${url}: could not read it (${p.error})` : `${url}: ${p.scripts.length} script files, ${p.inline.length} scripts in the page`);
    }
    if (refuseIncomplete(snap, o, cmd)) return 3;
    audit(snap, 'init', `${Object.keys(snap.pages).length} page(s), ${Object.values(snap.pages).reduce((n, p) => n + (p.scripts || []).length, 0)} script files${o.reason ? '; ' + o.reason : ''}`);
    writeLock(file, snap);
    console.log(`Wrote ${o.lock}.`);
    if (cmd === 'setup') {
      const wf = path.resolve('.github/workflows/scriptwatch.yml');
      if (fs.existsSync(wf) && !o.force) console.log(`${path.relative(process.cwd(), wf)} already exists; left it as it is.`);
      else {
        fs.mkdirSync(path.dirname(wf), { recursive: true });
        const self = await require('../src/pins').selfPin(require('../package.json').version);
        fs.writeFileSync(wf, WORKFLOW(path.relative(process.cwd(), file) || o.lock, { ...o, pages: o._ }, self));
        console.log(`Wrote ${path.relative(process.cwd(), wf)}${self.pinned ? ` (scriptwatch pinned to ${self.ref.slice(0, 12)}, v${self.version})` : ` (could not read the release commit; pinned to the tag v${self.version} instead, replace it with the commit SHA)`}.`);
      }
      console.log('Next: commit both files and push. GitHub then checks your pages every 6 hours and emails you when something changes.');
      console.log('For Slack, Discord or Teams too: add the secret SCRIPTWATCH_WEBHOOK (Settings > Secrets and variables > Actions).');
      console.log('\nOptional, to hear from real shoppers\' browsers too (free, a header only, nothing added to the page):');
      console.log(`  1. On a small server behind HTTPS:  SCRIPTWATCH_READ_TOKEN=<a long random string> npx github:harvv-hq/scriptwatch#v${VERSION} reports serve`);
      console.log(`  2. Add the header it suggests:        npx github:harvv-hq/scriptwatch#v${VERSION} csp --report-uri https://<that server>/r/<path secret>`);
      console.log('  3. In GitHub, Settings > Secrets and variables > Actions: add the variable SCRIPTWATCH_REPORTS_URL');
      console.log('     (https://<that server>/r/<path secret>/summary) and the secret SCRIPTWATCH_READ_TOKEN. The workflow reads them; no edit needed.');
      console.log('  It cannot see a skimmer that sends only to a website the page already allows; scriptwatch csp lists those.');
      console.log('What each finding means: https://harvv.com/magecart?utm_source=github&utm_medium=scriptwatch&utm_campaign=cli_setup');
    } else console.log('Commit it, then run scriptwatch check on a schedule (or run scriptwatch setup to write the GitHub workflow).');
    return 0;
  }
  if (cmd === 'csp') {
    const lock = readLock(file);
    const { policy, headers, inline } = require('../src/csp').suggestCsp(lock, { reportUri: o.reportUri });
    if (o.json) { console.log(JSON.stringify({ policy, headers }, null, 2)); return 0; }
    console.log('Add these response headers to your payment pages. Report-Only blocks nothing: each shopper\'s browser');
    console.log('reports anything the page loads or sends to that is not listed, to the address you give.\n');
    for (const [k, v] of Object.entries(headers)) console.log(`${k}: ${v}\n`);
    if (!o.reportUri) console.log('No --report-uri given, so browsers will not send reports. Run scriptwatch reports serve somewhere public and pass its address.');
    const allowedHosts = [...new Set(policy.split(';').flatMap(d => d.trim().split(/\s+/).slice(1)).filter(x => /^https:\/\//.test(x)).map(x => x.slice(8)))].sort();
    console.log(`What this cannot see: a skimmer that sends only to a website the policy already allows. Those are your own site${allowedHosts.length ? ' and ' + allowedHosts.length + ': ' + allowedHosts.slice(0, 12).join(', ') + (allowedHosts.length > 12 ? ', ...' : '') : ''}. scriptwatch check still reports a changed script on them; only code running in the page could see more.`);
    if (inline) console.log("The pages have code written into them, so script-src includes 'unsafe-inline'. Once you add nonces, take it out to hear about injected inline code too.");
    console.log('Start in Report-Only. Move to enforcing (Content-Security-Policy) only after a week of reports with nothing unexpected.');
    return 0;
  }
  if (cmd === 'reports') {
    const sub = o._.shift();
    const R = require('../src/reports');
    const storeOpts = {
      retentionDays: o.retentionDays ? Math.max(1, Number(o.retentionDays)) : undefined,
      rotateMb: o.rotateMb ? Math.max(1, Number(o.rotateMb)) : undefined,
      maxMb: o.maxMb ? Math.max(1, Number(o.maxMb)) : undefined,
    };
    for (const k of Object.keys(storeOpts)) if (storeOpts[k] === undefined) delete storeOpts[k];
    const where = path.resolve(o.in || 'scriptwatch-reports');
    const { parseReport, reportTally } = require('../src/csp');
    if (sub === 'serve') {
      const http = require('http');
      const port = Number(o.port || 8787);
      const store = new R.Store(where, storeOpts);
      const secret = R.pathSecret(where, o.secret || process.env.SCRIPTWATCH_PATH_SECRET);
      const readToken = process.env.SCRIPTWATCH_READ_TOKEN || '';
      const base = `/r/${secret}`;
      let perMinute = 0;
      setInterval(() => { perMinute = 0; }, 60000).unref();
      const srv = http.createServer((req, res) => {
        const u = new URL(req.url, 'http://x');
        // Browsers send reports cross-site; answer the preflight some send.
        res.setHeader('Access-Control-Allow-Origin', '*');
        res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
        if (req.method === 'GET' && u.pathname === '/health') {
          const h = store.health();
          res.writeHead(h.used_pct >= 100 || h.full ? 507 : 200, { 'Content-Type': 'application/json' });
          return res.end(JSON.stringify({ ok: !h.full && h.used_pct < 100, used_mb: h.used_mb, max_mb: h.max_mb, used_pct: h.used_pct, files: h.files, oldest_day: h.oldest_day, dropped_since_start: h.dropped_since_start, rejected_since_start: h.rejected_since_start }));
        }
        // The summary a scheduled check reads. Off unless SCRIPTWATCH_READ_TOKEN is set.
        if (req.method === 'GET' && u.pathname === base + '/summary') {
          const auth = String(req.headers.authorization || '').replace(/^Bearer\s+/i, '');
          if (!readToken || !R.safeEqual(auth, readToken)) { res.writeHead(401); return res.end(); }
          const sinceH = Math.min(24 * 400, Math.max(1, Number(String(u.searchParams.get('since') || '168').replace(/h$/, '')) || 168));
          const rows = [];
          R.readRows(where, Date.now() - sinceH * 3600e3, (x) => { rows.push(x); if (rows.length >= 20000) { const s2 = R.summarise(rows); rows.length = 0; rows.push(...s2); } })
            .then((c) => { res.writeHead(200, { 'Content-Type': 'application/json' }); res.end(JSON.stringify({ since_hours: sinceH, read: c.read, unreadable: c.unreadable, health: store.health(), rows: R.summarise(rows) })); })
            .catch((e) => { res.writeHead(500); res.end(); });
          return;
        }
        if (req.method === 'OPTIONS') { res.writeHead(204); return res.end(); }
        if (u.pathname !== base) { res.writeHead(404); return res.end(); }
        if (req.method !== 'POST') { res.writeHead(405); return res.end(); }
        if (!R.REPORT_TYPES.test(String(req.headers['content-type'] || ''))) { store.rejected++; res.writeHead(415); return res.end(); }
        let body = '', size = 0, cut = false;
        req.on('data', (c) => { size += c.length; if (size > 65536) { cut = true; req.destroy(); } else body += c; });
        req.on('end', () => {
          if (cut) return;
          const rows = parseReport(body, req.headers['content-type']);
          if (!rows.length) { store.rejected++; res.writeHead(400); return res.end(); }
          res.writeHead(204); res.end();
          if (++perMinute > 600) { store.dropped += rows.length; return; } // a flood is dropped, never written
          const t = new Date().toISOString();
          store.append(rows.map(x => ({ time: t, ...x })));
        });
      });
      srv.on('error', (e) => { console.error(`scriptwatch: could not listen on port ${port}: ${e.message}`); process.exit(2); });
      srv.listen(port, o.host || '0.0.0.0', () => {
        const h = store.health();
        console.log(`scriptwatch: receiving CSP reports on port ${srv.address().port} at ${base}`);
        console.log(`  Report address to put in the policy: https://<this server's public name>${base}   (scriptwatch csp --report-uri <it>)`);
        console.log(`  Keeps the page and blocked address without query strings, the directive and the time; no IP address, cookie or user agent.`);
        console.log(`  Storage: ${where}, one file a day, kept ${h.retention_days} days, at most ${h.max_mb} MB (now ${h.used_mb} MB). /health shows it.`);
        console.log(readToken ? `  Scheduled checks can read ${base}/summary with the read token.` : `  Set SCRIPTWATCH_READ_TOKEN to let a scheduled GitHub check read ${base}/summary.`);
      });
      await new Promise(() => {});
    }
    if (sub === 'status') {
      const u = R.usage(where, storeOpts);
      if (o.json) { console.log(JSON.stringify(u, null, 2)); return 0; }
      console.log(`${where}: ${u.files} file(s), ${u.used_mb} MB of ${u.max_mb} MB (${u.used_pct}%), ${u.oldest_day || '-'} to ${u.newest_day || '-'}, kept ${u.retention_days} days`);
      if (u.used_pct >= 80) console.log(`Over 80% full. Old days are deleted first; raise --max-mb or lower --retention-days if reports are being dropped.`);
      return u.used_pct >= 100 ? 1 : 0;
    }
    if (sub === 'allow') {
      const host = o._.shift();
      if (!host || !/^[a-z0-9.-]+(:\d+)?$/i.test(host)) throw new Error('reports allow needs a host, for example: scriptwatch reports allow widget.example.com "Chat widget, owner: Sam"');
      const lock = readLock(file);
      lock.report_allowed = { ...(lock.report_allowed || {}), [host.toLowerCase()]: o._.join(' ') || '(no reason written)' };
      audit(lock, 'reports_allow', `${host}: ${o._.join(' ') || '(no reason written)'}`);
      writeLock(file, lock);
      console.log(`${host} is now a known website for browser reports. It is kept in ${o.lock}; commit it.`);
      return 0;
    }
    if (sub === 'check') {
      const lock = readLock(file);
      const sinceH = Number(String(o.since || '168').replace(/h$/, '')) || 168;
      const tally = reportTally(lock, { min: o.min ? Number(o.min) : 2 });
      let n = 0, unreadable = 0, health = null;
      const stateFile = o.state ? path.resolve(o.state) : file.replace(/\.json$/, '') + '.reports-state.json';
      const findings = [];
      if (o.from) {
        const token = process.env.SCRIPTWATCH_READ_TOKEN;
        if (!token) throw new Error('reports check --from needs SCRIPTWATCH_READ_TOKEN (the token the receiver was started with)');
        let r;
        try { r = await fetch(`${o.from.replace(/\/$/, '')}?since=${sinceH}`, { headers: { Authorization: `Bearer ${token}` }, signal: AbortSignal.timeout(30000) }); } catch (e) { r = { ok: false, status: e.message }; }
        let j = null;
        if (r.ok) { try { j = await r.json(); } catch (_) { j = null; } }
        if (!r.ok || !j || !Array.isArray(j.rows)) {
          // Goes through finish() like any problem: the webhook hears once, reminders follow, and
          // a recovery message when the receiver answers again. Earlier problems stay open.
          findings.push({ level: 'high', code: 'reports_unreadable', source: 'reports', page: '(reports)', detail: `could not read the browser reports from the receiver (${r.ok ? 'not a report summary' : r.status}); nothing from shoppers' browsers was checked, and earlier problems stay open` });
          return await finish(findings, o, stateFile, '');
        }
        health = j.health;
        unreadable = Number(j.unreadable) || 0;
        for (const x of j.rows) { tally.add(x); n += Number(x.count) || 1; }
      } else {
        let c;
        try { c = await R.readRows(where, Date.now() - sinceH * 3600e3, tally.add); }
        catch (e) {
          findings.push({ level: 'high', code: 'reports_unreadable', source: 'reports', page: '(reports)', detail: `could not read the browser reports (${e.message}); earlier problems stay open` });
          return await finish(findings, o, stateFile, '');
        }
        n = c.read; unreadable = c.unreadable;
        health = { ...R.usage(where, storeOpts) };
      }
      findings.push(...tally.findings());
      if (unreadable) findings.push({ level: 'high', code: 'reports_rows_unreadable', source: 'reports', page: '(reports)', detail: `${unreadable} report line(s) could not be read (cut off or damaged), so this check is not complete; earlier problems stay open` });
      if (health && (health.full || health.used_pct >= 100)) findings.push({ level: 'high', code: 'reports_storage_full', source: 'reports', page: '(reports)', detail: `the report folder is full (${health.used_mb} of ${health.max_mb} MB), so new reports are being dropped. Raise --max-mb or lower --retention-days on reports serve.` });
      else if (health && health.used_pct >= 80) findings.push({ level: 'info', code: 'reports_storage_high', source: 'reports', page: '(reports)', detail: `the report folder is ${health.used_pct}% full (${health.used_mb} of ${health.max_mb} MB); the oldest days are deleted first` });
      return await finish(findings, o, stateFile, `\n${n} report(s) read from the last ${sinceH} hours${unreadable ? `, ${unreadable} line(s) could not be read` : ''}.`);
    }
    throw new Error('reports needs serve, check, status or allow');
  }
  if (cmd === 'sri') {
    const lock = readLock(file);
    const { fetchText } = require('../src/fetch');
    const crypto = require('crypto');
    let n = 0;
    for (const [url, p] of Object.entries(lock.pages)) for (const sc of p.scripts || []) {
      if (sc.integrity || sc.error || sc.kind === 'runtime') continue;
      let host; try { host = new URL(sc.src).host; } catch (_) { continue; }
      try { if (host === new URL(p.final_url || url).host) continue; } catch (_) {}
      // Only addresses that name a version or a content hash stay the same; a tag manager or a
      // "latest" URL changes on purpose, and pinning it would break the page.
      if (!/(@|\/v?\d+\.\d+(\.\d+)?\/|[.-][0-9a-f]{8,}\.|\.min\.js$)/i.test(new URL(sc.src).pathname) || /gtm\.js|gtag|tag|config|loader|latest/i.test(sc.src)) continue;
      const r = await fetchText(sc.src, { referer: url, allowPrivate: lock.allow_private === true, userAgent: lock.user_agent || undefined });
      if (!r.ok) continue;
      if (require('crypto').createHash('sha256').update(r.body).digest('hex') !== sc.sha256) { console.log(`skip ${sc.src}: it changed since the lock was written`); continue; }
      const sri = 'sha384-' + crypto.createHash('sha384').update(r.body).digest('base64');
      console.log(`<script src="${sc.src}" integrity="${sri}" crossorigin="anonymous"></script>`);
      n++;
    }
    console.log(n ? `\n${n} script(s) can be pinned. A browser then refuses to run them if their bytes change. Keep scriptwatch running: it also reports a removed integrity attribute.` : 'No script with a versioned address that is safe to pin. Tag managers and "latest" addresses change on purpose and are left out.');
    return 0;
  }
  if (cmd === 'note') {
    if (o._.length < 2) throw new Error('note needs a script URL (or the start of one) and the reason, for example: scriptwatch note https://www.googletagmanager.com "Tag Manager, marketing tags, owner: Sam"');
    const lock = readLock(file);
    const [prefix, ...why] = o._;
    const matches = prefix.endsWith('#inline') && lock.pages[prefix.slice(0, -7)] ? (lock.pages[prefix.slice(0, -7)].inline || []) : Object.values(lock.pages).flatMap(p => (p.scripts || []).filter(sc => sc.src.startsWith(prefix)));
    if (!matches.length) throw new Error(`no script in ${o.lock} starts with ${prefix}. Run scriptwatch inventory to see them.`);
    lock.notes = { ...(lock.notes || {}), [prefix]: why.join(' ') };
    audit(lock, 'note', `${prefix}: ${why.join(' ')}`);
    writeLock(file, lock);
    console.log(`Noted for ${matches.length} script(s) starting with ${prefix}.`);
    return 0;
  }
  if (cmd === 'inventory') {
    const lock = readLock(file);
    const notes = lock.notes || {};
    const reasonFor = (src) => { const k = Object.keys(notes).filter(p => src.startsWith(p)).sort((a, b) => b.length - a.length)[0]; return k ? notes[k] : ''; };
    let missing = 0;
    const rows = [];
    for (const [url, p] of Object.entries(lock.pages)) for (const sc of p.scripts || []) {
      const why = reasonFor(sc.src);
      if (!why) missing++;
      rows.push({ page: url, script: sc.src, sri: sc.integrity ? 'yes' : 'no', sha256: sc.sha256 ? sc.sha256.slice(0, 16) : '(not read)', reason: why });
    }
    // Code written into the page itself. A reason is written per page with:
    // scriptwatch note "<page url>#inline" "<why>".
    for (const [url, p] of Object.entries(lock.pages)) (p.inline || []).forEach((sc, i) => {
      const why = notes[url + '#inline'] || '';
      if (!why) missing++;
      rows.push({ page: url, script: `(in the page) ${sc.kind} #${i + 1}, ${sc.bytes} bytes`, sri: 'n/a', sha256: sc.sha256.slice(0, 16), reason: why });
    });
    if (o.json) console.log(JSON.stringify({ taken_at: lock.taken_at, scripts: rows }, null, 2));
    else {
      console.log(`Scripts recorded ${lock.taken_at}\n`);
      console.log('| Page | Script | SRI | SHA-256 (start) | Why it is there |');
      console.log('|---|---|---|---|---|');
      const cell = (v) => String(v).replace(/\|/g, '\\|');
      for (const x of rows) console.log(`| ${cell(x.page)} | ${cell(x.script)} | ${x.sri} | ${x.sha256} | ${cell(x.reason || '**no reason written**')} |`);
      console.log(`\n${rows.length} scripts, ${missing} without a reason. Add one with: scriptwatch note <url prefix> "<why>"`);
      console.log('For code written into the page itself, write one reason per page: scriptwatch note "<page url>#inline" "<why>"');
    }
    return o.requireReasons && missing ? 1 : 0;
  }
  if (cmd === 'evidence') {
    const lock = readLock(file);
    const text = require('../src/evidence').evidence(lock, {
      lockPath: o.lock,
      state: (() => { try { return JSON.parse(fs.readFileSync(file.replace(/\.json$/, '') + '.state.json', 'utf8')); } catch (_) { return null; } })(),
      reportsState: (() => { try { return JSON.parse(fs.readFileSync(file.replace(/\.json$/, '') + '.reports-state.json', 'utf8')); } catch (_) { return null; } })(),
      json: o.json,
    });
    if (o.out) { fs.writeFileSync(path.resolve(o.out), text); console.log(`Wrote ${o.out}.`); } else console.log(text);
    return 0;
  }
  if (cmd === 'show') {
    if (!o._.length) throw new Error('show needs a URL');
    const snap = await snapshot(o._, opts);
    const failed = incomplete(snap).length ? 3 : 0;
    if (o.json) { console.log(JSON.stringify(snap, null, 2)); return failed; }
    for (const [url, p] of Object.entries(snap.pages)) {
      console.log(`\n${url}${p.error ? `: could not read it (${p.error})` : ''}`);
      for (const s of p.scripts || []) console.log(`  ${s.error ? 'not read ' : (s.integrity ? 'SRI      ' : '         ')} ${s.src}${s.error ? ` (${s.error})` : ` ${s.bytes} bytes`}`);
      if (p.inline) console.log(`  + ${p.inline.length} scripts written into the page${p.inline_names_hosts.length ? `, naming ${p.inline_names_hosts.join(', ')}` : ''}`);
    }
    return failed;
  }
  if (cmd === 'status') {
    // What the last runs left behind, read from files only: nothing is downloaded.
    const lock = readLock(file);
    const stateFile = o.state ? path.resolve(o.state) : file.replace(/\.json$/, '') + '.state.json';
    let state = null; try { state = JSON.parse(fs.readFileSync(stateFile, 'utf8')); } catch (_) {}
    const pages = Object.entries(lock.pages || {});
    const scripts = pages.reduce((n, [, p]) => n + (p.scripts || []).length, 0);
    const rebuilt = coverage(lock, lock).new_websites_only;
    const accepts = (lock.audit || []).filter(a => a.action === 'accept' || a.action === 'init');
    const last = accepts[accepts.length - 1] || null;
    const open = state ? Object.entries(state.findings || {}).map(([id, f]) => ({ id, ...f })) : null;
    const ageDays = lock.taken_at ? Math.floor((Date.now() - Date.parse(lock.taken_at)) / 864e5) : null;
    const out = {
      lock: o.lock, recorded_at: lock.taken_at || null, recorded_days_ago: ageDays,
      rules: lock.strict === true ? 'strict' : 'basic', browser: lock.browser === true, phone_compared: lock.compare_agents === true,
      pages: pages.length, scripts, last_change_record: last,
      new_websites_only: rebuilt,
      alert_history: state ? stateFile : null,
      open_problems: open, incomplete_since: state ? state.incomplete_since || null : null,
    };
    if (o.json) { console.log(JSON.stringify(out, null, 2)); return 0; }
    console.log(`${o.lock}: ${pages.length} page(s), ${scripts} script(s), ${out.rules} rules${out.browser ? ', in Chrome' : ''}${out.phone_compared ? ', compared with an iPhone' : ''}.`);
    console.log(`Recorded ${lock.taken_at ? lock.taken_at.slice(0, 16).replace('T', ' ') + ' UTC' : 'at an unknown time'}${ageDays !== null ? ` (${ageDays} day(s) ago)` : ''}${last ? `; last change record: ${last.action} by ${last.by} on ${String(last.at).slice(0, 10)}${/reason: \(none given\)/.test(last.detail || '') ? '' : ` (${String(last.detail || '').slice(0, 120)})`}` : ''}.`);
    if (ageDays !== null && ageDays > 90) console.log(`The recorded scripts are over 90 days old. If check reports nothing, that is fine; if it reports changes you keep accepting, look at what normal now is.`);
    if (!state) console.log(`No alert history at ${path.relative(process.cwd(), stateFile) || stateFile}: run check with --webhook or --state to keep one (the GitHub Action does).`);
    else {
      console.log(open.length ? `${open.length} problem(s) open from the last check:` : 'Nothing open from the last check.');
      for (const f of open.slice(0, 20)) console.log(`  [${f.level}] ${f.page}: ${f.detail} (since ${String(f.first_seen).slice(0, 16).replace('T', ' ')} UTC)`);
      if (out.incomplete_since) console.log(`Checking has been incomplete since ${out.incomplete_since.slice(0, 16).replace('T', ' ')} UTC: problems from before then could not be re-checked.`);
    }
    if (rebuilt.length) {
      console.log(`\nRebuilt on every download, so only new websites and decoding are watched in them:`);
      for (const r of rebuilt.slice(0, 30)) console.log(`  ${r}`);
    }
    return 0;
  }

  if (cmd === 'doctor') {
    // Can this setup work? Each line is ok, warn or fail, with what to do.
    const checks = [];
    const add = (level, what, fix) => checks.push({ level, what, ...(fix ? { fix } : {}) });
    const major = Number(process.versions.node.split('.')[0]);
    add(major >= 20 ? 'ok' : 'fail', `Node.js ${process.versions.node}`, major >= 20 ? null : 'scriptwatch needs Node.js 20 or newer');
    let lock = null;
    if (!fs.existsSync(file)) add('fail', `no lock file at ${o.lock}`, 'run scriptwatch setup <your checkout URL>, or pass --lock');
    else {
      try { lock = readLock(file); add('ok', `${o.lock} reads (version ${lock.version}, ${Object.keys(lock.pages || {}).length} page(s))`); }
      catch (e) { add('fail', `${o.lock} does not read: ${e.message}`); }
    }
    if (lock) {
      if (lock.strict !== true) add('warn', 'the lock uses basic rules', 'for a payment page, run init again with --strict (setup does this): a code change in a vendor file is then HIGH');
      const scripts = Object.values(lock.pages || {}).flatMap(p => p.scripts || []).filter(x => x.sha256);
      if (lock.strict === true && scripts.length && !scripts.some(x => x.shape_strict)) add('warn', 'the lock was written before 0.4.5, so vendor files are not compared as code yet', 'run accept once (or check, then accept) to record what 0.4.5 compares');
      const bad = incomplete(lock);
      if (bad.length) add('warn', `the lock was written while ${bad.length} item(s) could not be read`, 'run accept when they answer, so they are watched');
      if (lock.browser === true) {
        // The same loader check --browser uses, then Chrome started and closed once.
        let pup = null; try { pup = require('../src/browser').loadPuppeteer(); } catch (_) {}
        if (!pup) add('fail', 'the lock uses --browser but Puppeteer is not installed', 'npm install puppeteer (the GitHub Action installs its own pinned copy)');
        else {
          try { const b = await pup.launch({ headless: true, args: ['--no-sandbox'] }); const v = await b.version(); await b.close(); add('ok', `Chrome starts (${v})`); }
          catch (e) { add('fail', `Puppeteer is installed but Chrome does not start: ${String(e.message).split('\n')[0].slice(0, 200)}`, 'npx puppeteer browsers install chrome'); }
        }
      }
      const first = Object.keys(lock.pages || {})[0];
      if (first && !o.offline) {
        const { fetchText } = require('../src/fetch');
        const t0 = Date.now();
        const r = await fetchText(first, { allowPrivate: lock.allow_private === true, userAgent: lock.user_agent || undefined, timeoutMs: 20000 });
        add(r.ok ? 'ok' : 'fail', r.ok ? `${first} answers (${r.status}, ${Date.now() - t0} ms)` : `${first} did not answer: ${r.error || r.status}`, r.ok ? null : 'check the address; a proxy or VPN on this machine can also cause this');
      }
      const stateFile = o.state ? path.resolve(o.state) : file.replace(/\.json$/, '') + '.state.json';
      try { fs.accessSync(path.dirname(stateFile), fs.constants.W_OK); add('ok', `alert history can be written at ${path.relative(process.cwd(), stateFile) || stateFile}`); }
      catch (_) { add('fail', `alert history cannot be written next to ${o.lock}`, 'pass --state <file> in a folder you can write'); }
    }
    if (o.webhook) {
      let u = null; try { u = new URL(o.webhook); } catch (_) {}
      add(u && u.protocol === 'https:' ? 'ok' : 'fail', u ? `webhook ${u.host}` : 'the webhook is not a URL', u && u.protocol === 'https:' ? null : 'use the https:// URL your chat tool gives you (not sent a test message: doctor never posts)');
    }
    const worst = checks.some(c => c.level === 'fail') ? 2 : 0;
    if (o.json) { console.log(JSON.stringify({ ok: !worst, checks }, null, 2)); return worst; }
    for (const c of checks) console.log(`${c.level === 'ok' ? 'ok  ' : c.level === 'warn' ? 'warn' : 'FAIL'}  ${c.what}${c.fix ? `\n      ${c.fix}` : ''}`);
    console.log(worst ? '\nFix the FAIL line(s), then run doctor again.' : '\nReady.');
    return worst;
  }

  if (cmd === 'check' || cmd === 'accept') {
    const lock = readLock(file);
    if (cmd === 'accept' && lock.require_accept_reason === true && !String(o.reason || '').trim()) {
      throw new Error('this lock needs a reason for every accept, for example: scriptwatch accept --reason "Klaviyo update, approved by Sam"');
    }
    const urls = Object.keys(lock.pages);
    const volatile = [...new Set([...(lock.volatile || []), ...o.volatile])];
    const allowPrivate = o.allowPrivate || lock.allow_private === true;
    const browser = o.browser || lock.browser === true;
    const strict = o.strict || lock.strict === true;
    const ignoreParams = [...new Set([...(lock.ignore_params || []), ...(o.ignoreParam || [])])];
    const compareAgents = o.compareAgents || lock.compare_agents === true;
    const concurrency = o.concurrency ? Math.max(1, Math.min(16, Number(o.concurrency))) : (lock.concurrency || undefined);
    const snap = await snapshot(urls, { userAgent: o.userAgent || lock.user_agent || undefined, volatile, allowPrivate, browser, strict, ignoreParams, compareAgents, concurrency, learn: cmd === 'accept' });
    if (concurrency) snap.concurrency = concurrency;
    if (o.noDefaultVolatile || lock.no_default_volatile) snap.no_default_volatile = true;
    if (ignoreParams.length) snap.ignore_params = ignoreParams;
    if (allowPrivate) snap.allow_private = true;
    if (browser) snap.browser = true;
    if (lock.notes) snap.notes = lock.notes;
    if (lock.report_allowed) snap.report_allowed = lock.report_allowed;
    if (lock.audit) snap.audit = lock.audit;
    if (lock.require_accept_reason === true) snap.require_accept_reason = true;
    const findings = cmd === 'check' ? await confirmChanges(lock, snap, compare(lock, snap)) : compare(lock, snap);
    if (cmd === 'accept') {
      print(findings, o.json);
      if (refuseIncomplete(snap, o, 'accept')) return 3;
      if (findings.some(f => f.level === 'critical') && !o.yes) throw new Error('there is a CRITICAL change above. Look at it first; if it is yours, run accept --yes.');
      const counts = {};
      for (const f of findings.filter(x => x.level !== 'info')) counts[f.level + ':' + f.code] = (counts[f.level + ':' + f.code] || 0) + 1;
      const what = Object.entries(counts).map(([k, v]) => `${v} ${k}`).join(', ') || 'notes only';
      audit(snap, 'accept', `${what}; reason: ${o.reason || '(none given)'}`);
      writeLock(file, snap);
      console.log(`\nAccepted. ${o.lock} now records today's scripts.`);
      if (!o.reason) console.log('Tip: accept --reason "<what changed, who approved it>" keeps a change record in the lock file (scriptwatch evidence prints it).');
      return 0;
    }
    const stateFile = o.state ? path.resolve(o.state) : file.replace(/\.json$/, '') + '.state.json';
    return await finish(findings, o, stateFile, null, coverage(lock, snap));
  }
  throw new Error(`unknown command ${cmd}`);
}

main().then(code => process.exit(code), (e) => { console.error(`scriptwatch: ${e.message}`); process.exit(2); });
