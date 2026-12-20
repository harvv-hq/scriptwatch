#!/usr/bin/env node
'use strict';
const fs = require('fs');
const path = require('path');
const { snapshot, compare, exitCodeFor, incomplete, findingId } = require('../src');

const HELP = `scriptwatch: did a script on your page change?

  scriptwatch setup <url> [<url>...]  init, then write a GitHub Actions workflow that checks every 6 hours
  scriptwatch init <url> [<url>...]   record every script these pages load (writes the lock file)
  scriptwatch check                   read the pages again and report what changed
  scriptwatch accept                  you looked at a change and it is fine: record today's scripts
  scriptwatch show <url>              list the scripts a page loads, without writing anything
  scriptwatch note <url prefix> <why> write down why a script is on the page (kept in the lock file)
  scriptwatch inventory               print every script with its reason, as a table (PCI DSS 6.4.3)

Options:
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
  --yes                let accept record a change marked CRITICAL
  --allow-incomplete   let init and accept write a lock file although a page or script could not be read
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
    else if (a === '--volatile') { if (i + 1 >= argv.length) throw new Error('--volatile needs a value'); o.volatile.push(argv[++i]); }
    else if (a === '--lock' || a === '--user-agent' || a === '--webhook' || a === '--state' || a === '--remind-hours') {
      if (i + 1 >= argv.length) throw new Error(`${a} needs a value`);
      o[a.slice(2).replace(/-([a-z])/g, (_, c) => c.toUpperCase())] = argv[++i];
    } else if (a === '-h' || a === '--help') o.help = true;
    else if (a.startsWith('--')) throw new Error(`unknown option ${a}`);
    else o._.push(a);
  }
  return o;
}

const ICON = { critical: 'CRITICAL', high: 'HIGH    ', info: 'info    ' };

function print(findings, json) {
  if (json) { console.log(JSON.stringify({ findings }, null, 2)); return; }
  if (!findings.length) { console.log('No change: every script matches the lock file.'); return; }
  let page = null;
  for (const f of findings) {
    if (f.page !== page) { page = f.page; console.log(`\n${page}`); }
    console.log(`  ${ICON[f.level]} ${f.detail}`);
  }
  const bad = findings.filter(f => f.level !== 'info').length;
  console.log(bad ? `\n${bad} to look at. If every change is one you expected, run: scriptwatch accept` : '\nOnly notes, nothing to look at.');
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

const WORKFLOW = (lock, o) => `# Written by scriptwatch setup. Checks the scripts on your pages and fails when one changes.
# GitHub starts scheduled jobs late (often hours apart); run it from cron on a server
# if you need it every 15 minutes. A failed run emails you through GitHub.
name: scriptwatch
on:
  schedule:
    - cron: '17 */6 * * *'
  workflow_dispatch:
permissions:
  contents: read
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: harvv-hq/scriptwatch@v0
        with:
          lock: ${lock}${o.browser ? '\n          browser: true' : ''}${o.strict ? '\n          strict: true' : ''}
          # webhook: \${{ secrets.SLACK_WEBHOOK }}   # optional: Slack, Discord or Teams
`;

// Alert history, so a webhook hears about a problem once, then a reminder,
// then "clear" when it goes away. Kept apart from the lock file (it changes
// every run; the lock changes only when you accept).
function readState(file) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch (_) { return { findings: {}, alerting: false, last_notified_at: null }; }
}

function trackFindings(findings, state, now) {
  const bad = findings.filter(f => f.level !== 'info');
  const next = {};
  for (const f of bad) {
    f.id = findingId(f);
    const before = state.findings[f.id];
    f.first_seen = before ? before.first_seen : now;
    next[f.id] = { first_seen: f.first_seen, last_seen: now, level: f.level, code: f.code, page: f.page };
  }
  const fresh = bad.filter(f => !state.findings[f.id]);
  const cleared = Object.keys(state.findings).filter(id => !next[id]).length;
  return { bad, fresh, cleared, next };
}

function alertText(kind, bad, fresh, cleared) {
  const line = (f) => `- [${f.level}] ${f.page}: ${f.detail} (id ${f.id}${f.first_seen ? `, first seen ${f.first_seen.slice(0, 16).replace('T', ' ')} UTC` : ''})`;
  if (kind === 'clear') return `scriptwatch: all clear. Every page was read and nothing is left to look at${cleared ? ` (${cleared} problem(s) resolved)` : ''}.`;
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

async function main() {
  const o = parseArgs(process.argv.slice(2));
  const cmd = o._.shift();
  if (o.help || !cmd) { console.log(HELP); return 0; }
  const opts = { userAgent: o.userAgent, volatile: o.volatile, allowPrivate: o.allowPrivate, browser: o.browser, strict: o.strict };
  const file = path.resolve(o.lock);

  if (cmd === 'init' || cmd === 'setup') {
    if (!o._.length) throw new Error(`${cmd} needs at least one URL, for example: scriptwatch ${cmd} https://shop.example.com/cart`);
    if (fs.existsSync(file) && !o.force) throw new Error(`${o.lock} already exists. Use check, or --force to start over.`);
    const snap = await snapshot(o._, opts);
    if (o.allowPrivate) snap.allow_private = true;
    if (o.browser) snap.browser = true;
    for (const [url, p] of Object.entries(snap.pages)) {
      console.log(p.error ? `${url}: could not read it (${p.error})` : `${url}: ${p.scripts.length} script files, ${p.inline.length} scripts in the page`);
    }
    if (refuseIncomplete(snap, o, cmd)) return 3;
    writeLock(file, snap);
    console.log(`Wrote ${o.lock}.`);
    if (cmd === 'setup') {
      const wf = path.resolve('.github/workflows/scriptwatch.yml');
      if (fs.existsSync(wf) && !o.force) console.log(`${path.relative(process.cwd(), wf)} already exists; left it as it is.`);
      else {
        fs.mkdirSync(path.dirname(wf), { recursive: true });
        fs.writeFileSync(wf, WORKFLOW(path.relative(process.cwd(), file) || o.lock, o));
        console.log(`Wrote ${path.relative(process.cwd(), wf)}.`);
      }
      console.log('Next: commit both files and push. GitHub then checks your pages every 6 hours and emails you when something changes.');
      console.log('What each finding means: https://harvv.com/magecart?utm_source=github&utm_medium=scriptwatch&utm_campaign=cli_setup');
    } else console.log('Commit it, then run scriptwatch check on a schedule (or run scriptwatch setup to write the GitHub workflow).');
    return 0;
  }
  if (cmd === 'note') {
    if (o._.length < 2) throw new Error('note needs a script URL (or the start of one) and the reason, for example: scriptwatch note https://www.googletagmanager.com "Tag Manager, marketing tags, owner: Sam"');
    const lock = readLock(file);
    const [prefix, ...why] = o._;
    const matches = prefix.endsWith('#inline') && lock.pages[prefix.slice(0, -7)] ? (lock.pages[prefix.slice(0, -7)].inline || []) : Object.values(lock.pages).flatMap(p => (p.scripts || []).filter(sc => sc.src.startsWith(prefix)));
    if (!matches.length) throw new Error(`no script in ${o.lock} starts with ${prefix}. Run scriptwatch inventory to see them.`);
    lock.notes = { ...(lock.notes || {}), [prefix]: why.join(' ') };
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
  if (cmd === 'check' || cmd === 'accept') {
    const lock = readLock(file);
    const urls = Object.keys(lock.pages);
    const volatile = [...new Set([...(lock.volatile || []), ...o.volatile])];
    const allowPrivate = o.allowPrivate || lock.allow_private === true;
    const browser = o.browser || lock.browser === true;
    const strict = o.strict || lock.strict === true;
    const snap = await snapshot(urls, { userAgent: o.userAgent || lock.user_agent || undefined, volatile, allowPrivate, browser, strict });
    if (allowPrivate) snap.allow_private = true;
    if (browser) snap.browser = true;
    if (lock.notes) snap.notes = lock.notes;
    const findings = compare(lock, snap);
    if (cmd === 'accept') {
      print(findings, o.json);
      if (refuseIncomplete(snap, o, 'accept')) return 3;
      if (findings.some(f => f.level === 'critical') && !o.yes) throw new Error('there is a CRITICAL change above. Look at it first; if it is yours, run accept --yes.');
      writeLock(file, snap);
      console.log(`\nAccepted. ${o.lock} now records today's scripts.`);
      return 0;
    }
    const code = exitCodeFor(findings);
    const stateFile = o.state ? path.resolve(o.state) : file.replace(/\.json$/, '') + '.state.json';
    const keepState = !!(o.webhook || o.state);
    const state = keepState ? readState(stateFile) : { findings: {} };
    const now = new Date().toISOString();
    const t = trackFindings(findings, state, now);
    print(findings, o.json);
    if (keepState) {
      const remindMs = (o.remindHours === undefined ? 24 : Number(o.remindHours)) * 3600e3;
      let kind = null;
      if (t.fresh.length) kind = 'new';
      else if (t.bad.length && (!state.last_notified_at || Date.now() - Date.parse(state.last_notified_at) >= remindMs)) kind = 'remind';
      else if (!t.bad.length && state.alerting) kind = 'clear';
      let sent = true;
      if (kind && o.webhook) sent = await webhook(o.webhook, alertText(kind, t.bad, t.fresh, t.cleared));
      // A failed send is tried again next run: the history is not moved on.
      if (sent) {
        const next = { findings: t.next, alerting: t.bad.length > 0, last_notified_at: kind ? now : state.last_notified_at, last_run_at: now };
        fs.mkdirSync(path.dirname(stateFile), { recursive: true });
        fs.writeFileSync(stateFile, JSON.stringify(next, null, 2) + '\n');
      }
      if (!sent) return 4;
    }
    return code;
  }
  throw new Error(`unknown command ${cmd}`);
}

main().then(code => process.exit(code), (e) => { console.error(`scriptwatch: ${e.message}`); process.exit(2); });
