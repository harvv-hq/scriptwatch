#!/usr/bin/env node
'use strict';
const fs = require('fs');
const path = require('path');
const { snapshot, compare, exitCodeFor } = require('../src');

const HELP = `scriptwatch: did a script on your page change?

  scriptwatch init <url> [<url>...]   record every script these pages load (writes the lock file)
  scriptwatch check                   read the pages again and report what changed
  scriptwatch accept                  you looked at a change and it is fine: record today's scripts
  scriptwatch show <url>              list the scripts a page loads, without writing anything

Options:
  --lock <file>        lock file (default scriptwatch.lock.json)
  --json               print findings as JSON
  --user-agent <ua>    send this User-Agent (default: a current desktop Chrome)
  --webhook <url>      on a high or critical finding, POST {"text": ...} here (Slack, Discord, Teams)
  --force              let init replace an existing lock file
  --volatile <prefix>  a script URL prefix that changes often (repeat it); a change there is a note
                       unless it names a new host. Saved in the lock file.
  --allow-private      allow pages on private addresses (localhost, 10.x, 192.168.x). Saved in the lock file.
  --yes                let accept record a change marked CRITICAL
  --browser            load each page in Chrome and also record scripts added while it runs
                       (needs: npm install puppeteer). Saved in the lock file.

Exit codes: 0 nothing to look at, 1 something high or critical, 2 usage or file error.`;

function parseArgs(argv) {
  const o = { _: [], lock: 'scriptwatch.lock.json', volatile: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--json') o.json = true;
    else if (a === '--force') o.force = true;
    else if (a === '--yes') o.yes = true;
    else if (a === '--browser') o.browser = true;
    else if (a === '--allow-private') o.allowPrivate = true;
    else if (a === '--volatile') { if (i + 1 >= argv.length) throw new Error('--volatile needs a value'); o.volatile.push(argv[++i]); }
    else if (a === '--lock' || a === '--user-agent' || a === '--webhook') {
      if (i + 1 >= argv.length) throw new Error(`${a} needs a value`);
      o[a.slice(2).replace('-a', 'A')] = argv[++i];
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

async function webhook(url, findings) {
  const bad = findings.filter(f => f.level !== 'info');
  const text = `scriptwatch: ${bad.length} script change(s) to look at\n` + bad.slice(0, 10).map(f => `- [${f.level}] ${f.page}: ${f.detail}`).join('\n');
  try {
    const r = await fetch(url, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ text, content: text, allowed_mentions: { parse: [] } }), signal: AbortSignal.timeout(15000) });
    if (!r.ok) console.error(`webhook answered ${r.status}`);
  } catch (e) { console.error(`webhook failed: ${e.message}`); }
}

function readLock(file) {
  let raw;
  try { raw = fs.readFileSync(file, 'utf8'); } catch (_) { throw new Error(`no lock file at ${file}. Start with: scriptwatch init <url>`); }
  return JSON.parse(raw);
}

function writeLock(file, snap) {
  const tmp = file + '.tmp-' + process.pid;
  fs.writeFileSync(tmp, JSON.stringify(snap, null, 2) + '\n');
  fs.renameSync(tmp, file);
}

async function main() {
  const o = parseArgs(process.argv.slice(2));
  const cmd = o._.shift();
  if (o.help || !cmd) { console.log(HELP); return 0; }
  const opts = { userAgent: o.userAgent, volatile: o.volatile, allowPrivate: o.allowPrivate, browser: o.browser };
  const file = path.resolve(o.lock);

  if (cmd === 'init') {
    if (!o._.length) throw new Error('init needs at least one URL');
    if (fs.existsSync(file) && !o.force) throw new Error(`${o.lock} already exists. Use check, or --force to start over.`);
    const snap = await snapshot(o._, opts);
    if (o.allowPrivate) snap.allow_private = true;
    if (o.browser) snap.browser = true;
    writeLock(file, snap);
    for (const [url, p] of Object.entries(snap.pages)) {
      console.log(p.error ? `${url}: could not read it (${p.error})` : `${url}: ${p.scripts.length} script files, ${p.inline.length} scripts in the page`);
    }
    console.log(`Wrote ${o.lock}. Commit it, then run scriptwatch check on a schedule.`);
    return Object.values(snap.pages).some(p => p.error) ? 1 : 0;
  }
  if (cmd === 'show') {
    if (!o._.length) throw new Error('show needs a URL');
    const snap = await snapshot(o._, opts);
    if (o.json) { console.log(JSON.stringify(snap, null, 2)); return 0; }
    for (const [url, p] of Object.entries(snap.pages)) {
      console.log(`\n${url}${p.error ? `: could not read it (${p.error})` : ''}`);
      for (const s of p.scripts || []) console.log(`  ${s.error ? 'not read ' : (s.integrity ? 'SRI      ' : '         ')} ${s.src}${s.error ? ` (${s.error})` : ` ${s.bytes} bytes`}`);
      if (p.inline) console.log(`  + ${p.inline.length} scripts written into the page${p.inline_names_hosts.length ? `, naming ${p.inline_names_hosts.join(', ')}` : ''}`);
    }
    return 0;
  }
  if (cmd === 'check' || cmd === 'accept') {
    const lock = readLock(file);
    const urls = Object.keys(lock.pages);
    const volatile = [...new Set([...(lock.volatile || []), ...o.volatile])];
    const allowPrivate = o.allowPrivate || lock.allow_private === true;
    const browser = o.browser || lock.browser === true;
    const snap = await snapshot(urls, { userAgent: o.userAgent || lock.user_agent || undefined, volatile, allowPrivate, browser });
    if (allowPrivate) snap.allow_private = true;
    if (browser) snap.browser = true;
    const findings = compare(lock, snap);
    if (cmd === 'accept') {
      if (Object.values(snap.pages).some(p => p.error)) throw new Error('a page could not be read, so nothing was accepted. Try again.');
      print(findings, o.json);
      if (findings.some(f => f.level === 'critical') && !o.yes) throw new Error('there is a CRITICAL change above. Look at it first; if it is yours, run accept --yes.');
      writeLock(file, snap);
      console.log(`\nAccepted. ${o.lock} now records today's scripts.`);
      return 0;
    }
    print(findings, o.json);
    const code = exitCodeFor(findings);
    if (code && o.webhook) await webhook(o.webhook, findings);
    return code;
  }
  throw new Error(`unknown command ${cmd}`);
}

main().then(code => process.exit(code), (e) => { console.error(`scriptwatch: ${e.message}`); process.exit(2); });
