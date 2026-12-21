#!/usr/bin/env node
'use strict';
// The daily public benchmark. For each store in bench/stores.txt: check it
// against yesterday's lock file, write down what was found and how long it
// took, then record today's scripts so tomorrow measures one day of change.
// Nothing is changed on any store; every finding is either a real change on
// the store or a false alarm, and bench/labels.json says which once a person
// has looked.
//
//   node bench/run.js <data folder>     (the bench-data branch, checked out)
const fs = require('fs');
const path = require('path');
const { spawnSync } = require('child_process');

const BIN = path.join(__dirname, '..', 'bin', 'scriptwatch.js');
const data = path.resolve(process.argv[2] || 'bench-data');
const day = new Date().toISOString().slice(0, 10);

const stores = fs.readFileSync(path.join(__dirname, 'stores.txt'), 'utf8').split('\n')
  .map(l => l.replace(/#.*/, '').trim()).filter(Boolean)
  .map(l => { const [url, platform, browser] = l.split(/\s+/); return { url, platform, browser: browser === 'browser' }; })
  .filter(s => !process.env.BENCH_ONLY || new RegExp(process.env.BENCH_ONLY).test(s.url));

const slug = (u) => u.replace(/^https?:\/\//, '').replace(/[^a-z0-9]+/gi, '_').replace(/_+$/, '');
function sw(args, timeout) {
  const t0 = Date.now();
  const r = spawnSync(process.execPath, [BIN, ...args], { encoding: 'utf8', timeout, maxBuffer: 64 * 1024 * 1024 });
  return { code: r.status === null ? 'timeout' : r.status, ms: Date.now() - t0, out: r.stdout || '', err: (r.stderr || '').slice(-2000) };
}

const results = [];
for (const s of stores) {
  for (const mode of s.browser ? ['plain', 'browser'] : ['plain']) {
    const lock = path.join(data, 'locks', `${slug(s.url)}.${mode}.lock.json`);
    const flags = ['--lock', lock, '--strict', '--compare-agents', '--concurrency', '3', ...(mode === 'browser' ? ['--browser'] : [])];
    const row = { store: s.url, platform: s.platform, mode };
    if (!fs.existsSync(lock)) {
      fs.mkdirSync(path.dirname(lock), { recursive: true });
      const r = sw(['init', s.url, ...flags], 600000);
      Object.assign(row, { step: 'record', code: r.code, ms: r.ms });
    } else {
      const r = sw(['check', ...flags, '--json'], 600000);
      let findings = [];
      try { findings = JSON.parse(r.out).findings || []; } catch (_) {}
      const bad = findings.filter(f => f.level !== 'info');
      Object.assign(row, {
        step: 'check', code: r.code, ms: r.ms,
        critical: bad.filter(f => f.level === 'critical').length,
        high: bad.filter(f => f.level === 'high').length,
        notes: findings.length - bad.length,
        findings: bad.map(f => ({ id: f.id, level: f.level, code: f.code, detail: String(f.detail).slice(0, 300) })),
      });
      // Tomorrow measures one day: record today's scripts (an unreadable day keeps the old lock).
      if (r.code === 1) sw(['accept', ...flags, '--yes', '--reason', `benchmark ${day}: daily re-record`], 600000);
    }
    results.push(row);
    console.log(`${row.store} ${mode} ${row.step} exit ${row.code} ${Math.round(row.ms / 1000)}s` + (row.step === 'check' ? ` critical ${row.critical} high ${row.high}` : ''));
  }
}
fs.mkdirSync(path.join(data, 'days'), { recursive: true });
fs.writeFileSync(path.join(data, 'days', `${day}.json`), JSON.stringify({ day, scriptwatch: require('../package.json').version, results }, null, 1) + '\n');
