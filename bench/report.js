#!/usr/bin/env node
'use strict';
// Writes BENCHMARK.md from the daily results on the bench-data branch.
//   node bench/report.js <data folder> [labels file, default bench/labels.json]
const fs = require('fs');
const path = require('path');

const data = path.resolve(process.argv[2] || 'bench-data');
const days = fs.readdirSync(path.join(data, 'days')).filter(f => /^\d{4}-\d{2}-\d{2}\.json$/.test(f)).sort()
  .map(f => JSON.parse(fs.readFileSync(path.join(data, 'days', f), 'utf8')));
let labels = {};
try { labels = JSON.parse(fs.readFileSync(process.argv[3] || path.join(__dirname, 'labels.json'), 'utf8')); } catch (_) {}

const pct = (a, b) => b ? `${Math.round(100 * a / b)}%` : 'n/a';
const q = (xs, p) => { if (!xs.length) return null; const s = [...xs].sort((a, b) => a - b); return s[Math.min(s.length - 1, Math.floor(p * s.length))]; };
const secs = (ms) => ms == null ? 'n/a' : `${(ms / 1000).toFixed(0)} s`;

function window(n) {
  const recent = days.slice(-n);
  const rows = recent.flatMap(d => d.results.filter(r => r.step === 'check').map(r => ({ ...r, day: d.day })));
  const out = {};
  for (const mode of ['plain', 'browser']) {
    const m = rows.filter(r => r.mode === mode);
    const read = m.filter(r => r.code === 0 || r.code === 1);
    const quiet = read.filter(r => r.code === 0);
    const alerts = read.reduce((n, r) => n + r.critical + r.high, 0);
    const found = read.flatMap(r => r.findings.map(f => ({ ...f, store: r.store, day: r.day })));
    const lab = (f) => { const v = labels[`${f.day}|${f.store}|${f.id}`]; return v && typeof v === 'object' ? v : (v ? { label: v, by: 'a person' } : null); };
    const labelled = found.filter(f => lab(f) && lab(f).label !== 'unsure');
    // A label written by an AI is never counted as checked by a person.
    const isAi = (f) => /\bAI\b/.test(lab(f).by || '');
    const person = labelled.filter(f => !isAi(f)), ai = labelled.filter(isAi);
    const falseIn = (xs) => xs.filter(f => lab(f).label === 'false').length;
    out[mode] = {
      days: recent.length, storeDays: m.length, read: read.length, quiet: quiet.length,
      critical: read.reduce((n, r) => n + r.critical, 0), alerts,
      perStoreDay: read.length ? (alerts / read.length).toFixed(2) : 'n/a',
      p50: q(read.map(r => r.ms), 0.5), p95: q(read.map(r => r.ms), 0.95),
      found: found.length, person: person.length, personFalse: falseIn(person), ai: ai.length, aiFalse: falseIn(ai),
    };
  }
  return out;
}

const first = days[0] ? days[0].day : 'not yet';
const last = days.length ? days[days.length - 1].day : 'not yet';
const L = [];
L.push('# scriptwatch public benchmark');
L.push('');
L.push(`Written by \`bench/report.js\` from the daily runs on the \`bench-data\` branch. ${days.length} day(s), ${first} to ${last}. Stores: [bench/stores.txt](bench/stores.txt); every lock file and day is on the [bench-data branch](https://github.com/harvv-hq/scriptwatch/tree/bench-data).`);
L.push('');
L.push('Each day every store is checked against the day before with `--strict --compare-agents` (the strictest setting), from GitHub\'s machines, then re-recorded. Nothing is changed on any store, so every alert is a real change on the store or a false alarm. Each alert is labelled in `bench/labels.json` with who labelled it and why. Labels a person checked and labels an AI wrote from the evidence are counted in separate columns; an AI label is never counted as checked by a person. The first day after recording is a baseline only, so its row is empty.');
L.push('');
L.push('An alert means a script on that store changed. It is not a sign the store was compromised. The stores are public sites chosen as a sample; they are not affiliated with this project and do not endorse it.');
L.push('');
for (const [title, n] of [['Last 7 days', 7], ['Last 30 days', 30]]) {
  const w = window(n);
  L.push(`## ${title}${days.length < n ? ` (${days.length} day(s) so far)` : ''}`);
  L.push('');
  L.push('| Mode | Store-days checked | Could be read | Quiet | Alerts per store per day | CRITICAL | Alerts | Labelled by a person (false alarms) | Labelled by AI, not checked by a person (false alarms) | Check time, median | Check time, p95 |');
  L.push('|---|---|---|---|---|---|---|---|---|---|---|');
  for (const [mode, x] of Object.entries(w)) {
    L.push(`| ${mode === 'plain' ? 'Plain' : 'Chrome (`--browser`)'} | ${x.storeDays} | ${x.read} (${pct(x.read, x.storeDays)}) | ${x.quiet} (${pct(x.quiet, x.read)}) | ${x.perStoreDay} | ${x.critical} | ${x.found} | ${x.person ? `${x.person} (${x.personFalse}, ${pct(x.personFalse, x.person)})` : '0'} | ${x.ai ? `${x.ai} (${x.aiFalse}, ${pct(x.aiFalse, x.ai)})` : '0'} | ${secs(x.p50)} | ${secs(x.p95)} |`);
  }
  L.push('');
}
{
  const all = days.slice(-7).flatMap(d => d.results.filter(r => r.mode === 'browser'));
  const ok = all.filter(r => r.code === 0 || r.code === 1);
  L.push(`**Chrome reliability, last 7 days:** ${ok.length} of ${all.length} Chrome loads (recording or checking) finished (${pct(ok.length, all.length)}); the rest were a bot check or a page that did not load, from GitHub's machines.`);
  L.push('');
}
L.push('## By platform, last 7 days (plain)');
L.push('');
L.push('| Platform | Stores | Store-days read | Quiet |');
L.push('|---|---|---|---|');
const recent = days.slice(-7).flatMap(d => d.results.filter(r => r.step === 'check' && r.mode === 'plain'));
for (const p of [...new Set(recent.map(r => r.platform))].sort()) {
  const m = recent.filter(r => r.platform === p), read = m.filter(r => r.code === 0 || r.code === 1);
  L.push(`| ${p} | ${new Set(m.map(r => r.store)).size} | ${read.length} of ${m.length} | ${read.filter(r => r.code === 0).length} (${pct(read.filter(r => r.code === 0).length, read.length)}) |`);
}
L.push('');
L.push('"Could be read" is lower when a store rate-limits or shows GitHub\'s machines a bot check; that is reported as exit 3, never as quiet.');
L.push('');
fs.writeFileSync(path.join(data, 'BENCHMARK.md'), L.join('\n') + '\n');
console.log(L.join('\n'));
