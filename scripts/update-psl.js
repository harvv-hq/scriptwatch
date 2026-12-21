#!/usr/bin/env node
'use strict';
// Rewrites src/public-suffix-list.dat from the published list: the licence header and the rules,
// without comments. Run it by hand, read the diff, commit it. Nothing runs it on its own.
//   node scripts/update-psl.js
const fs = require('fs');
const path = require('path');
const URL = 'https://publicsuffix.org/list/public_suffix_list.dat';
(async () => {
  const r = await fetch(URL, { signal: AbortSignal.timeout(60000) });
  if (!r.ok) throw new Error(`${URL} answered ${r.status}`);
  const text = await r.text();
  if (!/Mozilla Public\s+\/\/ License, v\. 2\.0|Mozilla Public/.test(text) || !text.includes('===BEGIN PRIVATE DOMAINS===')) throw new Error('that does not look like the Public Suffix List');
  const lines = text.split('\n');
  const out = [`// The Public Suffix List, rules only (comments removed), from ${URL}`, `// fetched ${new Date().toISOString().slice(0, 10)}. Update with: node scripts/update-psl.js`, ...lines.slice(0, 3)];
  for (const l of lines) {
    if (l.includes('===BEGIN PRIVATE DOMAINS===')) { out.push('// ===BEGIN PRIVATE DOMAINS==='); continue; }
    const t = l.trim().split(/\s/)[0];
    if (!t || t.startsWith('//')) continue;
    out.push(t);
  }
  const file = path.join(__dirname, '..', 'src', 'public-suffix-list.dat');
  fs.writeFileSync(file, out.join('\n') + '\n');
  console.log(`wrote ${file}: ${out.length - 5} rules`);
})().catch(e => { console.error(e.message); process.exit(1); });
