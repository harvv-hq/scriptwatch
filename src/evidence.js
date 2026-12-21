'use strict';
// One dated report an auditor can read: what is watched and how, why each
// script is on the page, every change accepted as normal with who and why,
// and what is open now. Everything comes from the lock file and the alert
// history files; nothing is fetched.
//
// It supports evidence for a control; it does not make anyone compliant.

const VERSION = require('../package.json').version;

const cell = (v) => String(v == null ? '' : v).replace(/\|/g, '\\|').replace(/\n/g, ' ');

function reasonFor(notes, src) {
  const k = Object.keys(notes || {}).filter(p => src.startsWith(p)).sort((a, b) => b.length - a.length)[0];
  return k ? notes[k] : '';
}

function openFrom(state) {
  if (!state || !state.findings) return [];
  return Object.entries(state.findings).map(([id, f]) => ({ id, ...f }));
}

function evidence(lock, opts = {}) {
  const now = new Date().toISOString();
  const pages = Object.entries(lock.pages || {});
  const scripts = [];
  let missing = 0;
  for (const [url, p] of pages) {
    for (const sc of p.scripts || []) {
      const why = reasonFor(lock.notes, sc.src);
      if (!why) missing++;
      scripts.push({ page: url, script: sc.src, kind: sc.kind || 'html', sri: sc.integrity ? 'yes' : 'no', sha256: sc.sha256 || '(not read)', reason: why });
    }
    (p.inline || []).forEach((sc, i) => {
      const why = (lock.notes || {})[url + '#inline'] || '';
      if (!why) missing++;
      scripts.push({ page: url, script: `(in the page) #${i + 1}, ${sc.bytes} bytes`, kind: 'inline', sri: 'n/a', sha256: sc.sha256, reason: why });
    });
  }
  const audit = Array.isArray(lock.audit) ? lock.audit : [];
  const open = [...openFrom(opts.state).map(f => ({ ...f, from: 'scheduled check' })), ...openFrom(opts.reportsState).map(f => ({ ...f, from: 'browser reports' }))];
  const allowed = Object.entries(lock.report_allowed || {});
  const mode = [lock.strict ? 'strict' : 'standard', lock.browser ? 'Chrome' : 'plain download', lock.compare_agents ? 'desktop and iPhone' : 'desktop only'].join(', ');
  const headersWatched = pages.some(([, p]) => p.headers && Object.keys(p.headers).length);

  if (opts.json) return JSON.stringify({ generated_at: now, scriptwatch: VERSION, lock: opts.lockPath, recorded_at: lock.taken_at, mode, pages: pages.map(([u]) => u), scripts, missing_reasons: missing, report_allowed: Object.fromEntries(allowed), changes: audit, open }, null, 2);

  const L = [];
  L.push(`# scriptwatch evidence, ${now.slice(0, 10)}`);
  L.push('');
  L.push(`Generated ${now.replace('T', ' ').slice(0, 16)} UTC by scriptwatch ${VERSION} from \`${opts.lockPath || 'scriptwatch.lock.json'}\`. The lock file's git history is the full record; this is a reading of it.`);
  L.push('');
  L.push('## What is watched');
  L.push('');
  L.push(`- Pages (${pages.length}): ${pages.map(([u]) => u).join(', ')}`);
  L.push(`- Baseline recorded: ${lock.taken_at || 'unknown'}`);
  L.push(`- How: ${mode}`);
  L.push('- Compared on every check: each script file byte for byte (SHA-256), scripts written into the page, the websites code names, form and frame targets, integrity attributes' + (headersWatched ? ', the Content-Security-Policy and security headers.' : '. (Security headers: not recorded in this lock; run accept to start.)'));
  L.push('- How often: as scheduled in the GitHub workflow; each run is listed under Actions > scriptwatch, and a failed run emails the repository\'s watchers.');
  L.push('');
  L.push(`## Script inventory (${scripts.length} scripts, ${missing} without a written reason)`);
  L.push('');
  L.push('| Page | Script | Loaded | SRI | SHA-256 | Why it is there |');
  L.push('|---|---|---|---|---|---|');
  for (const x of scripts) L.push(`| ${cell(x.page)} | ${cell(x.script)} | ${x.kind} | ${x.sri} | ${cell(String(x.sha256).slice(0, 16))} | ${cell(x.reason || '**no reason written**')} |`);
  L.push('');
  if (allowed.length) {
    L.push('## Websites browser reports may name');
    L.push('');
    L.push('| Website | Why |');
    L.push('|---|---|');
    for (const [h, why] of allowed) L.push(`| ${cell(h)} | ${cell(why)} |`);
    L.push('');
  }
  L.push(`## Change record (${audit.length} entries)`);
  L.push('');
  if (!audit.length) L.push('No entries. Locks written before scriptwatch 0.4 have none; from now on init, accept, note and reports allow each add one.');
  else {
    L.push('| When (UTC) | Who | What | Detail |');
    L.push('|---|---|---|---|');
    for (const a of audit) L.push(`| ${cell(String(a.at).replace('T', ' ').slice(0, 16))} | ${cell(a.by)} | ${cell(a.action)} | ${cell(a.detail)} |`);
    const noReason = audit.filter(a => a.action === 'accept' && /reason: \(none given\)/.test(a.detail)).length;
    if (noReason) { L.push(''); L.push(`${noReason} accepted change(s) have no written reason. Use \`accept --reason "..."\`.`); }
  }
  L.push('');
  L.push(`## Open now (${open.length})`);
  L.push('');
  if (!opts.state && !opts.reportsState) L.push('No alert history file next to the lock (it is kept in GitHub\'s cache by default). The latest Actions run shows what is open.');
  else if (!open.length) L.push('Nothing open at the last check.');
  else {
    L.push('| Since (UTC) | Level | From | Page | Finding |');
    L.push('|---|---|---|---|---|');
    for (const f of open) L.push(`| ${cell(String(f.first_seen || '').replace('T', ' ').slice(0, 16))} | ${f.level} | ${f.from} | ${cell(f.page)} | ${cell(f.code)} |`);
  }
  L.push('');
  L.push('## Which controls this can support');
  L.push('');
  L.push('| Control | What this report shows |');
  L.push('|---|---|');
  L.push('| PCI DSS 4.0 6.4.3 (payment page scripts: inventory, written reason, integrity) | The inventory above, the reasons, SRI where used, and the SHA-256 each script is held to |');
  L.push('| PCI DSS 4.0 11.6.1 (detect changes to payment page scripts and security headers, as the browser receives them) | Every scheduled check compares scripts and headers to the baseline and fails on a change. It reads the page from outside; for what the shopper\'s browser received, add the Report-Only policy and its reports |');
  L.push('| SOC 2 CC7.1, CC7.2 (detect changes and anomalies) | The schedule, the alert history and the open findings |');
  L.push('| SOC 2 CC8.1 (authorised changes) | The change record: each accepted change with when, who and why |');
  L.push('');
  L.push('This supports evidence for those controls. It does not by itself make anyone compliant; your assessor decides what counts.');
  L.push('');
  L.push('Made with scriptwatch, free and open source from Harvv: https://github.com/harvv-hq/scriptwatch');
  return L.join('\n') + '\n';
}

module.exports = { evidence };
