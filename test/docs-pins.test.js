'use strict';
// Every command a person or an AI assistant copies must name the release it ships in. Before this
// test, each release fixed the README by hand and the 0.4.2 package still told people to install
// 0.4.1. It reads the files as they will be packed and fails on any
// install command, action pin, download name or tag check that names another version.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const ROOT = path.join(__dirname, '..');
const V = require('../package.json').version;
const read = (f) => fs.readFileSync(path.join(ROOT, f), 'utf8');
const DOCS = ['README.md', 'AGENTS.md', 'CONTRIBUTING.md', 'SECURITY.md', ...fs.readdirSync(path.join(ROOT, 'docs')).filter(f => f.endsWith('.md')).map(f => 'docs/' + f)];
const FILES = [...DOCS, 'action.yml', 'bin/scriptwatch.js',
  ...fs.readdirSync(path.join(ROOT, 'src')).map(f => 'src/' + f)].filter(f => fs.existsSync(path.join(ROOT, f)));

function problems(name, text) {
  const out = [];
  const where = (i) => `${name}:${text.slice(0, i).split('\n').length}`;
  for (const m of text.matchAll(/npx github:harvv-hq\/scriptwatch(#v([\w.${}]+))?/g)) {
    const after = text.slice(m.index + m[0].length, m.index + m[0].length + 20);
    if (!m[1]) { if (!/^` with no `#v/.test(after)) out.push(`${where(m.index)}: an install command with no version (runs main, not a release)`); continue; }
    if (m[2] !== V && m[2] !== '${VERSION}') out.push(`${where(m.index)}: installs v${m[2]}, this is v${V}`);
  }
  for (const m of text.matchAll(/harvv-hq\/scriptwatch@(\S+)(\s+#\s*v([\d.]+))?/g)) {
    if (m[1].startsWith('${')) continue; // setup fills in the release commit at run time
    if (/^[0-9a-f]{40}$/.test(m[1])) { if (m[3] !== V) out.push(`${where(m.index)}: pins a commit labelled v${m[3]}, this is v${V}`); }
    else if (m[1] !== `v${V}`) out.push(`${where(m.index)}: uses @${m[1]}, this is v${V}`);
  }
  for (const m of text.matchAll(/scriptwatch-(\d+\.\d+\.\d+)\.tgz/g)) if (m[1] !== V) out.push(`${where(m.index)}: names scriptwatch-${m[1]}.tgz`);
  for (const m of text.matchAll(/verify-tag v(\d+\.\d+\.\d+)/g)) if (m[1] !== V) out.push(`${where(m.index)}: checks tag v${m[1]}`);
  return out;
}

test('every command, pin, download and tag check names this release', () => {
  const all = FILES.flatMap(f => problems(f, read(f)));
  assert.deepStrictEqual(all, []);
});

test('the changelog leads with this release', () => {
  assert.match(read('CHANGELOG.md'), new RegExp(`^## ${V.replace(/\./g, '\\.')} `, 'm'));
  const first = read('CHANGELOG.md').match(/^## (\d+\.\d+\.\d+)/m)[1];
  assert.strictEqual(first, V);
});

test('this version is not older than any release tag', () => {
  let tags = [];
  try { tags = execFileSync('git', ['tag', '--list', 'v*.*.*'], { cwd: ROOT, encoding: 'utf8' }).split('\n').filter(Boolean); } catch (_) {}
  const n = (s) => s.replace(/^v/, '').split('.').map(Number);
  const cmp = (a, b) => { for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] - b[i]; return 0; };
  for (const t of tags) assert.ok(cmp(n(V), n(t)) >= 0, `package.json says ${V} but tag ${t} exists: bump the version`);
});

test('the check finds what it says it finds', () => {
  const bad = problems('x', 'npx github:harvv-hq/scriptwatch check\nnpx github:harvv-hq/scriptwatch#v0.0.1 init\nuses: harvv-hq/scriptwatch@' + 'a'.repeat(40) + ' # v0.0.1\nuses: harvv-hq/scriptwatch@v0\nscriptwatch-0.0.1.tgz\nverify-tag v0.0.1');
  assert.strictEqual(bad.length, 6, bad.join('\n'));
  assert.deepStrictEqual(problems('x', `npx github:harvv-hq/scriptwatch#v${V} check\nuses: harvv-hq/scriptwatch@v${V}\n\`npx github:harvv-hq/scriptwatch\` with no \`#v...\``), []);
});

test('the README example workflow is exactly what setup writes', () => {
  const { wf, block } = require('../scripts/readme-workflow');
  const readme = read('README.md');
  const k = block(readme);
  assert.ok(k, 'the README lost its generated workflow block');
  assert.strictEqual(readme.slice(k.a, k.b), wf(), 'README workflow differs from src/workflow.js: run node scripts/readme-workflow.js');
});

// Moving a section between README.md and docs/ must not leave a link behind: every relative link
// names a file that exists, and every #anchor names a heading in that file.
function slug(h) { return h.toLowerCase().replace(/[^a-z0-9 -]/g, '').replace(/ /g, '-'); }
function headings(text) {
  const out = new Set(); let fence = false;
  for (const l of text.split('\n')) { if (l.startsWith('```')) fence = !fence; const m = !fence && /^#{1,6} (.+)$/.exec(l); if (m) out.add(slug(m[1].trim())); }
  return out;
}
function brokenLinks(file, text) {
  const out = []; let fence = false;
  for (const l of text.split('\n')) {
    if (l.startsWith('```')) { fence = !fence; continue; }
    if (fence) continue;
    for (const m of l.matchAll(/\]\(([^)\s]+)\)/g)) {
      const href = m[1];
      if (/^(https?:|mailto:)/.test(href)) continue;
      const [p, a] = href.split('#');
      const target = p ? path.normalize(path.join(path.dirname(file), p)) : file;
      if (!fs.existsSync(path.join(ROOT, target))) { out.push(`${file}: ${href} (no such file)`); continue; }
      if (a && target.endsWith('.md') && !headings(read(target)).has(a)) out.push(`${file}: ${href} (no such heading)`);
    }
  }
  return out;
}
test('every link in the README and docs/ reaches a file and a heading that exist', () => {
  assert.ok(DOCS.includes('docs/advanced.md') && DOCS.includes('docs/reference.md'));
  assert.deepStrictEqual(DOCS.flatMap(f => brokenLinks(f, read(f))), []);
  // The check's own control: a link to a heading that is not there.
  assert.strictEqual(brokenLinks('README.md', '[x](docs/advanced.md#no-such-part)').length, 1);
  assert.ok(require('../package.json').files.includes('docs'), 'docs/ is not in the package');
});
