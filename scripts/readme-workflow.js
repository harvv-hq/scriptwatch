'use strict';
// Rewrites the README's example workflow from src/workflow.js, so the README shows exactly what
// scriptwatch setup writes. test/docs-pins.test.js fails if the two differ.
const fs = require('fs');
const path = require('path');
const { WORKFLOW } = require('../src/workflow');
const V = require('../package.json').version;
const ROOT = path.join(__dirname, '..');
const MARK = '<!-- Generated from src/workflow.js: node scripts/readme-workflow.js. test/docs-pins.test.js fails if it differs. -->\n```yaml\n';
const wf = () => WORKFLOW('scriptwatch.lock.json', { browser: true, strict: true, compareAgents: true, pages: ['https://your-site.example/cart', 'https://your-site.example/checkout'] }, { ref: 'v' + V, pinned: false, version: V });
function block(readme) { const i = readme.indexOf(MARK); if (i < 0) return null; const a = i + MARK.length; return { a, b: readme.indexOf('```\n', a) }; }
if (require.main === module) {
  const f = path.join(ROOT, 'README.md'); const s = fs.readFileSync(f, 'utf8'); const k = block(s);
  if (!k) throw new Error('README has no generated workflow block');
  fs.writeFileSync(f, s.slice(0, k.a) + wf() + s.slice(k.b));
}
module.exports = { wf, block };
