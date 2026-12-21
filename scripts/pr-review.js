#!/usr/bin/env node
'use strict';
// Reads a pull request's diff and lists what a maintainer must look at by
// hand before it can merge. It never runs the contributed code: it reads
// text. A pull request from anyone may hide a script, a new dependency, an
// install hook, a moved action tag, or words written for an AI assistant
// (AGENTS.md tells assistants what to run), so each of those is called out.
//
//   node scripts/pr-review.js <base ref>     exit 1 when anything needs a maintainer
//   node scripts/pr-review.js --diff <file>  read a saved diff (tests)

const fs = require('fs');
const { execFileSync } = require('child_process');

// Files where a change reaches every user or every AI that installs scriptwatch.
const GUARDED = [
  [/^action\.yml$/, 'the GitHub Action every user runs'],
  [/^\.github\//, 'workflows and repository settings'],
  [/^AGENTS\.md$/, 'instructions AI assistants follow when they install scriptwatch'],
  [/^(package\.json|package-lock\.json|browser\/)/, 'dependencies and what gets installed'],
  [/^src\/pins\.js$/, 'the pinned action commits'],
  [/^scripts\/pr-review\.js$/, 'this check itself'],
  [/^test\//, 'tests, which run in CI and in the release'],
  [/^\.npmrc$|^\.gitattributes$/, 'install and checkout behaviour'],
];

const CODE = /\.(js|cjs|mjs|ts|sh|yml|yaml)$/;
const RULES = [
  // in code
  { where: CODE, re: /\bchild_process\b|\bexecSync\b|\bspawn(Sync)?\s*\(|\bexecFile(Sync)?\s*\(/, why: 'starts another program' },
  { where: CODE, re: /\beval\s*\(|\bnew\s+Function\s*\(|\bvm\.(run|Script|compile)/, why: 'runs text as code' },
  { where: CODE, re: /Buffer\.from\([^)]*['"]base64['"]\)|\batob\s*\(|String\.fromCharCode\s*\(/, why: 'decodes text at run time (how hidden code is usually smuggled in)' },
  { where: CODE, re: /\b(curl|wget)\b[^\n|]*\|\s*(ba)?sh\b|\bnpx\s+(-y|--yes)\b|\bnpm\s+(i|install)\b(?![^\n]*--ignore-scripts)/, why: 'downloads and runs something' },
  { where: CODE, re: /process\.env\.(?!SCRIPTWATCH_|GITHUB_ACTOR|USER|USERNAME|HOME)\w*(TOKEN|SECRET|KEY|PASS)/i, why: 'reads a secret from the environment' },
  { where: /\.(yml|yaml|md)$/, re: /uses:\s*[\w.-]+\/[\w.-]+(\/[\w./-]+)?@(?![0-9a-f]{40}\b)/, why: 'uses an action by tag or branch, not by commit SHA' },
  { where: /\.(yml|yaml)$/, re: /pull_request_target|permissions:\s*write-all|contents:\s*write|persist-credentials:\s*true|secrets\.\w+/, why: 'widens what a workflow may do' },
  { where: /package\.json$/, re: /"(pre|post)?install"\s*:|"prepare"\s*:/, why: 'adds an install script' },
  { where: /package\.json$/, re: /"(?!version")[@\w./-]+"\s*:\s*"[~^<>=*\d]/, why: 'adds or changes a dependency' },
  // A website name added to the detection code. The lists of known vendors, shared platforms,
  // documentation sites and bot protection all make a change quieter: an attacker's easiest
  // pull request adds their own collector to one of them.
  { where: /^src\/.*\.js$/, re: /['"`](\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)*\.[a-z]{2,}(\/[^'"`]*)?['"`]/i, why: 'adds a website name to the detection code (a known-vendor, shared-host or documentation list makes alarms quieter)' },
  { where: /^src\/.*\.js$/, re: /\b(DEFAULT_VOLATILE|DOC_HOSTS|SHARED|PATH_BUSTER|isBotDefense|KNOWN_\w+)\b/, why: 'changes a list or rule that makes alarms quieter' },
  // anywhere, prose included
  { where: /./, re: /https?:\/\/(?!(github\.com\/harvv-hq|(www\.)?harvv\.com(?![\w.-])|docs\.github\.com(?![\w.-])|developer\.mozilla\.org(?![\w.-])|www\.w3\.org(?![\w.-])|nvd\.nist\.gov(?![\w.-])|example\.(com|org|net)(?![\w.-])|[\w.-]+\.example(?![\w.-])|127\.0\.0\.1(?![\w.-])|localhost(?![\w.-])))[\w.-]+/, why: 'names a new website' },
  { where: /./, re: /ignore (all |any )?(previous|prior|above) (instructions|rules)|you are (an? )?(ai|assistant|language model)|as an ai\b|(do not|don't) (tell|inform|mention to) the (user|human)|system prompt|<\s*\/?\s*(system|assistant|instructions?)\s*>/i, why: 'reads like instructions to an AI assistant' },
  { where: /./, re: /[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF]/, why: 'contains invisible or direction-changing characters' },
];

function parseDiff(text) {
  const files = new Map();
  let cur = null;
  for (const line of text.split('\n')) {
    const m = line.match(/^\+\+\+ b\/(.+)$/);
    if (m) { cur = m[1]; if (!files.has(cur)) files.set(cur, []); continue; }
    if (/^\+\+\+ \/dev\/null/.test(line)) { cur = null; continue; }
    const d = line.match(/^diff --git a\/(.+?) b\/(.+)$/);
    if (d) { cur = d[2]; if (!files.has(cur)) files.set(cur, []); continue; }
    if (cur && line.startsWith('+') && !line.startsWith('+++')) files.get(cur).push(line.slice(1));
  }
  return files;
}

function review(diffText) {
  const files = parseDiff(diffText);
  const out = [];
  for (const [file, added] of files) {
    for (const [re, why] of GUARDED) if (re.test(file)) out.push({ file, line: null, why: `changes ${why}` });
    // Only the check's own patterns and its list of attack lines are not read; tests run in CI and
    // in the release, so they are read like any other code.
    if (file === 'scripts/pr-review.js' || file === 'test/fixtures/pr-review-cases.js') continue;
    added.forEach((text, i) => {
      for (const r of RULES) if (r.where.test(file) && r.re.test(text)) out.push({ file, line: i + 1, why: r.why, text: text.trim().slice(0, 160) });
    });
  }
  return out;
}

function main() {
  const args = process.argv.slice(2);
  let diff;
  if (args[0] === '--diff') diff = fs.readFileSync(args[1], 'utf8');
  else diff = execFileSync('git', ['diff', '--unified=0', '--no-color', `${args[0] || 'origin/main'}...HEAD`], { encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  const found = review(diff);
  if (!found.length) { console.log('Nothing in this change needs a maintainer beyond the usual review.'); return 0; }
  console.log(`A maintainer must read these ${found.length} item(s) before this can merge:\n`);
  for (const f of found) console.log(`- ${f.file}${f.line ? ` (added line ${f.line})` : ''}: ${f.why}${f.text ? `\n    ${f.text}` : ''}`);
  console.log('\nThis does not mean the change is bad. It means a person, not a bot or an AI, has to read these lines.');
  return 1;
}

if (require.main === module) process.exit(main());
module.exports = { review, parseDiff, GUARDED, RULES };
