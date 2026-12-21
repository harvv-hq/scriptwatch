'use strict';
// Every action a workflow written by scriptwatch uses, pinned to a full commit
// SHA with its version in a comment. A tag can be moved to other code by
// whoever controls it (76 of 77 trivy-action tags were, in March 2026); a SHA
// cannot. test/supply-chain.test.js holds every `uses:` in this repository to
// this rule.
const PINS = {
  'actions/checkout': { sha: '3d3c42e5aac5ba805825da76410c181273ba90b1', version: 'v7.0.1' },
  'actions/setup-node': { sha: '8fccf151e3ba8038c300f83b40c8fd1e94f9c5ce', version: 'v7.2.0' },
  'actions/cache': { sha: '55cc8345863c7cc4c66a329aec7e433d2d1c52a9', version: 'v6.1.0' },
  'actions/attest-build-provenance': { sha: '4d101475d8b20a2381f78447822ac1eab6504dd8', version: 'v4.2.2' },
};

const uses = (name, sub = '') => `${name}${sub}@${PINS[name].sha} # ${PINS[name].version}`;

// scriptwatch's own release commit, read from GitHub when setup runs (a
// release cannot name its own commit). Falls back to the exact version tag.
async function selfPin(version) {
  try {
    const r = await fetch(`https://api.github.com/repos/harvv-hq/scriptwatch/git/ref/tags/v${version}`, { headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'scriptwatch' }, signal: AbortSignal.timeout(10000) });
    if (!r.ok) throw new Error(String(r.status));
    let o = (await r.json()).object;
    if (o.type === 'tag') {
      const t = await fetch(o.url, { headers: { Accept: 'application/vnd.github+json', 'User-Agent': 'scriptwatch' }, signal: AbortSignal.timeout(10000) });
      o = (await t.json()).object;
    }
    if (!/^[0-9a-f]{40}$/.test(o.sha)) throw new Error('no sha');
    return { ref: o.sha, pinned: true, version };
  } catch (_) {
    return { ref: `v${version}`, pinned: false, version };
  }
}

module.exports = { PINS, uses, selfPin };
