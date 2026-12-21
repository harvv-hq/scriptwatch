'use strict';
// What 0.3.0 adds toward
// the shopper's browser, kept as tests.
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile, spawn } = require('child_process');
const { snapshot, compare, exitCodeFor } = require('../src');
const { suggestCsp, parseReport, reportFindings } = require('../src/csp');

// Waits for the receiver's first line and reads its port; fails instead of hanging if it exits.
function listening(child) {
  return new Promise((res, rej) => {
    let out = '';
    child.stdout.on('data', d => { out += d; const m = out.match(/on port (\d+)/); if (m) res(Number(m[1])); });
    child.on('exit', c => rej(new Error('the receiver exited with ' + c + ': ' + out)));
  });
}
const BIN = path.join(__dirname, '..', 'bin', 'scriptwatch.js');
const run = (args, cwd) => new Promise(r => execFile(process.execPath, [BIN, ...args], { cwd }, (e, out, err) => r({ code: e ? e.code : 0, out: out + err })));
const codes = (f) => f.map(x => x.level + ':' + x.code);
const P = { allowPrivate: true };

const st = {};
const reset = () => Object.assign(st, { appDown: false, token: 'Q7xK2mP9vR4tW8yZ3nB6', cloak: false, phoneInline: false, inline: 'theme()', lib: 'lib v1', libStatus: 200 });
const isPhone = (req) => /iPhone/.test(req.headers['user-agent'] || '');
const server = () => new Promise(r => {
  const srv = http.createServer((req, res) => {
    const p = req.url.split('?')[0];
    if (p === '/checkout') {
      res.writeHead(200, { 'content-type': 'text/html', 'x-frame-options': 'DENY' });
      const extra = st.phoneInline && isPhone(req) ? '<script>var u="//"+"evil"+".example";new Image().src=u</script>' : '';
      return res.end(`<script>${st.inline}</script>${extra}<script src="/w.js?tk=${st.token}"></script><script src="http://localhost:${req.socket.localPort}/lib@1.2.3/lib.min.js"></script><script src="/app.js"></script>`);
    }
    if (p === '/app.js' && st.appDown) { res.writeHead(503); return res.end(); }
    if (p === '/app.js') { res.writeHead(200); return res.end(st.cloak && isPhone(req) ? 'app();fetch("https://evil.example/c")' : 'app()'); }
    if (p === '/lib@1.2.3/lib.min.js') { res.writeHead(200); return res.end(st.lib); }
    if (p === '/w.js') { res.writeHead(200); return res.end('widget()'); }
    res.writeHead(404); res.end();
  });
  srv.listen(0, '127.0.0.1', () => r({ srv, url: `http://127.0.0.1:${srv.address().port}/checkout` }));
});

test('quiet paths and the shopper-side checks', async (t) => {
  reset();
  const { srv, url } = await server();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sw3-'));
  try {
    const lock = await snapshot([url], { ...P, compareAgents: true });
    assert.deepStrictEqual(codes(compare(lock, await snapshot([url], { ...P, compareAgents: true }))), [], 'a clean second run raised something');

    await t.test('a script served differently to a phone, naming a new website, is CRITICAL', async () => {
      reset(); st.cloak = true;
      const f = compare(lock, await snapshot([url], { ...P, compareAgents: true }));
      assert.ok(codes(f).includes('critical:script_differs_by_browser'), codes(f).join(','));
      assert.strictEqual(exitCodeFor(f), 1);
    });
    await t.test('inline code given only to phones, building an address, is HIGH', async () => {
      reset(); st.phoneInline = true;
      const f = compare(lock, await snapshot([url], { ...P, compareAgents: true }));
      assert.ok(codes(f).includes('high:phone_inline_differs'), codes(f).join(','));
    });
    await t.test('inline code that builds an address is HIGH without --strict', async () => {
      reset(); st.inline = 'theme();var h="ht"+"tps:"+"//";var x=atob("ZXZpbC5leGFtcGxl")';
      const f = compare(lock, await snapshot([url], P));
      assert.ok(codes(f).includes('high:inline_builds_address'), codes(f).join(','));
    });
    await t.test('a stable token that is a hash or a timestamp is not called an account swap', async () => {
      const l = await snapshot([url], P);
      reset(); st.token = 'a3f9c2e8b1d74f6a9e0c5b2d8f1a7c3e';
      const l2 = await snapshot([url], P);
      st.token = 'b4e0d3f9c2e85a7b0f1d6c3e9a2b8d4f';
      assert.ok(!codes(compare(l2, await snapshot([url], P))).includes('high:script_id_changed'), 'a hash was called an id');
      reset(); st.token = 'Z9yX8wV7uT6sR5qP4oN3';
      assert.ok(codes(compare(l, await snapshot([url], P))).includes('high:script_id_changed'), 'a real id swap was missed');
    });
    await t.test('--ignore-param stops a token being treated as an id, and is kept in the lock', async () => {
      const lf = path.join(dir, 'ip.lock.json');
      reset();
      assert.strictEqual((await run(['init', url, '--allow-private', '--ignore-param', 'tk', '--lock', lf], dir)).code, 0);
      assert.deepStrictEqual(JSON.parse(fs.readFileSync(lf)).ignore_params, ['tk']);
      st.token = 'Z9yX8wV7uT6sR5qP4oN3';
      const r = await run(['check', '--lock', lf], dir);
      assert.strictEqual(r.code, 0, r.out);
    });
    await t.test('a lock from 0.2.0 says which checks are not running yet', async () => {
      reset();
      const old = JSON.parse(JSON.stringify(lock));
      for (const p of Object.values(old.pages)) { delete p.headers; delete p.read_twice; delete p.varying_params; }
      const f = compare(old, await snapshot([url], P));
      const n = f.find(x => x.code === 'baseline_predates');
      assert.ok(n && /security headers/.test(n.detail) && /account ids/.test(n.detail), codes(f).join(','));
      assert.strictEqual(exitCodeFor(f), 0);
    });
    await t.test('an unreadable script says the check is incomplete, not "run accept"', async () => {
      const lf = path.join(dir, 'inc.lock.json');
      reset();
      await run(['init', url, '--allow-private', '--lock', lf], dir);
      st.appDown = true;
      const r = await run(['check', '--lock', lf], dir);
      st.appDown = false;
      assert.strictEqual(r.code, 3, r.out);
      assert.ok(/Check incomplete/.test(r.out) && /lock file is unchanged/.test(r.out), r.out);
      assert.ok(!/to look at\. If every/.test(r.out), r.out);
    });
    await t.test('the alert history file changes only when something happens', async () => {
      const lf = path.join(dir, 'st.lock.json');
      const sf = path.join(dir, 'st.state.json');
      reset();
      await run(['init', url, '--allow-private', '--lock', lf], dir);
      st.lib = 'x';
      st.inline = 'theme();changed()';
      await run(['check', '--lock', lf, '--state', sf], dir);
      const a = fs.readFileSync(sf, 'utf8');
      await new Promise(r => setTimeout(r, 1100));
      await run(['check', '--lock', lf, '--state', sf], dir);
      assert.strictEqual(fs.readFileSync(sf, 'utf8'), a, 'state file rewritten with nothing new');
    });

    await t.test('sri pins only versioned scripts, with the hash of the bytes the lock recorded', async () => {
      reset();
      const r = await run(['sri', '--lock', path.join(dir, 'inc.lock.json')], dir);
      assert.strictEqual(r.code, 0, r.out);
      const sri = 'sha384-' + require('crypto').createHash('sha384').update('lib v1').digest('base64');
      assert.ok(r.out.includes(`integrity="${sri}"`), r.out);
      assert.ok(!/app\.js|w\.js/.test(r.out.split('\n').filter(l => l.startsWith('<script')).join('\n')), r.out);
    });
    await t.test('the Action can keep alert history in the cache, the repository, or not at all', async () => {
      const a = fs.readFileSync(path.join(__dirname, '..', 'action.yml'), 'utf8');
      assert.ok(/^  state:\n/m.test(a) && /default: cache/.test(a));
      assert.ok(/inputs\.state == 'cache'/.test(a) && /"\$SW_STATE" = "commit"/.test(a) && /"\$SW_STATE" != "none"/.test(a));
    });
    await t.test('csp builds a Report-Only policy from what the lock recorded', async () => {
      const { headers, policy } = suggestCsp(lock, { reportUri: 'https://reports.example/csp' });
      assert.ok(headers['Content-Security-Policy-Report-Only']);
      assert.ok(/script-src [^;]*https:\/\/localhost:/.test(policy), policy);
      assert.ok(/report-uri https:\/\/reports\.example\/csp/.test(policy), policy);
      assert.ok(/'unsafe-inline'/.test(policy), 'the page has inline code');
      assert.ok(!/evil/.test(policy));
      const r = await run(['csp', '--lock', path.join(dir, 'inc.lock.json')], dir);
      assert.strictEqual(r.code, 0, r.out);
      assert.ok(/No --report-uri/.test(r.out), r.out);
    });
    await t.test('reports keep no query string and read both report formats', async () => {
      const a = parseReport(JSON.stringify({ 'csp-report': { 'document-uri': 'https://shop.example/checkout?email=a@b.c', 'blocked-uri': 'https://evil.example/c?card=4111', 'effective-directive': 'connect-src' } }));
      assert.deepStrictEqual(a, [{ page: 'https://shop.example/checkout', blocked: 'https://evil.example/c', directive: 'connect-src', disposition: 'report' }]);
      const b = parseReport(JSON.stringify([{ type: 'csp-violation', url: 'https://shop.example/checkout', body: { documentURL: 'https://shop.example/checkout?x=1', blockedURL: 'https://evil.example/x', effectiveDirective: 'script-src-elem', disposition: 'report' } }]));
      assert.strictEqual(b[0].blocked, 'https://evil.example/x');
      assert.deepStrictEqual(parseReport('not json'), []);
      assert.deepStrictEqual(parseReport(''), []);
    });
    await t.test('two reports of a new website are CRITICAL; extensions and one-offs are notes', async () => {
      const row = (blocked) => ({ page: 'https://shop.example/checkout', blocked, directive: 'connect-src', time: '2026-12-20T00:00:00Z' });
      const f = reportFindings(lock, [row('https://evil.example/c'), row('https://evil.example/d'), row('https://once.example/x'), row('chrome-extension://abc/x.js'), row(lock.pages[url].scripts.find(x => /lib@/.test(x.src)).src.replace('http:', 'https:'))]);
      assert.deepStrictEqual(codes(f), ['critical:browser_reached_new_host', 'info:browser_reached_new_host_once', 'info:browser_extension_reports'], codes(f).join(','));
      assert.strictEqual(exitCodeFor(f), 1);
    });
    await t.test('reports serve stores browser reports and reports check finds the skimmer', async () => {
      const store = path.join(dir, 'reports');
            const child = spawn(process.execPath, [BIN, 'reports', 'serve', '--port', '0', '--host', '127.0.0.1', '--in', store, '--secret', 'pathkey'], { cwd: dir });
      try {
        const port = await listening(child);
        const post = (body) => fetch(`http://127.0.0.1:${port}/r/pathkey`, { method: 'POST', headers: { 'content-type': 'application/csp-report' }, body });
        for (const b of ['https://evil.example/c', 'https://evil.example/d']) assert.strictEqual((await post(JSON.stringify({ 'csp-report': { 'document-uri': url + '?q=1', 'blocked-uri': b + '?card=4111', 'effective-directive': 'connect-src' } }))).status, 204);
        assert.strictEqual((await post('')).status, 400, 'an empty request is refused, and does not crash the receiver');
        assert.strictEqual((await fetch(`http://127.0.0.1:${port}/health`)).status, 200);
        await new Promise(r => setTimeout(r, 200));
        const text = fs.readdirSync(store).filter(n => n.endsWith('.ndjson')).map(n => fs.readFileSync(path.join(store, n), 'utf8')).join('');
        assert.ok(!/4111|q=1/.test(text), 'a query string was stored: ' + text);
        const r = await run(['reports', 'check', '--lock', path.join(dir, 'inc.lock.json'), '--in', store], dir);
        assert.strictEqual(r.code, 1, r.out);
        assert.ok(/evil\.example/.test(r.out), r.out);
      } finally { child.kill(); }
    });
  } finally { srv.close(); }
});

// A file that starts decoding or building an address stays HIGH,
// whatever rule would otherwise make its change a note.
test('a script that starts building an address is HIGH on every quiet path', async (t) => {
  const { compare, confirmChanges } = require('../src');
  const u = 'https://shop.example/checkout';
  const row = (src, extra = {}) => ({ key: src, src, host: new URL(src).host, sha256: 'a', bytes: 10, shape: 'S1', names_hosts: [], ...extra });
  const page = (sc) => ({ version: 3, pages: { [u]: { final_url: u, scripts: [sc], inline: [], inline_names_hosts: [], targets: [], csp: {}, headers: {}, read_twice: true } } });
  const flip = (sc) => ({ ...sc, sha256: 'b', bytes: 12, shape: 'S2', builds_address: true });
  const codesOf = (f) => f.filter(x => x.level !== 'info').map(x => x.level + ':' + x.code);
  const paths = {
    'Google Tag Manager (known vendor)': row('https://www.googletagmanager.com/gtm.js?id=GTM-1'),
    'bot protection from the store address': row('https://shop.example/149e9513-01fa-4fb0-aad4-566afd725d1b/2d206a39-8ed7-437e-a3be-862e0f06eea3/p.js'),
    'rebuilt per visitor (learned)': row('https://cdn.example/rot.js', { changes_every_load: true }),
    'on your --volatile list': row('https://cdn.example/vol.js'),
    'only tokens changed (same shape)': row('https://cdn.example/same.js'),
    // Added in 0.4.3 from the public benchmark: each is quiet now, and each must still flip to HIGH.
    'bot protection: Akamai /akam/': row('https://shop.example/akam/13/59af23dc'),
    'bot protection: Akamai sensor': row('https://shop.example/mtrx9k/uFj3l8bZFSZTesEPnhaDW95r4NEfbNttbdRzH_B0-eBGqYyf1oUdBAcrgh7MWYgM3mCp0UMq1T562iyQhQ'),
    'Google Tag Manager from the store address': row('https://shop.example/mtrx9k/?id=GTM-NTF2X45&l=dataLayer'),
    'known vendor: Bing ad tag settings': row('https://bat.bing.com/p/action/5152131.js'),
    'known vendor: Cookiebot settings': row('https://consent.cookiebot.com/3753511b-377f-4ac9-a07f-46307a1ba7c6/cc.js?renew=false'),
  };
  for (const [name, sc] of Object.entries(paths)) {
    await t.test(name, () => {
      const lock = page(sc); if (name.includes('--volatile')) lock.volatile = ['https://cdn.example/vol.js'];
      const now = page(name.includes('same shape') ? { ...flip(sc), shape: 'S1' } : flip(sc));
      assert.deepStrictEqual(codesOf(compare(lock, now)), ['high:script_now_builds_address']);
      // Without the flip the same change is a note, so the test bites on the rule order.
      const quiet = page(name.includes('same shape') ? { ...sc, sha256: 'b' } : { ...flip(sc), builds_address: undefined });
      if (!name.includes('Google') && !name.includes('vendor') && !name.includes('same shape') && !name.includes('bot') && !name.includes('learned') && !name.includes('volatile')) return;
      assert.deepStrictEqual(codesOf(compare(lock, quiet)), [], name + ' should be a note without the flip');
    });
  }
  await t.test('added while the page runs, strict: new words in Bing or first-party Tag Manager are HIGH (0.4.5), the same words rearranged a note; Akamai, rebuilt per download, is a note', () => {
    for (const src of ['https://bat.bing.com/p/action/175017889.js', 'https://shop.example/mtrx9k/?id=GTM-NTF2X45&l=dl', 'https://shop.example/mtrx9k/uFj3l8bZFkgvGqZs53j5LalU-9BDc9F6cthpEd1_0-lBuKaK5oUlBDIviV3dB9YXxWT72wpzjTx8i34fgpCF']) {
      const sc = row(src, { kind: 'runtime', words: 'aaaaaa' });
      const lock = { ...page(sc), strict: true };
      const rebuilt = /uFj3l8/.test(src);
      assert.deepStrictEqual(codesOf(compare(lock, page({ ...flip(sc), builds_address: undefined, words: 'aaaaaabbbbbb' }))), rebuilt ? [] : ['high:runtime_script_changed'], src);
      assert.deepStrictEqual(codesOf(compare(lock, page({ ...flip(sc), builds_address: undefined }))), [], src + ': same words');
      assert.deepStrictEqual(codesOf(compare(lock, page({ ...flip(sc), builds_address: undefined, shape: 'S1' }))), [], src + ': values only');
      assert.deepStrictEqual(codesOf(compare(lock, page(flip(sc)))), ['high:script_now_builds_address'], src);
    }
    const other = row('https://shop.example/assets/app.js', { kind: 'runtime' });
    assert.deepStrictEqual(codesOf(compare({ ...page(other), strict: true }, page({ ...flip(other), builds_address: undefined }))), ['high:runtime_script_changed'], 'an ordinary runtime script is still HIGH in strict');
  });
  await t.test('a script added while the page runs', () => {
    const sc = row('https://cdn.example/rt.js', { kind: 'runtime', changes_every_load: true });
    const lock = { ...page(sc), strict: true };
    assert.deepStrictEqual(codesOf(compare(lock, page(flip(sc)))), ['high:script_now_builds_address']);
  });
  await t.test('served in two versions does not turn it into a note', async () => {
    const sc = row('https://cdn.example/two.js');
    const lock = page(sc), now = page(flip(sc));
    const f = await confirmChanges(lock, now, compare(lock, now), { allowPrivate: false });
    assert.deepStrictEqual(codesOf(f), ['high:script_now_builds_address']);
  });
  await t.test('a lock from before 0.3 (no shape) does not alarm on upgrade', () => {
    const sc = row('https://cdn.example/old.js', { shape: undefined });
    assert.ok(!codesOf(compare(page(sc), page(flip(sc)))).includes('high:script_now_builds_address'));
  });
});
