'use strict';
// What running on 28 public stores found (2026-12-20), kept as tests.
const test = require('node:test');
const assert = require('node:assert');
const http = require('http');
const fs = require('fs');
const path = require('path');
const { snapshot, compare, incomplete } = require('../src');

const st = { gone: null, busy: 0, big: 6 * 1024 * 1024 };
const server = () => new Promise(r => {
  const srv = http.createServer((req, res) => {
    const p = req.url.split('?')[0];
    if (p === '/checkout') { res.writeHead(200, { 'content-type': 'text/html' }); return res.end('<script src="/gone.js"></script><script src="/busy.js"></script><script src="/big.js"></script>'); }
    if (p === '/gone.js') { if (st.gone === null) { res.writeHead(404); return res.end('not found'); } res.writeHead(200); return res.end(st.gone); }
    if (p === '/busy.js') { if (st.busy-- > 0) { res.writeHead(429, { 'retry-after': '1' }); return res.end(); } res.writeHead(200); return res.end('busy()'); }
    if (p === '/big.js') { res.writeHead(200); return res.end('x'.repeat(st.big)); }
    res.writeHead(404); res.end();
  });
  srv.listen(0, '127.0.0.1', () => r({ srv, url: `http://127.0.0.1:${srv.address().port}/checkout` }));
});
const P = { allowPrivate: true };
const codes = (f) => f.map(x => x.level + ':' + x.code);

test('what the public-store benchmark found', async (t) => {
  const { srv, url } = await server();
  try {
    st.busy = 1;
    const lock = await snapshot([url], P);
    await t.test('a store that answers 429 once is asked again, and the run is complete', () => {
      assert.deepStrictEqual(incomplete(lock), []);
    });
    await t.test('a script over 5 MB is read', () => {
      assert.ok(lock.pages[url].scripts.find(s => s.src.endsWith('/big.js')).sha256);
    });
    await t.test('a linked file that answers 404 is recorded, not a failed check', () => {
      assert.strictEqual(lock.pages[url].scripts.find(s => s.src.endsWith('/gone.js')).missing, 404);
      assert.deepStrictEqual(compare(lock, lock), []);
    });
    await t.test('a dead link that starts serving code is HIGH, CRITICAL when it names a new website', async () => {
      st.gone = 'x()';
      assert.ok(codes(compare(lock, await snapshot([url], P))).includes('high:script_now_serves_code'));
      st.gone = 'fetch("https://evil.example/c")';
      assert.ok(codes(compare(lock, await snapshot([url], P))).includes('critical:script_now_serves_code'));
      st.gone = null;
    });
  } finally { srv.close(); }
});

// Noise on real stores, each with the attack it must not hide.
const st2 = {};
const reset2 = () => Object.assign(st2, { n: 0, nr3: false, flip: false, nr: false, tok: 'Ab12Cd34Ef56Gh78Ij90', sel: 'newsletter_email', evalFile: false, rot: false, ro: null, enf: "script-src 'self'" });
const server2 = () => new Promise(r => {
  const srv = http.createServer((req, res) => {
    const p = req.url.split('?')[0];
    if (p === '/checkout') {
      st2.n++;
      const h = { 'content-type': 'text/html', 'content-security-policy': st2.enf };
      // Sent on two responses in three: the first two reads agree, only a third sees it missing.
      if (!st2.flip || st2.n % 3) h['x-frame-options'] = 'DENY';
      if (st2.ro) h['content-security-policy-report-only'] = st2.ro;
      res.writeHead(200, h);
      const apm = (st2.nr && st2.n % 2 === 0) || (st2.nr3 && (st2.n === 3 || st2.n === 4)) ? '<script>window.NREUM={a:"js-agent.newrelic.com"};var u="https://js-agent.newrelic.com/x.js"</script>' : '';
      return res.end(`<script>var req="${st2.tok}";x.custom.transaction=1</script>${apm}<script src="/v/v1797790871326/app.js"></script><script src="/bot.js"></script><script src="/data.js"></script>`);
    }
    if (p.endsWith('/app.js')) { res.writeHead(200); return res.end('app()'); }
    if (p === '/bot.js') { res.writeHead(200); return res.end(st2.rot ? 'k' + Math.random().toString(36).slice(2) + '();' + 'q'.repeat(Math.floor(Math.random() * 9)) : 'bot()'); }
    if (p === '/data.js') { res.writeHead(200); return res.end((st2.evalFile ? 'eval(atob(' : 'cfg(') + `"${st2.tok}", "${st2.sel}"` + (st2.evalFile ? '))' : ')')); }
    res.writeHead(404); res.end();
  });
  srv.listen(0, '127.0.0.1', () => r({ srv, url: `http://127.0.0.1:${srv.address().port}/checkout` }));
});

test('noise on real stores is quiet, and the attack beside it is not', async (t) => {
  reset2();
  const { srv, url } = await server2();
  try {
    await t.test('a token in the page and in a file is a note; a selector is not', async () => {
      reset2();
      const lock = await snapshot([url], { ...P, learn: true, strict: true });
      st2.tok = 'Zz98Yy76Xx54Ww32Vv10';
      const f = compare(lock, await snapshot([url], { ...P, strict: true }));
      assert.ok(!f.some(x => x.level !== 'info'), codes(f).join(','));
      st2.sel = 'checkout_card_number';
      assert.ok(codes(compare(lock, await snapshot([url], P))).includes('high:script_changed'));
    });
    await t.test('a token change in a file that decodes and runs text stays HIGH', async () => {
      reset2(); st2.evalFile = true;
      const lock = await snapshot([url], P);
      st2.tok = 'Zz98Yy76Xx54Ww32Vv10';
      assert.ok(codes(compare(lock, await snapshot([url], P))).includes('high:script_changed'));
    });
    await t.test('a file rebuilt per visitor is learned when the lock is written', async () => {
      reset2(); st2.rot = true;
      const lock = await snapshot([url], { ...P, learn: true });
      assert.ok(lock.pages[url].scripts.find(s => s.src.endsWith('/bot.js')).changes_every_load);
      const f = compare(lock, await snapshot([url], P));
      assert.ok(codes(f).includes('info:volatile_script_changed') && !f.some(x => x.level !== 'info'), codes(f).join(','));
    });
    await t.test('a header sent on some responses only is not an alarm; removed for good it is', async () => {
      reset2(); st2.flip = true;
      const lock = await snapshot([url], P);
      for (let i = 0; i < 3; i++) { const f = compare(lock, await snapshot([url], P)); assert.ok(!f.some(x => x.level !== 'info'), codes(f).join(',')); }
      st2.enf = null;
      assert.ok(codes(compare(lock, await snapshot([url], P))).includes('high:csp_changed'));
    });
    await t.test('a Report-Only policy naming new websites is a note; the enforcing policy naming one is CRITICAL', async () => {
      reset2();
      const lock = await snapshot([url], P);
      st2.ro = "script-src 'self' https://evil.example";
      assert.ok(!compare(lock, await snapshot([url], P)).some(x => x.level !== 'info'));
      st2.ro = null; st2.enf = "script-src 'self' https://evil.example";
      assert.ok(codes(compare(lock, await snapshot([url], P))).includes('critical:csp_allows_new_host'));
    });
    await t.test('code injected into some responses only is known from the start', async () => {
      reset2(); st2.nr = true;
      const lock = await snapshot([url], P);
      assert.ok(lock.pages[url].inline_names_hosts.includes('js-agent.newrelic.com'));
      for (let i = 0; i < 2; i++) assert.ok(!compare(lock, await snapshot([url], { ...P, strict: true })).some(x => x.level !== 'info'));
    });
    await t.test('one download that answers 429 is asked again by itself', async () => {
      const { fetchText } = require('../src/fetch');
      const busy = http.createServer((req, res) => { if (busy.n++ < 1) { res.writeHead(429, { 'retry-after': '1' }); return res.end(); } res.writeHead(200); res.end('ok'); });
      busy.n = 0;
      await new Promise(rs => busy.listen(0, '127.0.0.1', rs));
      try { const r = await fetchText(`http://127.0.0.1:${busy.address().port}/x.js`, P); assert.strictEqual(r.ok, true); }
      finally { busy.close(); }
    });
    await t.test('code seen only in the third read of the lock is known when it shows up first in a check', async () => {
      reset2(); st2.nr3 = true;
      const lock = await snapshot([url], P);
      for (let i = 0; i < 2; i++) { const f = compare(lock, await snapshot([url], { ...P, strict: true })); assert.ok(!f.some(x => x.level !== 'info'), codes(f).join(',')); }
    });
    await t.test('property names are not websites; a real ending is', () => {
      const { hostsIn } = require('../src/hosts');
      assert.deepStrictEqual([...hostsIn('a="//custom.transaction";b="//n.gm.websocket";c="//collect.evil.shop"')], ['collect.evil.shop']);
    });
    await t.test('a build number in the path is not part of the name', () => {
      const { scriptKey } = require('../src');
      assert.strictEqual(scriptKey('https://s.example/v/v1797790871326/app.js'), scriptKey('https://s.example/v/v1797799999999/app.js'));
      assert.notStrictEqual(scriptKey('https://s.example/v1/app.js'), scriptKey('https://s.example/v2/app.js'));
    });
    await t.test('Google tag is a note when it changes and names nothing new; CRITICAL when it does', () => {
      const lock = { version: 3, pages: { [url]: { scripts: [{ key: 'https://www.googletagmanager.com/gtag/js?id=G-1', src: 'https://www.googletagmanager.com/gtag/js?id=G-1', host: 'www.googletagmanager.com', sha256: 'a', bytes: 1, names_hosts: [] }], inline: [], inline_names_hosts: [], targets: [], csp: {}, headers: {}, read_twice: true } } };
      const now = JSON.parse(JSON.stringify(lock));
      now.pages[url].scripts[0].sha256 = 'b';
      assert.deepStrictEqual(codes(compare(lock, now)), ['info:volatile_script_changed']);
      now.pages[url].scripts[0].names_hosts = ['collect.evil.shop'];
      assert.deepStrictEqual(codes(compare(lock, now)), ['critical:script_changed_names_new_host']);
      lock.no_default_volatile = true; now.pages[url].scripts[0].names_hosts = [];
      assert.deepStrictEqual(codes(compare(lock, now)), ['high:script_changed']);
    });
  } finally { srv.close(); }
});

test('bot protection from the store address is recognised; a look-alike elsewhere is not', () => {
  const { isBotDefense } = require('../src');
  assert.ok(isBotDefense('https://www.lacoste.com/jxQyZ2GMx/xNgejmi/0Ev/-CaGds8s/JEuczNY13ES98Gi7/FDseAg/F0psKktI/JG0', 'www.lacoste.com'));
  assert.ok(isBotDefense('https://www.nike.com/149e9513-01fa-4fb0-aad4-566afd725d1b/2d206a39-8ed7-437e-a3be-862e0f06eea3/p.js', 'www.nike.com'));
  assert.ok(!isBotDefense('https://evil.example/jxQyZ2GMx/xNgejmi/0Ev/-CaGds8s/JEuczNY13ES98Gi7', 'www.lacoste.com'), 'another site');
  assert.ok(!isBotDefense('https://www.lacoste.com/assets/js/app/checkout/main', 'www.lacoste.com'), 'an ordinary path');
  assert.ok(!isBotDefense('https://www.lacoste.com/static/js/main.4f9a1c2b.js', 'www.lacoste.com'));
  assert.ok(isBotDefense('https://www.lacoste.com/akam/13/59af23dc', 'www.lacoste.com'));
  assert.ok(!isBotDefense('https://evil.example/akam/13/59af23dc', 'www.lacoste.com'), 'akam on another site');
  assert.ok(!isBotDefense('https://www.nike.com/assets/checkout-payment-form-v2-bundle-final', 'www.nike.com'), 'a long readable name is not a sensor');
  const { scriptKey, isFirstPartyTagManager } = require('../src');
  assert.strictEqual(scriptKey('https://www.lacoste.com/akam/13/59af23dc'), scriptKey('https://www.lacoste.com/akam/13/1a2b3c4d'));
  assert.ok(isFirstPartyTagManager('https://www.nike.com/mtrx9k/?id=GTM-NTF2X45&l=x', 'www.nike.com'));
  assert.ok(!isFirstPartyTagManager('https://evil.example/x?id=GTM-NTF2X45', 'www.nike.com'));
});

test('a short hex id is a token; a file that differs on every request is not phone-only', async (t) => {
  const src = require('fs').readFileSync(require('path').join(__dirname, '..', 'src', 'index.js'), 'utf8');
  await t.test('short hex', () => {
    const { compare: _c } = require('../src');
    const shape = (x) => require('../src').shapeOf(x);
    assert.strictEqual(shape('{"u":"fa0d0bf","p":"home"}'), shape('{"u":"0c0e0cd0f","p":"home"}'));
    assert.notStrictEqual(shape('q("#newsletter")'), shape('q("#cardnumber")'));
    assert.ok(src.includes('shapeOf'));
  });
  await t.test('random per request, with --compare-agents', async () => {
    reset2(); st2.rot = true;
    const { srv, url } = await server2();
    try {
      const lock = await snapshot([url], { ...P, learn: true, compareAgents: true });
      assert.ok(!lock.pages[url].scripts.some(s => s.differs_by_agent), 'a per-request file was called phone-only at record time');
      const f = compare(lock, await snapshot([url], { ...P, compareAgents: true }));
      assert.ok(!codes(f).some(c => /script_differs_by_browser/.test(c)), codes(f).join(','));
    } finally { srv.close(); }
  });
});

test('a file served in two versions is a note; a version that names a new website is not', async () => {
  let n = 0, bad = false;
  const srv = http.createServer((req, res) => {
    if (req.url.startsWith('/checkout')) { res.writeHead(200, { 'content-type': 'text/html' }); return res.end('<script src="/lib.js"></script>'); }
    n++;
    res.writeHead(200);
    res.end(n % 2 === 0 ? 'lib("blue")' : bad ? 'lib(); new Image().src="https://collect.evil.shop/c"' : 'lib("green")');
  });
  await new Promise(r => srv.listen(0, '127.0.0.1', r));
  const url = `http://127.0.0.1:${srv.address().port}/checkout`;
  try {
    const { confirmChanges } = require('../src');
    let lock = null;
    for (let i = 0; i < 6; i++) { const l = await snapshot([url], P); if (l.pages[url].scripts[0].bytes === 11) { lock = l; break; } }
    assert.ok(lock, 'never recorded the blue version');
    let now = null, f = [];
    for (let i = 0; i < 6; i++) { now = await snapshot([url], P); f = compare(lock, now); if (f.some(x => x.code === 'script_changed')) break; }
    assert.ok(f.some(x => x.code === 'script_changed'), 'never saw the other version');
    const c = await confirmChanges(lock, now, f, P);
    assert.deepStrictEqual(codes(c).filter(x => !x.startsWith('info:') || x === 'info:script_served_in_versions'), ['info:script_served_in_versions']);
    bad = true;
    for (let i = 0; i < 6; i++) { now = await snapshot([url], P); f = compare(lock, now); if (f.some(x => x.level === 'critical')) break; }
    assert.ok(codes(await confirmChanges(lock, now, f, P)).includes('critical:script_changed_names_new_host'));
  } finally { srv.close(); }
});

test('a vendor phone build is a note; the store own code is HIGH', () => {
  const base = (src) => ({ version: 3, pages: { 'https://shop.example/checkout': { final_url: 'https://shop.example/checkout', scripts: [{ key: src, src, host: new URL(src).host, sha256: 'a', bytes: 1, names_hosts: [] }], inline: [], inline_names_hosts: [], targets: [], csp: {}, headers: {}, read_twice: true, compare_agents: true } } });
  for (const [src, want] of [['https://pay.google.com/gp/p/js/pay.js', 'info'], ['https://shop.example/app.js', 'high']]) {
    const lock = base(src), now = base(src);
    now.pages['https://shop.example/checkout'].scripts[0].differs_by_agent = { phone_sha256: 'b', phone_bytes: 2, phone_names_hosts: [] };
    assert.deepStrictEqual(codes(compare(lock, now)), [want + ':script_differs_by_browser'], src);
    now.pages['https://shop.example/checkout'].scripts[0].differs_by_agent.phone_names_hosts = ['collect.evil.shop'];
    assert.deepStrictEqual(codes(compare(lock, now)), ['critical:script_differs_by_browser'], src);
  }
});

test('page data in a long string is a note in strict mode; runtime files that change only their values are a note', () => {
  const u = 'https://shop.example/checkout';
  const mk = (inl, rt) => ({ version: 3, pages: { [u]: { final_url: u, scripts: [{ key: 'https://cdn.example/rt.js', src: 'https://cdn.example/rt.js', host: 'cdn.example', kind: 'runtime', sha256: rt, bytes: 9, shape: shapeOf('rt("Ab12Cd34Ef56Gh78Ij90")'), names_hosts: [] }], inline: [{ sha256: inl, shape: shapeOf('self.__next_f.push([1,"' + inl.repeat(300) + '"])') }], inline_names_hosts: [], targets: [], csp: {}, headers: {}, read_twice: true } } });
  const { shapeOf } = require('../src');
  const f = compare({ ...mk('a', 'x'), strict: true }, { ...mk('b', 'y'), strict: true });
  assert.ok(!f.some(x => x.level !== 'info'), codes(f).join(','));
  const g = mk('b', 'y'); g.pages[u].scripts[0].shape = shapeOf('rt("#cardnumber")');
  assert.ok(codes(compare({ ...mk('a', 'x'), strict: true }, { ...g, strict: true })).includes('high:runtime_script_changed'));
});

test('the benchmark report never counts an AI label as checked by a person', () => {
  const os = require('os');
  const { spawnSync } = require('child_process');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'swbench-'));
  fs.mkdirSync(path.join(dir, 'days'));
  const day = '2026-12-21';
  const f = (id) => ({ id, level: 'high', code: 'script_changed' });
  fs.writeFileSync(path.join(dir, 'days', day + '.json'), JSON.stringify({ day, results: [
    { step: 'check', mode: 'plain', store: 'https://a.example', platform: 'Shopify', code: 1, critical: 0, high: 3, ms: 1000, findings: [f('x1'), f('x2'), f('x3')] },
  ] }));
  const labels = path.join(dir, 'labels.json');
  {
    fs.writeFileSync(labels, JSON.stringify({
      [`${day}|https://a.example|x1`]: { label: 'false', by: 'a maintainer', why: 'checked' },
      [`${day}|https://a.example|x2`]: { label: 'false', by: 'harvv-agent (AI, from the evidence; not yet checked by a person)', why: 'x' },
      [`${day}|https://a.example|x3`]: { label: 'real', by: 'some AI', why: 'x' },
    }));
    const out = spawnSync(process.execPath, [path.join(__dirname, '..', 'bench', 'report.js'), dir, labels], { encoding: 'utf8' }).stdout;
    const row = out.split('\n').find(l => l.startsWith('| Plain'));
    const cells = row.split('|').map(c => c.trim());
    assert.strictEqual(cells[7], '3');
    assert.strictEqual(cells[8], '1 (1, 100%)', row);
    assert.strictEqual(cells[9], '2 (1, 50%)', row);
    assert.match(out, /not a sign the store was compromised/);
    assert.match(out, /not affiliated with this project and do not endorse it/);
  }
});
