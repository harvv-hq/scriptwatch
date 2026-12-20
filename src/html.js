'use strict';
// Find everything in a page's HTML that a browser would run as script, and
// everywhere the page sends people or data (forms, frames, refreshes).
//
// The page is parsed by parse5, which implements the HTML standard's parser:
// comments, the script "escaped" states, SVG and MathML content, CDATA,
// <template> (its content is not run) and <noscript> (read as text, as a
// browser with scripts on does). Two hand-written scanners before this one
// were beaten by browser edge cases; a real parser is the only safe answer.

const parse5 = require('parse5');

const MAX_HTML = 8 * 1024 * 1024;
const MAX_SRCDOC_DEPTH = 2;
const NS_HTML = 'http://www.w3.org/1999/xhtml';
const NS_SVG = 'http://www.w3.org/2000/svg';
const XLINK = 'http://www.w3.org/1999/xlink';

// The MIME types the HTML standard says are JavaScript, plus "module".
const JS_TYPES = new Set(['application/ecmascript', 'application/javascript', 'application/x-ecmascript', 'application/x-javascript',
  'text/ecmascript', 'text/javascript', 'text/javascript1.0', 'text/javascript1.1', 'text/javascript1.2', 'text/javascript1.3',
  'text/javascript1.4', 'text/javascript1.5', 'text/jscript', 'text/livescript', 'text/x-ecmascript', 'text/x-javascript', 'module']);
const SVG_JS_TYPES = new Set([...JS_TYPES, 'application/ecmascript', 'text/ecmascript']);

function scriptRuns(type, language, ns = NS_HTML) {
  if (type === undefined) {
    if (ns !== NS_HTML || language === undefined || language === '') return 'classic';
    return JS_TYPES.has(('text/' + language).toLowerCase()) ? 'classic' : null;
  }
  const t = type.trim().toLowerCase();
  if (t === '') return 'classic';
  if (ns === NS_HTML) {
    if (t === 'module') return 'module';
    if (t === 'importmap') return 'importmap';
  }
  return (ns === NS_HTML ? JS_TYPES : SVG_JS_TYPES).has(t) ? 'classic' : null;
}

// A URL as a browser reads it: tabs and newlines removed anywhere, leading
// and trailing control characters and spaces removed (java&Tab;script: runs).
function normalizeUrl(v) {
  return String(v).replace(/[\t\n\r]/g, '').replace(/^[\u0000-\u0020]+|[\u0000-\u0020]+$/g, '');
}
const isJsUrl = (v) => /^javascript:/i.test(normalizeUrl(v));

function decodeDataUrl(u) {
  const comma = u.indexOf(',');
  if (comma < 0) return '';
  const meta = u.slice(5, comma).toLowerCase();
  const data = u.slice(comma + 1);
  try {
    return meta.endsWith(';base64') ? Buffer.from(data, 'base64').toString('utf8') : decodeURIComponent(data);
  } catch (_) { return data; }
}

function attrMap(node) {
  const m = new Map();
  for (const a of node.attrs || []) {
    const name = (a.prefix ? a.prefix + ':' : '') + a.name.toLowerCase();
    if (!m.has(name)) m.set(name, a.value);
    if (a.namespace === XLINK && !m.has('xlink:' + a.name)) m.set('xlink:' + a.name, a.value);
  }
  return m;
}

function textOf(node) {
  let out = '';
  for (const c of node.childNodes || []) if (c.nodeName === '#text') out += c.value;
  return out;
}

const URL_ATTRS = ['href', 'src', 'action', 'formaction', 'data', 'xlink:href', 'values', 'to', 'from', 'by'];

/**
 * Returns {
 *   base: href of the first <base href>, or null,
 *   external: [{ src, kind, integrity }]     script files to download
 *   inline:   [{ text, kind }]               code written into the page
 *             kind: classic | module | importmap | handler | data | javascript-url (srcdoc: prefix inside a srcdoc frame)
 *   targets:  [{ url, kind }]                where the page sends data or people
 *             kind: form | frame | refresh | object
 * }
 */
function extractScripts(html, depth = 0) {
  const doc = parse5.parse(String(html).slice(0, MAX_HTML), { scriptingEnabled: true });
  const external = [];
  const inline = [];
  const targets = [];
  const metaCsp = [];
  let base = null;

  const stack = [doc];
  while (stack.length) {
    const node = stack.pop();
    const kids = node.childNodes || [];
    for (let i = kids.length - 1; i >= 0; i--) stack.push(kids[i]);
    // A <template>'s content lives in node.content and never runs: not pushed.
    if (!node.tagName) continue;
    const name = node.tagName.toLowerCase();
    const ns = node.namespaceURI;
    const attrs = attrMap(node);

    for (const [a, v] of attrs) {
      if (a.length > 2 && a.startsWith('on') && v.trim()) inline.push({ text: v, kind: 'handler' });
      else if (URL_ATTRS.includes(a) && (isJsUrl(v) || (a === 'values' && /(^|;)\s*javascript:/i.test(normalizeUrl(v))))) inline.push({ text: v, kind: 'javascript-url' });
    }

    if (ns === NS_HTML && name === 'base' && base === null && attrs.has('href')) base = attrs.get('href').trim();

    if (ns === NS_HTML && name === 'link') {
      const rel = (attrs.get('rel') || '').toLowerCase().split(/\s+/);
      const as = (attrs.get('as') || '').toLowerCase();
      const href = (attrs.get('href') || '').trim();
      if (href && (rel.includes('modulepreload') || (rel.includes('preload') && as === 'script'))) {
        external.push({ src: href, kind: 'preload', integrity: attrs.get('integrity') || null });
      }
    }

    if (ns === NS_HTML && name === 'form') targets.push({ url: (attrs.get('action') || '').trim(), kind: 'form' });
    if (ns === NS_HTML && (name === 'button' || name === 'input') && attrs.has('formaction')) targets.push({ url: attrs.get('formaction').trim(), kind: 'form' });
    if (ns === NS_HTML && (name === 'iframe' || name === 'frame') && attrs.has('src')) targets.push({ url: attrs.get('src').trim(), kind: 'frame' });
    if (ns === NS_HTML && (name === 'object' && attrs.has('data'))) targets.push({ url: attrs.get('data').trim(), kind: 'object' });
    if (ns === NS_HTML && (name === 'embed' && attrs.has('src'))) targets.push({ url: attrs.get('src').trim(), kind: 'object' });
    // A Content-Security-Policy in a <meta> tag limits where scripts load from
    // and send to; a loosened one is a change on a payment page (PCI 11.6.1).
    if (ns === NS_HTML && name === 'meta' && /^content-security-policy(-report-only)?$/.test((attrs.get('http-equiv') || '').trim().toLowerCase())) {
      metaCsp.push((attrs.get('content') || '').trim());
    }
    if (ns === NS_HTML && name === 'meta' && (attrs.get('http-equiv') || '').toLowerCase() === 'refresh') {
      const m = /url\s*=\s*['"]?([^'"]+)/i.exec(attrs.get('content') || '');
      if (m) targets.push({ url: m[1].trim(), kind: 'refresh' });
    }

    if (ns === NS_HTML && name === 'iframe' && attrs.has('srcdoc') && depth < MAX_SRCDOC_DEPTH) {
      const inner = extractScripts(attrs.get('srcdoc'), depth + 1);
      for (const e of inner.external) external.push({ ...e, kind: 'srcdoc:' + e.kind });
      for (const e of inner.inline) inline.push({ ...e, kind: 'srcdoc:' + e.kind });
      for (const e of inner.targets) targets.push(e);
    }

    if (name === 'script' && (ns === NS_HTML || ns === NS_SVG)) {
      const kind = scriptRuns(attrs.get('type'), attrs.get('language'), ns);
      if (!kind) continue;
      const src = ns === NS_HTML ? attrs.get('src') : (attrs.get('href') !== undefined ? attrs.get('href') : attrs.get('xlink:href'));
      if (src !== undefined && src.trim() && kind !== 'importmap') {
        const s = normalizeUrl(src);
        if (/^data:/i.test(s)) inline.push({ text: decodeDataUrl(s), kind: 'data' });
        else external.push({ src: s, kind, integrity: attrs.get('integrity') || null });
      } else {
        const body = textOf(node);
        if (body.trim()) inline.push({ text: body, kind });
      }
    }
  }
  return { base, external, inline, targets, metaCsp };
}

module.exports = { extractScripts, scriptRuns, normalizeUrl };
