'use strict';
// The registrable part of a host, from the Public Suffix List (the list browsers use to decide
// which hosts belong to one site). The private section lists platforms that rent subdomains
// (myshopify.com, square.site, notion.site, github.io...), so shop.square.site and
// skimmer.square.site are two websites, while www.gstatic.com and fonts.gstatic.com are one.
const fs = require('fs');
const path = require('path');
const { domainToASCII } = require('url');

let rules = null;
function load() {
  if (rules) return rules;
  rules = { exact: new Set(), wild: new Set(), except: new Set() };
  for (const raw of fs.readFileSync(path.join(__dirname, 'public-suffix-list.dat'), 'utf8').split('\n')) {
    const line = raw.trim();
    if (!line || line.startsWith('//')) continue;
    const kind = line.startsWith('!') ? 'except' : line.startsWith('*.') ? 'wild' : 'exact';
    const name = line.replace(/^!|^\*\./, '');
    const ascii = domainToASCII(name) || name;
    rules[kind].add(ascii.toLowerCase());
  }
  return rules;
}

// The public suffix of a host: the longest rule that matches, or its last label.
function publicSuffix(host) {
  const r = load();
  const labels = host.split('.');
  for (let i = 0; i < labels.length; i++) {
    const rest = labels.slice(i).join('.');
    if (r.except.has(rest)) return labels.slice(i + 1).join('.');
    if (r.exact.has(rest)) return rest;
    if (i > 0 && r.wild.has(rest)) return labels.slice(i - 1).join('.');
  }
  return labels[labels.length - 1];
}

// shop.example.co.uk -> example.co.uk; skimmer.square.site -> skimmer.square.site. A host that is
// itself a public suffix, an IP address or a bracketed IPv6 literal is its own site.
function registrable(host) {
  const h = String(host).toLowerCase().replace(/\.+$/, '');
  if (!h || /^[\d.]+$/.test(h) || h.includes(':') || h.includes(']')) return h;
  const sfx = publicSuffix(h);
  if (sfx === h) return h;
  const head = h.slice(0, h.length - sfx.length - 1).split('.');
  return head[head.length - 1] + '.' + sfx;
}

module.exports = { registrable, publicSuffix };
