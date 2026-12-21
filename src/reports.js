'use strict';
// Where browser reports are kept, and for how long.
//
// The receiver writes one file a day into a folder (reports-YYYY-MM-DD.ndjson),
// starts a new file when one passes the rotate size, deletes days older than
// the retention, and never lets the folder grow past its limit: the oldest
// days go first, and if today's file alone reaches the limit, new reports are
// counted and dropped, not written. Nothing here needs setting: the defaults
// suit a store with ordinary traffic. Each can be changed (see the README,
// "Advanced: the report receiver").
//
// Reading is a stream: a check reads only the days it was asked about, line by
// line, so a large folder never has to fit in memory.

const fs = require('fs');
const path = require('path');
const readline = require('readline');
const crypto = require('crypto');

const DEFAULTS = { retentionDays: 30, rotateMb: 50, maxMb: 500 };
const FILE_RE = /^reports-(\d{4}-\d{2}-\d{2})(?:\.(\d+))?\.ndjson$/;

function day(t = Date.now()) { return new Date(t).toISOString().slice(0, 10); }

function listFiles(dir) {
  let names = [];
  try { names = fs.readdirSync(dir); } catch (_) { return []; }
  return names.map(n => { const m = n.match(FILE_RE); if (!m) return null; let size = 0; try { size = fs.statSync(path.join(dir, n)).size; } catch (_) {} return { name: n, file: path.join(dir, n), day: m[1], part: Number(m[2] || 0), size }; })
    .filter(Boolean).sort((a, b) => a.day.localeCompare(b.day) || a.part - b.part);
}

/** The folder's size, oldest and newest day, and how close it is to its limit. */
function usage(dir, opts = {}) {
  const o = { ...DEFAULTS, ...opts };
  const files = listFiles(dir);
  const bytes = files.reduce((n, f) => n + f.size, 0);
  const maxBytes = o.maxMb * 1024 * 1024;
  return { dir, files: files.length, bytes, used_mb: +(bytes / 1048576).toFixed(2), max_mb: o.maxMb, used_pct: Math.round(100 * bytes / maxBytes), oldest_day: files.length ? files[0].day : null, newest_day: files.length ? files[files.length - 1].day : null, retention_days: o.retentionDays, rotate_mb: o.rotateMb };
}

class Store {
  constructor(dir, opts = {}) {
    this.dir = dir;
    this.o = { ...DEFAULTS, ...opts };
    this.dropped = 0;
    this.written = 0;
    this.rejected = 0;
    fs.mkdirSync(dir, { recursive: true });
    this.tidy();
  }

  // Delete days past the retention, then the oldest days while over the limit.
  tidy(now = Date.now(), need = 0) {
    const cut = day(now - this.o.retentionDays * 86400e3);
    let files = listFiles(this.dir);
    for (const f of files) if (f.day < cut) { try { fs.unlinkSync(f.file); } catch (_) {} }
    files = listFiles(this.dir);
    const max = this.o.maxMb * 1048576;
    let total = files.reduce((n, f) => n + f.size, 0);
    const today = day(now);
    for (const f of files) {
      if (total + need <= max) break;
      if (f.day === today) break; // today's file is never deleted; writing stops instead
      try { fs.unlinkSync(f.file); total -= f.size; } catch (_) {}
    }
    this.lastTidy = now;
  }

  current(now = Date.now()) {
    const d = day(now);
    const parts = listFiles(this.dir).filter(f => f.day === d);
    let last = parts[parts.length - 1];
    if (!last || last.size >= this.o.rotateMb * 1048576) {
      const n = last ? last.part + 1 : 0;
      last = { file: path.join(this.dir, `reports-${d}${n ? '.' + n : ''}.ndjson`), size: 0 };
    }
    return last;
  }

  /** Append rows; returns how many were written (0 when the folder is full). */
  append(rows, now = Date.now()) {
    if (!rows.length) return 0;
    if (!this.lastTidy || now - this.lastTidy > 3600e3 || day(now) !== day(this.lastTidy)) this.tidy(now);
    const text = rows.map(x => JSON.stringify(x)).join('\n') + '\n';
    const u = usage(this.dir, this.o);
    if (u.bytes + Buffer.byteLength(text) > this.o.maxMb * 1048576) {
      this.tidy(now, Buffer.byteLength(text));
      if (usage(this.dir, this.o).bytes + Buffer.byteLength(text) > this.o.maxMb * 1048576) { this.dropped += rows.length; return 0; }
    }
    fs.appendFileSync(this.current(now).file, text);
    this.written += rows.length;
    return rows.length;
  }

  health() { return { ok: true, ...usage(this.dir, this.o), written_since_start: this.written, dropped_since_start: this.dropped, rejected_since_start: this.rejected, full: this.dropped > 0 }; }
}

/**
 * Read rows from a folder (only the days at or after `sinceMs`) or a single
 * file, one line at a time, and hand each to `onRow`. Returns
 * { read, unreadable }: a line that is not a whole JSON row (a write cut off, a
 * damaged file) is counted, never skipped in silence, so a check can tell an
 * empty window from one it could not read.
 */
async function readRows(where, sinceMs, onRow) {
  let files;
  let st = null; try { st = fs.statSync(where); } catch (_) {}
  if (!st) throw new Error(`no reports at ${where}. Run scriptwatch reports serve, or pass --in <folder or file>`);
  if (st.isDirectory()) {
    const fromDay = sinceMs ? day(sinceMs) : '0000';
    files = listFiles(where).filter(f => f.day >= fromDay).map(f => f.file);
  } else files = [where];
  let n = 0, bad = 0;
  for (const f of files) {
    const rl = readline.createInterface({ input: fs.createReadStream(f, { encoding: 'utf8' }), crlfDelay: Infinity });
    for await (const line of rl) {
      if (!line) continue;
      let r; try { r = JSON.parse(line); } catch (_) { bad++; continue; }
      if (!r || typeof r !== 'object' || Array.isArray(r)) { bad++; continue; }
      if (sinceMs && r.time && Date.parse(r.time) < sinceMs) continue;
      n++; onRow(r);
    }
  }
  return { read: n, unreadable: bad };
}

/** Rows grouped by what they say, so a summary can be sent instead of every row. */
function summarise(rows) {
  const by = new Map();
  for (const r of rows) {
    const k = [r.page, r.blocked, r.directive, r.disposition].join('\u0000');
    const e = by.get(k) || { page: r.page, blocked: r.blocked, directive: r.directive, disposition: r.disposition, count: 0, first: r.time, last: r.time };
    e.count += r.count || 1;
    if (r.time && (!e.first || r.time < e.first)) e.first = r.time;
    if (r.time && (!e.last || r.time > e.last)) e.last = r.time;
    by.set(k, e);
  }
  return [...by.values()];
}

function newSecret() { return crypto.randomBytes(18).toString('base64url'); }

/** The address part browsers post to: kept in the folder so it survives a restart. */
function pathSecret(dir, given) {
  if (given) return given;
  const f = path.join(dir, '.path-secret');
  try { const v = fs.readFileSync(f, 'utf8').trim(); if (v) return v; } catch (_) {}
  const v = newSecret();
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(f, v + '\n', { mode: 0o600 });
  return v;
}

function safeEqual(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}

const REPORT_TYPES = /^(application\/csp-report|application\/reports\+json|application\/json)\b/i;

module.exports = { Store, usage, readRows, summarise, pathSecret, safeEqual, newSecret, REPORT_TYPES, DEFAULTS, listFiles };
