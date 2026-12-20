# Changelog

## 0.2.1 (2026-12-20)

What the second round of outside reviews found in 0.2.0. Each is a test in `test/review2.test.js`.

- `setup --browser` and `--strict` now write `browser: true` and `strict: true` into the workflow, and the
  Action turns browser mode on when the lock file was recorded with `--browser`. Before, the generated
  workflow went red with "needs Puppeteer".
- A Content-Security-Policy that appears on a page that had none, and allows a website the page never used,
  is HIGH (it was a note). Edited policies that add a website stay CRITICAL.
- `Strict-Transport-Security`, `Permissions-Policy`, `X-Frame-Options`, `X-Content-Type-Options`,
  `Referrer-Policy` and the `Cross-Origin-*` policies are recorded; removed or changed is HIGH.
- Each page is read twice. A random-looking query value that stays put is an id: a swap under any name
  (`?wid=`) is HIGH. One that changes between reads is a session id and is ignored.
- Exit 3 means "could not check" in `check` too: an unreadable page or script with no real change. The
  Action's `result` is `incomplete`, not `findings`.
- Webhook alerts: once when a problem is new, a reminder every 24 hours (`--remind-hours`), and "all clear"
  once when it is resolved. Each problem has an id and a first-seen time. History in `*.state.json`; the
  Action keeps it in GitHub's cache.
- "Names" findings say a website named in code is not proof data goes there. Hosts such as `docs.*` and
  `developer.*` count as documentation (HIGH, not CRITICAL).
- Lock files from 0.1 load again; the first check notes that CSP and headers are not recorded yet.
- `inventory` lists the code written into each page; one reason per page with `note "<url>#inline"`.
- The Action changes the Chrome sandbox setting only on GitHub's own runners, and warns on self-hosted ones.
- `--volatile` now also applies to scripts added while the page runs, so a vendor config file (Meta's
  `signals/config`) can be a note in `--strict` mode.
- Examples use `actions/checkout@v7`.

## 0.2.0 (2026-12-20)

Fixes for everything four outside reviews found in 0.1.0. Each is a test in `test/review.test.js`.

**Detection**
- The page's Content-Security-Policy and Report-Only headers and CSP `<meta>` tags are read. A policy that newly
  allows a website the page never used is CRITICAL; loosened, changed or removed is HIGH.
- A script that loses its `integrity` attribute is HIGH.
- Cloud storage and static hosting anyone can rent count every bucket or site as its own website:
  `*.storage.googleapis.com`, `storage.googleapis.com/<bucket>`, `*.web.core.windows.net` and about 40 more.
  Before, `evil.storage.googleapis.com` counted as Google.
- Account and container ids in script addresses (`sdkid`, `pixel_id`, `id`, `key` and the like) stay part of
  the script's name even when they look random, so a swapped pixel id is a new script.
- A package on a public CDN named in code is judged by package, as script addresses already were.
- `--strict` (saved in the lock file): a run-time script that changes, and code in the page that changes, are
  HIGH instead of notes. For payment pages.
- A changed script that names only a documentation website (`developer.mozilla.org`) is HIGH, not CRITICAL.
- `check --volatile` now applies on that run, not only when saved in the lock file.

**Safety of the baseline**
- `init`, `setup` and `accept` refuse to write a lock file while any page or script could not be read
  (exit 3); `--allow-incomplete` overrides.
- `show` exits 3 when a page could not be read. Exit 4 when findings could not be sent to the webhook.

**Setup and paperwork**
- `setup <urls>`: init plus a GitHub workflow.
- `note` and `inventory` (`--require-reasons`): a written reason for every script, for PCI DSS 6.4.3.
- The Action takes `pages` (the first run records the scripts and commits the lock file), `browser` (installs
  Chrome), `strict` and `volatile`, writes a run summary, and sets the output `result`.
- AGENTS.md: steps for AI coding assistants.
- `npm test` works on Node 22 and 24. CI on Node 20, 22 and 24, plus Chrome.

**Lock file** version 3. Run `init` again after upgrading.

## 0.1.0 (2026-12-20)

First release.
