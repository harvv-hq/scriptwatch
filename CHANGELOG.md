# Changelog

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
