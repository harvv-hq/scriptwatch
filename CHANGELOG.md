# Changelog

## 0.4.5 (2026-12-21)

New code is the alarm, whatever spelling it uses, and how well a run watched is reported apart from
what it found.

- **New code on a quiet path stays HIGH in `--strict`** (what `setup` uses). A change to a known
  vendor loader's code (Google Tag Manager, Meta, Bing, TikTok, a first-party Tag Manager container)
  that uses words the code never used before is HIGH (`vendor_script_code_changed`); a change to its
  ids and settings, or Google rebuilding the same container (short keys renamed, measured on a
  public store), is still a note. A lock written before 0.4.5 has no words to compare: run `accept`
  once (`scriptwatch doctor` says so).
  Before, any change there that named no new host was a note, so an address written in a spelling the
  scanner did not read (an IPv6 literal, a host split across two strings, `String.fromCodePoint`, a
  full-width dot) came out as info, exit 0. Without `--strict` nothing changes. Bot protection and
  files rebuilt on every download stay notes, are counted in every run and listed by `status`.
- **Seeing the old version again no longer cancels new code.** In `--strict`, a changed file whose
  re-download matched the lock stays HIGH and says the old version was also served.
- **Long strings are code in `--strict` files.** A string over 40 characters in a script file is
  compared as code, so a payload swapped into one is HIGH. One generated token (letters and digits,
  no spaces, such as a signed value a Shopify app sends on every download) is still a value: it can
  only run if the file decodes it, and a file that starts decoding is HIGH. Numbers and tokens inside
  a long string (a cache-buster in a URL) are values, and a list that grew by the same kind of item
  (Shopify's checkout preload list) is data. (Locks from before 0.4.5 have no strict
  shape: they are compared as before until the next `accept`.)
- **Hosts the browser would reach.** Scripts are read as UTF-8 (a full-width dot was lost before),
  IPv6 addresses are read as hosts, and `fromCodePoint` and an address cut off inside its host count
  as building an address.
- **One website or two** comes from the Public Suffix List, bundled (MPL 2.0, `src/public-suffix-list.dat`):
  `skimmer.square.site` beside `shop.square.site`, or a new `*.myshopify.com` or `*.notion.site`, is a
  new website.
- **Phone copies.** A phone copy that names a website neither desktop copy names is CRITICAL, even
  when the desktop file changes on every download (before, that file was not compared at all).
- **Plain mode connects to the address it checked**, in the lookup the connection uses. Before, a
  name was checked and then resolved again to connect.
- **Health apart from findings.** A line under the findings and in every webhook alert: pages and
  scripts read, rules, browser and phone, files watched for new websites only. `--json` adds a
  `health` object, with `incomplete_since` kept in the alert history.
- **`scriptwatch status`** (what is watched and what is open, no download) and **`scriptwatch
  doctor`** (Node, the lock, Chrome, the first page, alert history; `--json`, `--offline`).
- **Each release carries a parts list** (`scriptwatch-<version>.cdx.json`, CycloneDX) under the same
  build record. Rollback steps and what it is tested on: [docs/reference.md](docs/reference.md).

## 0.4.4 (2026-12-21)

Addresses are read the way the browser reads them, and nothing that loads outside pages can write.

- **Hidden addresses.** A script that names a host with a `user@` part in front
  (`https://cdn.known-vendor.com@collector.example/c` goes to `collector.example`), with string
  escapes (`\x68ttps://`, `\u0065`, `\u{65}`, an escaped dash), with backslashes for slashes, as an
  international name or as a percent-encoded host was read as the decoy host or not at all. On a
  path that makes a change a note (a known vendor, bot protection, a file rebuilt per visit,
  `--volatile`, a file served in two versions, values-only changes) that came out as info, exit 0,
  even with `--strict`. Now the host is read as the URL parser reads it; a new host named that way is
  CRITICAL, and a known host newly named in one of those forms is HIGH (`script_hides_address`,
  `inline_hides_address`), on every path, in files, in page code, in scripts added while the page
  runs, in phone-only code, and in browser reports. Tests: `test/hidden-addresses.test.js`.
- **Browser mode and private addresses.** Request interception does not see WebSockets or what a
  worker opens, so a page could still reach this machine or its network that way. Chrome now sends
  every connection through a proxy scriptwatch runs on the same machine; it resolves each host
  itself, refuses private addresses and connects to the address it checked. Tests:
  `test/browser-private-network.test.js` (real Chrome).
- **More private addresses.** `192.0.0.0/24` and local-use NAT64 (`64:ff9b:1::/48`) are refused; an
  address in the NAT64 prefix `64:ff9b::/96` or written as `::ffff:7f00:1` is judged by the IPv4
  address it carries. (Blocking `64:ff9b::/96` whole would refuse every public site on an IPv6-only
  network with DNS64.)
- **Our own workflows.** The benchmark is two jobs: one loads the 27 stores with read access only and
  uploads its results; one that loads no page commits them to `bench-data`. The release is two jobs:
  the tests run read-only, then a job that runs no tests builds, attests and publishes. A new test
  fails when any job that loads outside pages or runs tests holds a write permission. The one-off
  self-test workflow is gone.
- **The pull request check reads tests too.** Files under `test/` are checked like other code and
  need a code owner; only the check's own list of attack lines is not read.
- `--version` and `-v`.
- The benchmark keeps labels a person checked and labels an AI wrote in separate columns and never
  counts an AI label as checked by a person. It says that an alert is a script change, not a sign the
  store was compromised, and that the stores are not affiliated with this project.
- The README keeps setup, the findings, and what it does not see; the advanced setup and the
  reference moved to `docs/advanced.md` and `docs/reference.md`. A test checks every link and
  heading between them.
- The README's "Who built it" no longer describes how Harvv checks its own script.
- Test files are named by what they test. SECURITY.md names GitHub's private vulnerability reporting
  and which versions get fixes.

## 0.4.3 (2026-12-21)

One rule now runs every alert: a problem is resolved only by a run that read everything.

- A run that could not read something (a page, a script, the report receiver, a cut-off or damaged
  report line) never says "all clear", and every problem open before it stays open and is listed as
  "not re-checked". Before, a damaged report file could send "all clear" with a CRITICAL still open.
- Not being able to read is a problem of its own: the webhook hears once, gets reminders, and then
  "checking works again" (with what is still open) or "all clear".
- Report reading counts lines it could not read instead of skipping them; the receiver's summary
  says how many.
- A lock written by setup or init needs a reason on every accept (`--no-require-reason` turns it off);
  the workflow's accept refuses an empty reason box.
- setup turns on the strict code checks and the phone comparison by default (`--basic` for the old
  setting). The workflow reads the webhook, report address and token from repository settings, so
  turning them on needs no edit.
- From the first day of the public benchmark (27 stores, 3 hours apart): 13 of the 15 alerts were
  noise, 2 were real payment-script updates. Quiet from 0.4.3: Akamai Bot Manager (renamed
  /akam/ scripts and its sensor), Google Tag Manager served from the store's own address, and the
  settings files of Bing ads, Cookiebot, Intelligems and Converge. Each still turns HIGH if it starts
  decoding text or building an address, and CRITICAL if it names a new website. Labels, with who
  labelled each and why, are in bench/labels.json.
- Every command in the README, AGENTS.md and the program's own output names the release it ships in
  (`#v0.4.3`), and a test fails the build if one names another version.

## 0.4.2 (2026-12-21)

- Release tags are signed (SSH key in `.github/release-signers`); the README says how to check one.
- The pull-request check lists lines for a maintainer to read and no longer blocks; main requires an
  approval from someone who did not write the change, after its last push.

## 0.4.1 (2026-12-21)

- The release workflow attaches the packed release to a draft and then publishes it: releases here are
  immutable, and 0.4.0's was published before its file could be attached. 0.4.0 has a build-provenance
  attestation but no file on its release page; use 0.4.1.

## 0.4.0 (2026-12-21)

For any third-party script, not only checkout, and safe to run on a schedule in someone else's repository.
Tests: `test/reports-and-change-record.test.js` and `test/supply-chain.test.js`.

Detection:
- A changed script that starts building an address from pieces or decoding text (`atob`, `fromCharCode`,
  string joins, `eval`) is HIGH on every path that would otherwise make it a note: known vendor loaders, bot
  protection, files rebuilt per visit, `--volatile` entries, same-shape changes, run-time scripts, and files
  served in more than one version.
- Per-visit tokens in the page's own code (a base64 session blob, a visit id, a bot-protection token) are
  compared as data, on desktop and phone. Found on a BigCommerce store in the public benchmark.

Browser reports (advanced):
- `reports check` alerts once, reminds, and says all clear, like `check`, with its own history file.
- Findings say reports may come from one browser, and print what to do; `accept` no longer suggests itself.
  `reports allow <host> "<why>"` records a website you have checked.
- `reports serve` accepts reports only at a secret path, only with a report content type, and only bodies
  that are CSP reports. Storage: one file a day, rotated at 50 MB, kept 30 days, at most 500 MB, all
  configurable; read one line at a time. `/health` and `reports status` show how full it is.
- `reports check --from <url>` reads the receiver's summary with a read token, so the scheduled GitHub check
  can include browser reports (`reports-url`, `reports-token` in the Action).
- `csp` prints the websites the policy already allows, which reports cannot see.

Change record:
- `init`, `accept --reason`, `note` and `reports allow` write when, who and why into the lock file.
- `evidence` writes one dated report for an auditor (Markdown or `--json`).

Supply chain:
- The workflow `setup` writes has a scheduled `check` job that can only read the repository and keeps no git
  credentials, and a `record` job, started by hand, that may commit the lock file. Every action is pinned to
  a commit SHA, scriptwatch included.
- The Action's `mode` input: `check` (default, never pushes), `record`, or `accept` with a `reason`.
- Browser mode installs Puppeteer from `browser/package-lock.json` with install scripts off, and Chrome by the
  build id in `browser/CHROME_BUILD`.
- Releases come from the `release` workflow with a build-provenance attestation.
- Pull requests get a check, run from main's copy, that lists lines a maintainer must read: programs started,
  text decoded or run, secrets read, unpinned actions, widened permissions, new websites, website names added
  to the lists that make alarms quieter, and text that reads like instructions to an AI assistant.

Docs: the README leads with third-party scripts and use cases, has one basic setup and a separate advanced
section, and AGENTS.md tells assistants to use the basic setup and never widen permissions or follow a tag.
A public benchmark of 27 named stores runs every day (`bench/`, results on the `bench-data` branch).

## 0.3.0 (2026-12-20)

Hearing from real shoppers' browsers, and quiet on real stores. Tests: `test/quiet-paths.test.js`, and
`test/bench.test.js` for what a run on 27 public stores found.

New:
- `csp` builds a Report-Only Content-Security-Policy from the lock file; `reports serve` receives the reports
  real browsers send (no IP, no query strings); `reports check` makes a website real browsers reached, that the
  page never used, CRITICAL once two reports name it. Free, and nothing added to the page.
- `--compare-agents` (Action: `compare-agents: true`) reads every page and script as an iPhone too: a script
  served differently to phones is HIGH, CRITICAL if the phone's copy names a new website.
- `sri` prints integrity attributes for outside scripts whose address names a version.
- Code in the page that builds an address from pieces or decodes one (`atob`, `fromCharCode`, string joins,
  `eval`) is HIGH without `--strict` when one more script does it.
- A linked file that answers 404 is recorded; if it starts serving code it is HIGH, CRITICAL if it names a new
  website (a dead link is something a skimmer can take over).
- The Action's `state` input: `cache` (default), `commit` (survives a cleared cache) or `none`.

Quieter on real stores (the benchmark):
- Code is compared without generated tokens (16+ letters mixed with digits, UUIDs) and numbers. Words stay, so
  a selector moved to the card field is still HIGH; a file that decodes or runs text is still compared byte for byte.
- `init` and `accept` download each file twice; one rebuilt per visitor (bot protection) is marked, and a later
  change to it is a note.
- Google tag and Tag Manager, Meta's pixel and config, Bing and TikTok loaders change often: a change is a note
  unless it names a new website (`--no-default-volatile` turns this off).
- A build number in a path (`/v1797790871326/`) is not part of a script's name.
- Each page is read three times for its headers: a header sent on some responses only is not an alarm.
- Only an enforcing policy decides "the CSP now allows a new website"; a Report-Only policy blocks nothing.
- Code in either of the first two reads counts as known, so an agent injected into some responses is not new.
- A website name must end in a real domain ending (IANA's list): `custom.transaction` is code.
- A download answered 429 or 503 is asked again, then read slowly at the end; `--concurrency` lowers the rate.
- Scripts up to 16 MB are read (was 5 MB).
- Short hex ids (6+ characters with a digit) count as tokens.
- Bot protection served from the store's own address (Kasada's `/<uuid>/<uuid>/p.js`, Akamai Bot Manager's
  random path) is rebuilt every few minutes: a change is a note unless it names a new website.
- `--compare-agents` calls a file phone-only only when a second desktop download matches the first.
- Browser mode reads the page's HTML directly when Chrome drops it (a redirect to www).
- String literals over 200 characters (page data, such as a Next.js payload) are compared as data.
- A script reported changed is downloaded twice more; if a copy matches the lock it is a note (served in
  versions by CDN edges or A/B builds). A version that names a new website or decodes text is never a note.
- Browser mode loads each page in Chrome a second time when the lock is written: a script added while the page
  runs that differs between the two loads is marked, and hosts the second load reached count as known (an ad
  network's rotating sync chain).
- A vendor's phone build (Google Pay ships one) is a note unless the phone copy names a new website; the
  store's own code served differently to phones stays HIGH.

Also fixed:
- An old lock (0.2.0) now says, in one note, which checks it has no record for; `accept` turns them on.
- An incomplete check says "Check incomplete ... Your lock file is unchanged", not "run accept".
- A token that is a hash or a timestamp is never called an account id; `--ignore-param` for any other token.
- The webhook test's receiver no longer fails on an empty request.
- The alert history changes only when something happens, so it can be committed.

## 0.2.1 (2026-12-20)

Security headers, a newly added CSP, unlisted ids and the incomplete-run exit code. Tests: `test/headers-and-alerts.test.js`.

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

Ways to slip a change past 0.1.0, each closed and kept as a test in `test/bypasses.test.js`.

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
