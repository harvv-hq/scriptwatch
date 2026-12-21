# scriptwatch

**scriptwatch tells you when a script on your site changes, and it adds nothing to the page.** Every third-party tag you load (a tag manager, chat, reviews, A/B testing, analytics, a payment widget) runs with full access to your page. If one is changed without your say, by the vendor, by someone who took over the vendor's account, or by an attacker, scriptwatch fails a GitHub Actions run and tells you what changed. Free and open source (MIT), from [Harvv](https://harvv.com/?utm_source=github&utm_medium=scriptwatch&utm_campaign=readme_top). No account, no API key, nothing sent to us.

**Set it up in two minutes:** [no code](#set-it-up-with-no-code) · [with an AI assistant](#set-it-up-with-an-ai-assistant) · [from a terminal](#set-it-up-from-a-terminal) · [advanced](#advanced-setup)

```bash
npx github:harvv-hq/scriptwatch#v0.4.3 init https://your-site.example/checkout https://your-site.example/cart
# https://your-site.example/checkout: 14 script files, 6 scripts in the page
# Wrote scriptwatch.lock.json. Commit it, then run scriptwatch check on a schedule.

npx github:harvv-hq/scriptwatch#v0.4.3 check
# https://your-site.example/checkout
#   CRITICAL https://cdn.reviews.example/widget.js changed and now names collect.evil.example
```

Example output; the hosts are made up. One dependency, [parse5](https://github.com/inikulin/parse5), the HTML parser that follows the standard. Node 20 or newer.

## What people use it for

| Use | Pages to watch | Why |
|---|---|---|
| **Third-party tags on any site** | Home page and your busiest templates | A tag you trust is changed, or starts loading something new. In November 2026 code added to Optimizely-hosted scripts reached 178 organizations' sites this way ([BankInfoSecurity](https://www.bankinfosecurity.com/optimizely-flaw-exposes-178-organizations-to-web-skimmers-a-33422)). |
| **Checkout and payments** | Cart, checkout, payment, order confirmation | Card skimming (Magecart, formjacking): a changed script that sends card details to a new website. Supports evidence for PCI DSS 4.0 6.4.3 and 11.6.1. |
| **Sign-in and account pages** | Login, sign-up, password reset, account | A script that reads what people type into the password or email field. |
| **Lead and contact forms** | Quote, contact, booking, application forms | Names, phone numbers and messages are as easy to copy as card numbers. |
| **Agencies and freelancers** | Each client's key pages, one lock file each | Hear about a changed script before the client does. |
| **Change control for an audit** | Any of the above | Every accepted change is kept with when, who and why, and `scriptwatch evidence` prints the report ([change record](#change-record-and-evidence)). |

## Set it up with no code

You need a GitHub account (free). Nothing to install.

1. On GitHub, click **New repository**, name it `site-watch`, choose **Private**, and click **Create**.
2. Click **creating a new file**, and name it `.github/workflows/scriptwatch.yml`.
3. Paste this, put your own pages under `pages:`, and click **Commit changes**:

<!-- Generated from src/workflow.js: node scripts/readme-workflow.js. test/docs-pins.test.js fails if it differs. -->
```yaml
# Written by scriptwatch setup: tells you when a script on these pages changes.
# Docs: https://github.com/harvv-hq/scriptwatch   What a finding means: https://harvv.com/magecart?utm_source=github&utm_medium=scriptwatch&utm_campaign=workflow
# GitHub starts scheduled jobs late (often hours apart); a failed run emails you.
# scriptwatch is pinned to the release tag v0.4.3, which cannot be moved; scriptwatch setup writes its commit SHA instead. Never change one to @v0 or @main,
# and do not give the 'check' job more permissions: it runs on a schedule, with no one watching.
name: scriptwatch
on:
  schedule:
    - cron: '17 */6 * * *'
  workflow_dispatch:
    inputs:
      action:
        description: "check (default), record (first run), or accept (today's scripts are fine)"
        type: choice
        options: [check, record, accept]
        default: check
      reason:
        description: 'For accept (needed): what changed and who approved it'
        default: ''
permissions: {}
jobs:
  record:
    if: github.event_name == 'workflow_dispatch' && inputs.action != 'check'
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: harvv-hq/scriptwatch@v0.4.3
        with:
          mode: ${{ inputs.action }}
          reason: ${{ inputs.reason }}
          pages: |
            https://your-site.example/cart
            https://your-site.example/checkout
          lock: scriptwatch.lock.json
          browser: true
          strict: true
          compare-agents: true
  check:
    needs: record
    if: always() && (needs.record.result == 'success' || needs.record.result == 'skipped')
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          ref: ${{ github.ref_name }}
          persist-credentials: false
      - uses: harvv-hq/scriptwatch@v0.4.3
        with:
          lock: scriptwatch.lock.json
          browser: true
          strict: true
          compare-agents: true
          # Each of these is off while it is empty. Set them in Settings > Secrets and variables > Actions.
          webhook: ${{ secrets.SCRIPTWATCH_WEBHOOK }}                # Slack, Discord or Teams
          reports-url: ${{ vars.SCRIPTWATCH_REPORTS_URL }}           # your reports serve receiver's /summary address
          reports-token: ${{ secrets.SCRIPTWATCH_READ_TOKEN }}
```

4. Open the **Actions** tab, pick **scriptwatch**, click **Run workflow**, choose **record**, and run it. That records every script on those pages as `scriptwatch.lock.json`.

From then on GitHub checks about every 6 hours and **emails you when a run fails**: a script or security header changed, or a page could not be checked (the run summary says which, and links to [what each finding means](https://harvv.com/magecart?utm_source=github&utm_medium=scriptwatch&utm_campaign=readme_nocode)).

When a change is one you expected (you added an app, a vendor shipped an update): **Run workflow**, choose **accept**, and write what changed and who approved it. That is kept in the lock file as your change record.

The scheduled job can only read your repository; only the job you start by hand may save the lock file. Every `uses:` line is pinned to one exact version, so nobody can change the code your workflow runs. Leave both as they are.

## Set it up with an AI assistant

Paste this into Claude Code, Codex, Cursor, Copilot or ChatGPT with a terminal:

```text
Set up scriptwatch (https://github.com/harvv-hq/scriptwatch) to tell me when a script on my site changes.
Read its AGENTS.md first and follow it. The pages to watch are:
https://your-site.example/
https://your-site.example/checkout
```

[AGENTS.md](AGENTS.md) gives the assistant the exact steps and the basic setup, and what it must never do: accept a CRITICAL change for you, widen the workflow's permissions, switch a pinned version to a tag, or turn a check off to make a run green.

## Set it up from a terminal

```bash
cd your-site-repo
npx github:harvv-hq/scriptwatch#v0.4.3 setup https://your-site.example/ https://your-site.example/checkout
git add scriptwatch.lock.json .github/workflows/scriptwatch.yml && git commit -m "Watch site scripts" && git push
```

`setup` records the scripts, writes the workflow above with every action pinned to a commit SHA, and prints the optional next steps. It refuses to write a lock file if any page or script could not be read (exit 3), so a broken baseline never becomes your normal.

That is the whole basic setup. Everything below is optional.

## What it tells you

| Level | What happened | What to do |
|---|---|---|
| CRITICAL | A script changed and now names a host it never named (a website named in code; scriptwatch cannot see whether data goes there); an existing Content-Security-Policy now allows a website the page never used (current kits add their host to the policy instead of removing it); a new script from a host the page never used (even one the checker could not download); code in the page names a new host; a form now posts to a new host; the page's `<base href>` changed; a script now redirects to a new host | Look now. This is what a skimmer looks like. |
| HIGH | A script's bytes changed; a new script from a host the page already uses (a second tag manager container counts); a new import map, `data:` script or `srcdoc` frame; a frame, embedded object or meta refresh now points at a new host; a page or script could not be read, or the page answered with a bot check; more scripts than scriptwatch keeps; the CSP header or a CSP `<meta>` tag was loosened, changed or removed, or a policy appeared that allows a website the page never used; another security header was removed or changed; a random-looking id in a script address changed though it stayed put when the page was read twice; a script lost its `integrity` attribute; a linked file that answered 404 now serves code (CRITICAL if it names a new website); a script is served differently to a phone; more code in the page builds an address from pieces; a changed script names only a documentation website (`developer.mozilla.org`); with `--strict`, code in the page or a run-time script changed | Look today. Most are an update by the vendor; confirm it. |
| info | A script was removed; a linked file now answers 404; only tokens and numbers in a script changed; a script rebuilt per visitor changed; code written into the page changed but names no new host (tokens, prices, tests); a script you marked `--volatile`, or a known vendor loader, changed but names no new host; a file served in more than one version; an integrity attribute no longer matches | Nothing unless it surprises you. |

A finding stays until you accept the change (Actions > scriptwatch > Run workflow > `accept`, or `scriptwatch accept --reason "..."` in a terminal). A CRITICAL one can only be accepted from a terminal, with `--yes`. The run stays red until then. Findings from browser reports are not cleared by accept: the output says what to do.

**Alerts.** With `--webhook`, Slack, Discord or Teams hears about a problem **once** when it is new, a **reminder** every 24 hours while it stays open (`--remind-hours`), and **all clear** once when everything checks out again. Each problem has an id and the time it was first seen. The history is kept in `*.state.json` next to the lock file, apart from the lock, which changes only when you accept. In the Action, `state: cache` (default) keeps it in GitHub's cache: if GitHub clears that, an open problem is announced once more. `state: commit` commits it next to the lock, only when it changes, so it survives anything. When a check is incomplete the output says so in those words, and that the lock file was not changed.

**Exit codes:** **0** nothing to look at · **1** something HIGH or CRITICAL changed · **2** usage or file error · **3** could not check: a page or script could not be read and nothing else changed (also: `init`, `accept` or `show` did not finish) · **4** the webhook could not be told. A red build always means look; exit 3 says it is the check, not your page, that needs attention.

## What we measured

Real pages load more outside scripts than anyone can watch by hand, and a new one is rare enough to be worth a look. In a sample of 2.3 million page loads on sites Harvv measures (20 November to 19 December 2026, counted by the Harvv pixel in shoppers' browsers):

- The middle site loaded scripts from **15 outside websites** (the middle half: 11 to 22; the most: 52).
- In the last two weeks, **67% of sites** saw at least one script website that had not appeared in the 16 days before. Most were one-offs: 12 of those 27 websites appeared on a single page load, most likely added by one shopper's browser extension or a one-off test.
- Only **11% of sites** gained a new script website that reached at least 0.5% of their page loads.

So a check from a clean machine, which no shopper's extension can touch, is quiet on a normal day. When it speaks, look. The full write-up: [How to check your checkout for a Magecart skimmer](https://harvv.com/magecart?utm_source=github&utm_medium=scriptwatch&utm_campaign=readme_measured).


## Advanced setup

For payment pages, audits, and teams that want more. Each part is optional and stands alone.

- [Hear from real browsers](#hear-from-real-browsers): a free header, a receiver and a weekly check
- [Stricter checks for payment pages](#stricter-checks-for-payment-pages): `--strict`, `--compare-agents`, `--browser`
- [Change record and evidence](#change-record-and-evidence): who accepted what and why, and a report for an auditor
- [The script inventory PCI DSS 6.4.3 asks for](#the-script-inventory-pci-dss-643-asks-for)
- [Pin what never changes](#pin-what-never-changes-sri)
- [Quieter alerts](#quieter-alerts): webhooks, reminders, files that change by design
- [Run it more often, or somewhere else](#run-it-more-often-or-somewhere-else)
- [Check a release before you trust it](#check-a-release-before-you-trust-it)

### Hear from real browsers

A check from outside sees what a clean machine gets. Code that shows scanners a clean copy still has to reach its own website from the visitor's browser, and browsers will report that for free, with nothing added to the page: a **Content-Security-Policy in Report-Only mode** is a response header. Every visitor's browser checks what the page loads and sends against it, blocks nothing, and posts a report for anything outside it. Three parts:

**1. The receiver**, on a small server behind HTTPS (browsers report only to HTTPS):

```bash
SCRIPTWATCH_READ_TOKEN=<a long random string> npx github:harvv-hq/scriptwatch#v0.4.3 reports serve
# Report address to put in the policy: https://<this server>/r/<path secret>
```

It accepts reports only at its secret path, only with a report content type, and only bodies that parse as CSP reports. It keeps the page and the blocked address without query strings, the directive and the time; no IP address, cookie or user agent. `GET /health` shows how full its storage is.

**2. The header**, built from what the lock file recorded, so it allows exactly what your page uses today:

```bash
npx github:harvv-hq/scriptwatch#v0.4.3 csp --report-uri https://<this server>/r/<path secret>
#   Content-Security-Policy-Report-Only: default-src 'self'; script-src 'self' https://cdn.shopify.com ...
#   What this cannot see: a skimmer that sends only to a website the policy already allows. Those are your own site and 13: ...
```

**What this cannot see:** code that sends only to a website the policy already allows (your own site, or a compromised analytics account), and code in the page while the policy allows `'unsafe-inline'` (most stores do; nonces remove that). `csp` prints that list for your pages every time. scriptwatch still reports a changed script on those websites; only code running in the page could see more ([see below](#what-sees-the-shoppers-browser)).

**3. The weekly check**, in the workflow you already have: in GitHub, Settings > Secrets and variables > Actions, add the variable `SCRIPTWATCH_REPORTS_URL` (`https://<this server>/r/<path secret>/summary`) and the secret `SCRIPTWATCH_READ_TOKEN` (the read token). The workflow already reads both; nothing to edit. Each run then also reads the last 7 days of reports, and two reports naming a website the page never used fail the run. Two reports carry nothing that tells visitors apart, so they may come from one browser: the finding says so, and lists the steps to look into it. A website you have checked is added with `scriptwatch reports allow <host> "<why>"`, kept in the lock file. Without GitHub: `scriptwatch reports check` on the receiver's own machine.

**Storage**, with defaults that need no attention: one file a day in `scriptwatch-reports/`, a new file past 50 MB, days older than 30 deleted, and at most 500 MB in all (the oldest days go first; when today alone fills it, new reports are counted and dropped, and the check says so). Reports are read one line at a time, so a large folder never has to fit in memory.

| Option (`reports serve`) | Default | What it does |
|---|---|---|
| `--in <folder>` | `scriptwatch-reports` | where reports are kept |
| `--retention-days <n>` | 30 | days kept |
| `--rotate-mb <n>` | 50 | size at which a day starts a new file |
| `--max-mb <n>` | 500 | the most the folder may hold |
| `--port`, `--host` | 8787, all | where it listens |
| `--secret <s>` or `SCRIPTWATCH_PATH_SECRET` | made once, kept in `<folder>/.path-secret` | the path reports must be sent to |
| `SCRIPTWATCH_READ_TOKEN` | off | lets a scheduled check read `/r/<secret>/summary` |

`scriptwatch reports status` prints how full the folder is (exit 1 when full); a check warns at 80%. A flood over 600 reports a minute is dropped, and a report over 64 KB is refused.

### Stricter checks for payment pages

```bash
npx github:harvv-hq/scriptwatch#v0.4.3 setup <pages> --browser --strict --compare-agents
```

(In the workflow: `strict: true`, `compare-agents: true`, `browser: true`.)

- **`--browser`** loads each page in Chrome and also records every script added while the page runs, for example by a tag manager. Those come and go with random names on every visit, so they are judged by **host**: a script from a host the page never used is CRITICAL; new files from hosts it already uses are notes, or HIGH with `--strict`. The Action installs a pinned Puppeteer and Chrome for you; on your own machine run `npm ci --ignore-scripts --prefix browser` in this repository, or install Puppeteer yourself. Plain mode (the default) reads the HTML and downloads every script it names, and cannot see scripts added while the page runs.
- **`--strict`** makes any script change no rule explains HIGH instead of a note. Expect an occasional HIGH you will accept (see the benchmark).
- **`--compare-agents`** also reads every page and script as an iPhone. Skimmers often target phones and serve desktops a clean copy. A script served differently to a phone, and the same to two desktop downloads, is HIGH (CRITICAL when the phone's copy names a new website).

**Browser mode on a self-hosted runner.** Chrome's sandbox keeps a hostile page from reaching the machine, so scriptwatch never turns it off. Ubuntu 24 and later block what the sandbox needs (`kernel.apparmor_restrict_unprivileged_userns=1`). On GitHub's own runners, which are thrown away after each job, the Action allows it for that job. On a self-hosted runner the setting would outlive the job, so the Action leaves it and warns; allow it yourself with an AppArmor profile for Chrome, or run browser mode on GitHub's runners.

### Change record and evidence

`init`, `accept`, `note` and `reports allow` each add an entry to the lock file's change record: when, who (`GITHUB_ACTOR`, or your login), what changed, and the reason you give with `--reason`. A lock written by 0.4.3 or later refuses an accept with no reason (in the workflow, the reason box), so no entry says "(none given)"; `init --no-require-reason` turns that off. The lock file's git history keeps every version.

```bash
npx github:harvv-hq/scriptwatch#v0.4.3 accept --reason "Reviews app update, approved by Sam"
npx github:harvv-hq/scriptwatch#v0.4.3 evidence --out scriptwatch-evidence.md   # or --json
```

`evidence` writes one dated report: the pages and how they are checked, every script with its reason and fingerprint, the websites browser reports may name and why, the change record, what is open, and which controls it supports evidence for (PCI DSS 4.0 6.4.3 and 11.6.1, SOC 2 CC7.1, CC7.2 and CC8.1). It supports evidence; it does not make anyone compliant, and your assessor decides what counts.

### The script inventory PCI DSS 6.4.3 asks for

6.4.3 wants a written reason for every script on a payment page. Write one per script, or per vendor by URL prefix; it is kept in the lock file:

```bash
npx github:harvv-hq/scriptwatch#v0.4.3 note https://www.googletagmanager.com "Tag Manager: marketing tags. Owner: Sam"
npx github:harvv-hq/scriptwatch#v0.4.3 note "https://your-site.example/checkout#inline" "Theme code: cart totals, consent banner"
npx github:harvv-hq/scriptwatch#v0.4.3 inventory                     # a Markdown table: page, script, SRI, SHA-256, reason
npx github:harvv-hq/scriptwatch#v0.4.3 inventory --require-reasons   # exit 1 while any script has no reason (put it in CI)
```

### Pin what never changes (`sri`)

```bash
npx github:harvv-hq/scriptwatch#v0.4.3 sri
# <script src="https://cdn.example/lib@1.2.3/lib.min.js" integrity="sha384-..." crossorigin="anonymous"></script>
```

Prints an `integrity` attribute for each outside script whose address names a version, checked against the bytes the lock recorded. A browser then refuses to run that file if it changes. Tag managers and "latest" addresses change on purpose and are left out.

### Quieter alerts

- **Webhooks.** Add the secret `SCRIPTWATCH_WEBHOOK` (the workflow reads it), or `--webhook` in a terminal: Slack, Discord or Teams hears about a problem **once** when it is new, a **reminder** every 24 hours while it stays open (`remind-hours`), and **all clear** once when it is gone. Browser reports work the same way, with their own history. The history is kept in GitHub's cache (`state: cache`, the default; if GitHub clears it, an open problem is announced once more), or committed next to the lock file (`state: commit`, which needs `contents: write` on the check job), or not at all (`state: none`).
- **Files that change by design.** A vendor file that changes by region or day: `volatile:` with its URL prefix (in a terminal, `--volatile <prefix>`). It stays an alarm if it starts naming a new website, or starts building an address from pieces. Never mark a payment provider's script volatile.
- **Sites that limit downloads (429).** `--concurrency 2`; it is saved in the lock file.

### Run it more often, or somewhere else

GitHub does not keep a short schedule: in our own repository it started a 15-minute job 27 times in 8 days (median gap about 6 hours). It turns scheduled workflows off in a public repository with no activity for 60 days, and in a private repository each run costs minutes. For every 15 minutes, use cron on a server you control:

```bash
*/15 * * * * cd /srv/scriptwatch && npx github:harvv-hq/scriptwatch#v0.4.3 check --webhook "$SLACK_WEBHOOK"
```

In Node (`npm install github:harvv-hq/scriptwatch`):

```js
const { snapshot, compare, exitCodeFor } = require('scriptwatch');
const lock = await snapshot(['https://your-site.example/checkout']);
const findings = compare(lock, await snapshot(Object.keys(lock.pages)));
```

### Check a release before you trust it

Each release is built by the `release` workflow in this repository, from its tag, with a signed build-provenance attestation. To check a download came from this repository at that commit:

```bash
gh attestation verify scriptwatch-0.4.3.tgz --repo harvv-hq/scriptwatch
```

Release tags from 0.4.2 on are signed. GitHub shows them as **Verified**. To check one yourself:

```bash
git clone https://github.com/harvv-hq/scriptwatch && cd scriptwatch
git -c gpg.ssh.allowedSignersFile=.github/release-signers verify-tag v0.4.3
```

It prints `Good "git" signature` for the key in [.github/release-signers](.github/release-signers). A new release key is a change to that file, and it needs a code owner's approval like any other.

Releases are immutable once published, and a ruleset stops anyone moving or deleting a `v*.*.*` tag (`gh api repos/harvv-hq/scriptwatch/rules/branches/main` and the repository's rulesets are public). So `@v0.4.3` above always means the same code. `setup` goes one step further and writes the release's commit SHA, which is the safest pin; `git rev-list -n 1 v0.4.3` prints it. Every command in this README names `#v0.4.3`, so it runs that release; `npx github:harvv-hq/scriptwatch` with no `#v...` runs the newest code on main, which is not a release. A test fails the build if any command here names another version.

## What changes on its own, and what is still an alarm

Real stores change all day: request ids, session ids and CSRF tokens inside the page's code, bot protection rebuilt per visitor, Google's tag several times a day. scriptwatch tells these apart from code a skimmer adds:

- **Generated values are not code.** Code is compared with its tokens (16 or more letters mixed with digits, hex ids of 6 or more, UUIDs) and numbers taken out. Words stay, so a selector moved from the newsletter field to the card field is still a change, and every website named in the raw text is still checked.
- **Rebuilt per visitor.** When a lock is written, each file is downloaded twice; one that differs at once is marked, and a later change to it is a note.
- **Vendor loaders that rebuild themselves** (Google tag and Tag Manager, Meta's pixel and config, Bing, TikTok), and **bot protection served from the store's own address** (Kasada's `/<uuid>/<uuid>/p.js`, Akamai Bot Manager's random path): a change is a note. `--no-default-volatile` turns that off.
- **Files served in more than one version** (CDN edges, A/B builds): a changed file is downloaded twice more, and a copy that matches the lock makes it a note. Page data in long strings (a Next.js payload) is compared as data.
- **A vendor's phone build** (Google Pay ships one): a note, unless the phone's copy names a new website. The store's own code served differently to phones stays HIGH.
- **Scripts a page adds while it runs, in browser mode**: `init` and `accept` load the page in Chrome twice, so a script rebuilt per visitor and an ad network's rotating sync hosts are learned.
- **Code injected into some responses only** (an APM agent such as New Relic) and **headers sent on some responses only** (Shopify's Report-Only policy): each page is read three times, and everything seen counts as normal.
- **Cache-busters in a path** (`/v1797790871326/`) are not part of a script's name.

Any of these that starts naming a website the page never used is still CRITICAL.

## What it checks

- Every `<script src>` (in HTML and SVG), `<link rel="modulepreload">` and `<link rel="preload" as="script">` on each page, downloaded and fingerprinted (SHA-256). A different `?v=` or `?ver=` on the same bytes is not a change. Other query values are part of the name (`?id=G-XXXX`), except long random-looking ones such as session ids, which are left out so a script does not look new on every visit. Two scripts that differ only in such a value are both downloaded and checked, so a second container still shows up.
- Hosts are judged as companies: `b.clarity.ms` is the same as `www.clarity.ms`. On platforms where anyone can get a subdomain (`*.myshopify.com`, `*.cloudfront.net`, `*.github.io`, `*.vercel.app` and about 60 others) every subdomain counts as its own host, and on public CDNs that serve anyone's code (jsDelivr, unpkg, cdnjs, esm.sh) every package does. The list is ours, not the full public suffix list.
- Where each page sends people and data: form actions (and `formaction` buttons), frames, embedded objects and meta refreshes.
- Every script written into the page itself: inline scripts, import maps, `data:` scripts, event-handler attributes (`onerror=`), `javascript:` links and `<iframe srcdoc>` content. Each is fingerprinted, with the hosts it names.
- The `<base href>`, which decides where relative scripts load from.
- Pages are parsed with parse5, which follows the HTML standard's parser: comments, the script escaped states, SVG and MathML content, CDATA, `<template>` and `<noscript>` (whose contents never run, so they never alarm).
- The hosts each script file names (`https://host`, `//host`). A script that starts naming a new host is the strongest signal.
- `integrity` attributes, checked against the bytes, and a script that loses one.
- The page's `Content-Security-Policy` and `Content-Security-Policy-Report-Only` headers and any CSP `<meta>` tag (nonces aside), and every website they allow.
- Account and container ids in script addresses (`?id=`, `?sdkid=`, `?pixel_id=` and the like) stay part of the name even when they look random, so a swapped pixel id is a new script.

## Benchmark: public stores, checked every day

**Every day since 2026-12-21**, GitHub checks 27 public stores ([bench/stores.txt](bench/stores.txt): Shopify, Salesforce Commerce Cloud, Next.js, WooCommerce, WordPress, Magento, BigCommerce and custom builds), 9 of them in Chrome too, against the day before, with the strictest setting. The results, written by the run itself: **[BENCHMARK.md](https://github.com/harvv-hq/scriptwatch/blob/bench-data/BENCHMARK.md)** (7 and 30 days: share of quiet days, alerts per store per day, CRITICAL count, false alarms among the alerts a person has labelled, median and p95 check time, and how often Chrome could load the page from GitHub's machines). Every lock file and day is on the [bench-data branch](https://github.com/harvv-hq/scriptwatch/tree/bench-data). The first full week ends on 2026-12-28.

**The first run**, on 2026-12-20: we recorded 26 of those stores with `init --strict --compare-agents` and checked each one 10 minutes later. Nothing was changed on any store, so every alarm is a false alarm unless the store itself changed.

| Platform | Stores | Recorded | Quiet 10 minutes later | What still alarmed |
|---|---|---|---|---|
| Shopify | 12 | 12 | 11 | 1: a new Shopify app script appeared (a real change on that store) |
| Salesforce Commerce Cloud | 6 | 6 | 5 | 1: Google Pay's `pay.js` changed (a real vendor update; we keep it an alarm on purpose) |
| Next.js and other headless | 3 | 3 | 3 | |
| WordPress and WooCommerce | 2 | 1 | 1 | The other store answered 429 (rate limit) to every pass; `--concurrency 1` and a later run are the fix |
| Magento | 1 | 1 | 1 | |
| Other custom builds | 2 | 2 | 2 | |
| BigCommerce | 0 | | | Not in this run |
| **All** | **26** | **25 (96%)** | **23 of 25 (92%)** | 2, both real changes |

Recording took 8 seconds per store (median; 4 to 15); a check took 6 seconds (3 to 13).

**In Chrome (`--browser`)**, on 9 of the same stores: 8 recorded (one showed Chrome a bot check). 10 minutes later 5 of 8 were quiet and none had a CRITICAL finding. The other 3 were HIGH only because of `--strict`: a large analytics file loaded while the page ran (two of them) and the page's own code changed between Chrome loads. Without `--strict` these are notes. Recording took about 35 seconds a store in Chrome, a check about 20.

So: with `--strict`, expect an occasional HIGH you will `accept`, mostly in Chrome mode. Without it, every alarm left in this run was a real change on the store or a vendor update.

The first pass, before the noise fixes in 0.3.0, was quiet on 7 of 26 pages. What fixed it: generated tokens, page data and numbers are compared as data; files that change on every download are learned when the lock is written; Google, Meta, Bing and TikTok loaders and bot protection served from the store's own address are known to change; headers sent on some responses only, Report-Only policies and code injected into some responses only are read as normal; and property names such as `custom.transaction` are no longer read as websites.

## What it does not see

Read this before you rely on it.

- **Scripts added while the page runs, in plain mode.** A tag manager or a script can add another script after the page loads, and a module's own `import` lines load more files. Plain mode does not run anything, so it sees those only when the script that adds them changes. Browser mode sees them, by host: new code from a host the page already uses (a republished tag manager container loading from googletagmanager.com) is only a note there, unless you use `--strict`, which makes it HIGH.
- **Vendor files no list knows, in `--strict` mode.** Google, Meta, Bing and TikTok loaders, bot protection from the store's own address, and files `init` saw change between two downloads are known to change. Another vendor file that changes by region or day while the page runs is HIGH in `--strict`. If you expect it, mark it: `--volatile <url prefix>` (in the Action, the `volatile` input). It stays an alarm if it starts naming a new website.
- **A payload hidden in a token.** Changes that touch only generated-looking tokens and numbers are notes, except in a file that also decodes or runs text (`atob`, `eval`, `new Function`), where they stay HIGH. A skimmer that hides in a token-shaped string of a file that does not decode it would be a note; it still has to name a website to send to, which is checked.
- **A skimmer that hides from checks.** Some only load for one country, a logged-in shopper, a real browser, or one visit in ten. `--compare-agents` catches the ones that treat phones differently; GitHub's machines still use published address ranges. **This is the biggest gap for any check from outside.** Browser reports close part of it from real browsers, for free: [Hear from real browsers](#hear-from-real-browsers).
- **Hosts built from pieces.** A host written as `"col"+"lect"`, base64 or another encoding is not found as a host. A script file that changed is still HIGH, and one more piece of code in the page that builds an address from pieces or decodes one is HIGH too, with or without `--strict`.
- **Cookies and headers outside the list.** It watches CSP (header, Report-Only, `<meta>`) and `Strict-Transport-Security`, `Permissions-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` and the three `Cross-Origin-*` policies. Not cookies or other headers.
- **An account id under a name it does not know, when the page cannot be read twice.** Each page is read twice; a random-looking value that stays the same both times is treated as an id (so `?wid=` swapped for another value is HIGH) and one that differs is a session id. If the second read fails, that check is skipped for the run.
- **Service workers and what code does with a form.** A script that registers a service worker, or reads a card field and sends it with `fetch`, is seen only through the hosts it names and its bytes changing.
- **Your payment provider's own page or iframe.** It checks the pages you list, not pages on someone else's domain.

It is an alarm, not a lock. To stop a changed script from running, use [Subresource Integrity](https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity) on scripts that should never change, and a [Content Security Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP) that names the hosts your pages may send to.

**About PCI DSS and SOC 2.** PCI DSS 4.0 6.4.3 asks that every script on a payment page is authorized, has a written reason, and is checked for integrity; 11.6.1 asks for a way to detect unauthorized changes to the security headers and script contents of payment pages *as the shopper's browser receives them*. scriptwatch gives you the list with a reason for each (`inventory`), detects changes to scripts and headers in what a clean machine receives, and with browser reports hears from real browsers for what a policy covers. That makes it the control you can run with nothing on the page; it is not the shopper's browser. SOC 2 asks you to detect changes (CC7.1, CC7.2) and to authorize them (CC8.1): the change record and `evidence` show both. None of this by itself makes anyone compliant; ask your assessor what counts.

**The machine that runs it.** A page can name any address. scriptwatch refuses private and local addresses (cloud metadata, localhost, your office network) and a redirect from https to http, unless you pass `--allow-private`. In browser mode the same check applies to every request Chrome makes, and popups are closed and `window.open` does nothing. The address is checked before each request, so a host that changes its DNS answer between the check and the request can still get through; run it somewhere with nothing private to reach if that matters to you.

## Commands

```
scriptwatch setup <url> [<url>...]  record, then write the GitHub workflow (prints the optional next steps)
scriptwatch init <url> [<url>...]   record every script these pages load
scriptwatch check                   read the pages again and report what changed
scriptwatch accept --reason <why>   record today's scripts as the new normal, with why
scriptwatch show <url>              list a page's scripts without writing anything
scriptwatch note <prefix> <why>     write down why a script is there
scriptwatch inventory               every script with its reason, as a table
scriptwatch evidence [--out f.md]   one dated report for an auditor
scriptwatch csp [--report-uri <url>]       a Report-Only policy built from the lock file
scriptwatch reports serve                  receive the reports browsers send
scriptwatch reports check [--from <url>]   websites real browsers reached that the page never used
scriptwatch reports allow <host> <why>     a website reports may name
scriptwatch reports status                 how full the report folder is
scriptwatch sri                            integrity attributes for versioned outside scripts

--lock <file>   --json   --user-agent <ua>   --webhook <url>   --force   --yes   --reason <text>
--volatile <url prefix>   --allow-private   --browser   --strict   --compare-agents
--allow-incomplete   --require-reasons   --no-require-reason   --state <file>   --remind-hours <n>
--ignore-param <name>   --concurrency <n>   --no-default-volatile
--retention-days <n>   --rotate-mb <n>   --max-mb <n>   --secret <s>   --since <hours>   --min <n>
```

## Questions

**How do I know if a third-party script on my site was hacked?** Compare what your pages load today with what they loaded when you knew they were fine. Hacked code has to change a script, add one, or send data somewhere new, so it shows up as a new or changed script, or a script that names a new website. Record on a known-good day, then check on a schedule.

**How do I know if my checkout has a Magecart skimmer?** Compare what your payment pages load today with what they loaded when you knew they were clean. A skimmer has to add code and send the card somewhere, so it shows up as a new or changed script, or a script that names a new website. Run `scriptwatch init` on a known-good day, then `scriptwatch check` on a schedule.

**Is this enough for PCI DSS 11.6.1?** Not by itself. 11.6.1 asks you to detect unauthorized changes to the scripts and security headers of payment pages as the shopper's browser receives them, at least once every seven days (or as often as your risk analysis sets). scriptwatch covers scripts and security headers from a clean machine, and `reports` hears from real shoppers' browsers through CSP reports for what a policy covers. Your assessor decides what counts.

**How is this different from Subresource Integrity (SRI) and Content Security Policy (CSP)?** SRI and CSP block: SRI refuses a script whose bytes changed, CSP refuses hosts you did not list. scriptwatch tells you: it covers the scripts SRI cannot pin (tag managers and vendor widgets that change on purpose) and catches a CSP that was loosened. Use all three.

**Does it add a script to my checkout?** No. It reads your pages from outside, like a visitor. The paid monitors that watch the shopper's browser mostly work by adding their own tag, which then needs its own 6.4.3 authorization; scriptwatch adds nothing.

**Does it work on Shopify?** It works on any page a browser can open, including a Shopify store's home, product and cart pages (see the benchmark above). Shopify's own checkout runs on Shopify's servers and limits which scripts can run there, so watch the pages you control.

**Why not watch my own site from my browser?** Your browser's extensions add scripts too. In our sample, 12 of 27 newly seen script websites appeared on a single page load. A check from a clean machine does not see those, so its alarms are about your site.

## What sees the shopper's browser

scriptwatch and browser reports tell you that a script changed or that a browser reached a new website. They do not see what a script did on the page, or code that sends to a website the policy allows. That needs something in the visitor's browser.

[Harvv](https://harvv.com/magecart?utm_source=github&utm_medium=scriptwatch&utm_campaign=readme_browser) is one of those: its pixel counts the script websites each page loads in real visitors' browsers and, the next day, tells the site owner when a new one has started loading, beside the behaviour data it is for. It does not judge whether a script is malicious. Run scriptwatch either way; it costs nothing and needs nothing on the page. [Free site audit](https://harvv.com/audit?utm_source=github&utm_medium=scriptwatch&utm_campaign=readme_audit).

## Contributing

Suggested fixes are welcome, and every pull request is read by a person before it can merge. A pull request can hide a script, a dependency, or instructions for an AI assistant, so a check lists every such line for a maintainer, and changes to the Action, workflows, dependencies and AGENTS.md need a code owner. How it works: [CONTRIBUTING.md](CONTRIBUTING.md). Found a way past scriptwatch? See [SECURITY.md](SECURITY.md).

## Tests

```bash
npm test   # a local shop that gets a skimmer added in over 50 ways, every fix the outside reviews asked for,
           # what the public-store benchmark found, and the supply-chain rules (browser tests need Puppeteer)
```

CI runs them on Node 20, 22 and 24, and in Chrome, on every push and pull request; the Chrome job fails if the browser tests were skipped.

## Who built it

[Harvv](https://harvv.com/?utm_source=github&utm_medium=scriptwatch&utm_campaign=readme_about) runs a script on its customers' pages, checkout included, which makes it the kind of trusted tag attackers ride in on. We check every 15 minutes that the script we serve is byte for byte the one we built. scriptwatch is that check, made general so you can point it at every script on your own pages.

## License

MIT.
