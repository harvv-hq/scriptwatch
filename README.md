# scriptwatch

**Free, open-source Magecart detection for checkout pages, with nothing added to the page.** scriptwatch is a command-line tool and GitHub Action that fingerprints every script your payment pages load, reads their Content-Security-Policy, and fails a build when a script is added, changed, or starts naming a website it never named. That is how web skimming (also called formjacking or e-skimming) shows up, and it is the kind of change detection PCI DSS 4.0.1 requirements 6.4.3 and 11.6.1 ask for. No account, no API key, and no vendor tag on your checkout to authorize.

**Set it up in two minutes:** [no code](#set-it-up-with-no-code) · [with an AI assistant](#set-it-up-with-an-ai-assistant) · [from a terminal](#set-it-up-from-a-terminal)

**Did a script on your checkout page change?** Card skimmers rarely break into your store. They ride in on a script you already trust: a tag manager, a reviews widget, an A/B testing tool. In November 2026 skimming code added to Optimizely-hosted scripts reached the sites of 178 organizations this way ([BankInfoSecurity](https://www.bankinfosecurity.com/optimizely-flaw-exposes-178-organizations-to-web-skimmers-a-33422)). `scriptwatch` records every script your pages load and tells you when one is added, changed, or starts naming a host it never named before.

```bash
npx github:harvv-hq/scriptwatch init https://shop.example.com/checkout https://shop.example.com/cart
# https://shop.example.com/checkout: 14 script files, 6 scripts in the page
# Wrote scriptwatch.lock.json. Commit it, then run scriptwatch check on a schedule.

npx github:harvv-hq/scriptwatch check
# https://shop.example.com/checkout
#   CRITICAL https://cdn.reviews.example/widget.js changed and now names collect.evil.example
#
# 1 to look at. If every change is one you expected, run: scriptwatch accept
```

Example output; the hosts are made up. Runs straight from GitHub (it is not on npm yet). One dependency, [parse5](https://github.com/inikulin/parse5), the HTML parser that follows the standard. Node 20 or newer.

## Set it up with no code

You need a GitHub account (free). Nothing to install.

1. On GitHub, click **New repository**, name it `checkout-watch`, choose **Private**, and click **Create**.
2. Click **creating a new file**, and name it `.github/workflows/scriptwatch.yml`.
3. Paste this, put your own cart and checkout addresses under `pages:`, and click **Commit changes**:

```yaml
name: scriptwatch
on:
  schedule:
    - cron: '17 */6 * * *'   # about every 6 hours
  workflow_dispatch:
permissions:
  contents: write            # so the first run can save what it recorded
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: harvv-hq/scriptwatch@v0
        with:
          pages: |
            https://your-store.example/cart
            https://your-store.example/checkout
          strict: true
          compare-agents: true   # also reads every page as an iPhone
          browser: true      # loads the pages in Chrome, so scripts a tag manager adds are seen too
          # webhook: ${{ secrets.SLACK_WEBHOOK }}   # optional: Slack, Discord or Teams
```

4. Open the **Actions** tab, pick **scriptwatch**, and click **Run workflow**. The first run records every script on those pages and saves it as `scriptwatch.lock.json`.

From then on GitHub checks again about every 6 hours and **emails you when a run fails**: a script or security header changed, or a page could not be checked (the run summary says which). The run's summary page says what changed and links to [what each finding means](https://harvv.com/magecart?utm_source=github&utm_medium=scriptwatch&utm_campaign=readme_nocode).

When a change is one you expected (you added an app, a vendor shipped an update): open the repository in a terminal or [Codespaces](https://github.com/features/codespaces), run `npx github:harvv-hq/scriptwatch accept`, and commit the lock file. Or delete `scriptwatch.lock.json` and run the workflow again to record afresh.

## Set it up with an AI assistant

Paste this into Claude Code, Codex, Cursor, Copilot or ChatGPT with a terminal:

```text
Set up scriptwatch (https://github.com/harvv-hq/scriptwatch) to watch my checkout for card skimmers.
Read its AGENTS.md first and follow it. My payment pages are:
https://your-store.example/cart
https://your-store.example/checkout
```

[AGENTS.md](AGENTS.md) tells the assistant the exact steps, what to check, and what never to do (accept a CRITICAL change for you, or turn a check off to make a run green).

## Set it up from a terminal

```bash
cd your-site-repo
npx github:harvv-hq/scriptwatch setup https://your-store.example/cart https://your-store.example/checkout --strict --compare-agents
git add scriptwatch.lock.json .github/workflows/scriptwatch.yml && git commit -m "Watch checkout scripts" && git push
```

`setup` records the scripts and writes the GitHub workflow. It refuses to write a lock file if any page or script could not be read (exit 3), so a broken baseline never becomes your normal.

## What we measured

Real pages load more outside scripts than anyone can watch by hand, and a new one is rare enough to be worth a look. In a sample of 2.3 million page loads on sites Harvv measures (20 November to 19 December 2026, counted by the Harvv pixel in shoppers' browsers):

- The middle site loaded scripts from **15 outside websites** (the middle half: 11 to 22; the most: 52).
- In the last two weeks, **67% of sites** saw at least one script website that had not appeared in the 16 days before. Most were one-offs: 12 of those 27 websites appeared on a single page load, most likely added by one shopper's browser extension or a one-off test.
- Only **11% of sites** gained a new script website that reached at least 0.5% of their page loads.

So a check from a clean machine, which no shopper's extension can touch, is quiet on a normal day. When it speaks, look. The full write-up: [How to check your checkout for a Magecart skimmer](https://harvv.com/magecart?utm_source=github&utm_medium=scriptwatch&utm_campaign=readme_measured).

## Hear from real shoppers' browsers

A check from outside sees what a clean machine gets. A skimmer that shows scanners a clean copy still has to reach its own website from the shopper's browser, and browsers will tell you, for free, without a script on the page: a **Content-Security-Policy in Report-Only mode** is a response header. Every shopper's browser checks what the page loads and sends against it, blocks nothing, and posts a report for anything outside it.

```bash
npx github:harvv-hq/scriptwatch csp --report-uri https://reports.your-store.example/csp
#   Content-Security-Policy-Report-Only: default-src 'self'; script-src 'self' https://cdn.shopify.com ...; report-uri ...
npx github:harvv-hq/scriptwatch reports serve --port 8787        # on a small server, behind HTTPS
npx github:harvv-hq/scriptwatch reports check --since 24h        # CRITICAL: a website real browsers reached that the page never used
```

`csp` builds the policy from what the lock file recorded, so it allows exactly what your page uses today. Browsers send reports only to an HTTPS address, so put the receiver behind your usual HTTPS proxy. `reports serve` drops a flood (more than 600 reports a minute), takes at most 64 KB a report, and keeps only the page and the blocked address without their query strings, the directive and the time; no IP address, cookie or user agent. It appends to `scriptwatch-reports.ndjson`; at the flood limit that is at most about 150 MB a day, so rotate it like any log. `reports check` turns two or more reports of the same new website into a CRITICAL finding, and leaves out browser extensions and one-offs (in our sample, 12 of 27 newly seen script websites appeared on a single page load). It is free and needs nothing on the page, and it hears from the browsers a cloaking skimmer targets, which no check from outside can.

What it does not catch: a skimmer that sends to a website your policy already allows (a compromised analytics account), and code in the page while the policy allows `'unsafe-inline'` (most stores do; nonces remove that).

## Phones and desktops (`--compare-agents`)

Skimmers often target phones and serve a clean copy to desktop scanners. With `--compare-agents` every page and script is also read as an iPhone. A script served differently to a phone (and the same to two desktop downloads, so a file that differs on every request does not count) is HIGH (CRITICAL when the phone's copy names a new website), and code in the page that only phones are given, and that builds an address from pieces, is HIGH.

## Pin what never changes (`sri`)

```bash
npx github:harvv-hq/scriptwatch sri
# <script src="https://cdn.example/lib@1.2.3/lib.min.js" integrity="sha384-..." crossorigin="anonymous"></script>
```

Prints an `integrity` attribute for each outside script whose address names a version, checked against the bytes the lock recorded. A browser then refuses to run that file if it changes. Tag managers and "latest" addresses change on purpose and are left out.

## What changes on its own, and what is still an alarm

Real stores change all day: request ids, session ids and CSRF tokens inside the page's code, bot protection rebuilt per visitor, Google's tag several times a day. 0.3.0 tells these apart from code a skimmer adds:

- **Generated values are not code.** Code is compared with its tokens (16 or more letters mixed with digits, hex ids of 6 or more, UUIDs) and numbers taken out. Words stay, so a selector moved from the newsletter field to the card field is still a change, and every website named in the raw text is still checked.
- **Rebuilt per visitor.** When a lock is written, each file is downloaded twice; one that differs at once is marked, and a later change to it is a note.
- **Vendor loaders that rebuild themselves** (Google tag and Tag Manager, Meta's pixel and config, Bing, TikTok), and **bot protection served from the store's own address** (Kasada's `/<uuid>/<uuid>/p.js`, Akamai Bot Manager's random path): a change is a note. `--no-default-volatile` turns that off.
- **Files served in more than one version** (CDN edges, A/B builds): a changed file is downloaded twice more, and a copy that matches the lock makes it a note. Page data in long strings (a Next.js payload) is compared as data.
- **A vendor's phone build** (Google Pay ships one): a note, unless the phone's copy names a new website. The store's own code served differently to phones stays HIGH.
- **Scripts a page adds while it runs, in browser mode**: `init` and `accept` load the page in Chrome twice, so a script rebuilt per visitor and an ad network's rotating sync hosts are learned.
- **Code injected into some responses only** (an APM agent such as New Relic) and **headers sent on some responses only** (Shopify's Report-Only policy): each page is read three times, and everything seen counts as normal.
- **Cache-busters in a path** (`/v1797790871326/`) are not part of a script's name.

Any of these that starts naming a website the page never used is still CRITICAL.

## Two modes

- **Plain (default).** Reads each page's HTML and downloads every script it names. Fast and nothing to install. On four busy stores rechecked 40 minutes apart, three were quiet; on the fourth, a script Shopify adds for its checkout (`/checkouts/internal/preloads.js`) had started loading, a real new script, reported as HIGH once and cleared with `accept`. It cannot see scripts added while the page runs.
- **Browser (`--browser`, or `browser: true` in the Action, which installs Chrome for you).** Loads each page in Chrome (`npm install puppeteer` first when you run it yourself) and also records every script added while the page runs, for example by a tag manager. Those come and go with random names on every visit, so they are judged by **host**: a script from a host the page never used is CRITICAL; new files from hosts it already uses are notes, and a run-time script that keeps its name but changes is a note, or HIGH with `--strict`. A script that moves from the HTML to being added at run time is still compared byte for byte. Use it for checkout and payment pages.

## What it tells you

| Level | What happened | What to do |
|---|---|---|
| CRITICAL | A script changed and now names a host it never named (a website named in code; scriptwatch cannot see whether data goes there); an existing Content-Security-Policy now allows a website the page never used (current kits add their host to the policy instead of removing it); a new script from a host the page never used (even one the checker could not download); code in the page names a new host; a form now posts to a new host; the page's `<base href>` changed; a script now redirects to a new host | Look now. This is what a skimmer looks like. |
| HIGH | A script's bytes changed; a new script from a host the page already uses (a second tag manager container counts); a new import map, `data:` script or `srcdoc` frame; a frame, embedded object or meta refresh now points at a new host; a page or script could not be read, or the page answered with a bot check; more scripts than scriptwatch keeps; the CSP header or a CSP `<meta>` tag was loosened, changed or removed, or a policy appeared that allows a website the page never used; another security header was removed or changed; a random-looking id in a script address changed though it stayed put when the page was read twice; a script lost its `integrity` attribute; a linked file that answered 404 now serves code (CRITICAL if it names a new website); a script is served differently to a phone; more code in the page builds an address from pieces; a changed script names only a documentation website (`developer.mozilla.org`); with `--strict`, code in the page or a run-time script changed | Look today. Most are an update by the vendor; confirm it. |
| info | A script was removed; a linked file now answers 404; only tokens and numbers in a script changed; a script rebuilt per visitor changed; code written into the page changed but names no new host (tokens, prices, tests); a script you marked `--volatile`, or a known vendor loader, changed but names no new host; a file served in more than one version; an integrity attribute no longer matches | Nothing unless it surprises you. |

A finding stays until you run `scriptwatch accept`, which records today's scripts as the new normal (a CRITICAL one needs `accept --yes`). The build stays red until then.

**Alerts.** With `--webhook`, Slack, Discord or Teams hears about a problem **once** when it is new, a **reminder** every 24 hours while it stays open (`--remind-hours`), and **all clear** once when everything checks out again. Each problem has an id and the time it was first seen. The history is kept in `*.state.json` next to the lock file, apart from the lock, which changes only when you accept. In the Action, `state: cache` (default) keeps it in GitHub's cache: if GitHub clears that, an open problem is announced once more. `state: commit` commits it next to the lock, only when it changes, so it survives anything. When a check is incomplete the output says so in those words, and that the lock file was not changed.

Exit codes: **0** nothing to look at · **1** something HIGH or CRITICAL changed · **2** usage or file error · **3** could not check: a page or script could not be read and nothing else changed (also: `init`, `accept` or `show` did not finish) · **4** the webhook could not be told. A red build always means look; exit 3 says it is the check, not your page, that needs attention.

## Browser mode on a self-hosted runner

Chrome's sandbox keeps a hostile page from reaching the machine, so scriptwatch never turns it off. Ubuntu 24 and later block what the sandbox needs (`kernel.apparmor_restrict_unprivileged_userns=1`). On GitHub's own runners, which are thrown away after each job, the Action allows it for that job. On a self-hosted runner the setting would outlive the job, so the Action leaves it and warns; allow it yourself with an AppArmor profile for Chrome, or run browser mode on GitHub's runners.

## Upgrading

0.3 reads lock files from 0.1 and 0.2. The first `check` lists, in one note, which checks the old lock has no record for (the CSP, security headers, account ids in script addresses, code shapes), and `accept` turns them on after you have looked. Until then nothing is compared for them.

## The inventory PCI DSS 6.4.3 asks for

6.4.3 wants a written reason for every script on a payment page. Write one per script (or per vendor, by URL prefix); it is kept in the lock file:

```bash
npx github:harvv-hq/scriptwatch note https://www.googletagmanager.com "Tag Manager: marketing tags. Owner: Sam"
npx github:harvv-hq/scriptwatch note "https://shop.example.com/checkout#inline" "Theme code: cart totals, consent banner"
npx github:harvv-hq/scriptwatch inventory                     # a Markdown table: page, script, SRI, SHA-256, reason
npx github:harvv-hq/scriptwatch inventory --require-reasons   # exit 1 while any script has no reason (put it in CI)
```

## Run it on a schedule

**GitHub Actions**: the workflow under [Set it up with no code](#set-it-up-with-no-code). Options: `pages`, `lock`, `webhook` (a secret), `remind-hours`, `user-agent`, `browser` (also on when the lock was recorded with `--browser`), `strict`, `volatile`; output `result` (`clean`, `findings`, `incomplete`, `notify_failed`, `recorded`).

A failed run emails you through GitHub's own notifications. Three things to know:

- **GitHub does not keep a 15-minute schedule.** In our own repository it started a 15-minute job 27 times in 8 days (median gap about 6 hours).
- **GitHub turns scheduled workflows off** in a public repository with no activity for 60 days.
- **In a private repository it costs minutes.** If GitHub did run it every 15 minutes, that is about 2,900 runs a month, more than the free 2,000 minutes on GitHub's free plan.

If you need it every 15 minutes, run it from cron on a server you control:

```bash
*/15 * * * * cd /srv/scriptwatch && npx github:harvv-hq/scriptwatch check --webhook "$SLACK_WEBHOOK"
```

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

## Benchmark: 26 public stores

On 2026-12-20 we recorded the home or cart page of 26 public online stores with `init --strict --compare-agents`, the strictest setting, and checked each one 10 minutes later. Nothing was changed on any store, so every alarm is a false alarm unless the store itself changed. The stores are not named here.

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
- **A skimmer that hides from checks.** Some only load for one country, a logged-in shopper, a real browser, or one visit in ten. `--compare-agents` catches the ones that treat phones differently; GitHub's machines still use published address ranges. **This is the biggest gap for any check from outside.** The CSP reports above close part of it from real browsers, for free; what they cannot see is under [Hear from real shoppers' browsers](#hear-from-real-shoppers-browsers).
- **Hosts built from pieces.** A host written as `"col"+"lect"`, base64 or another encoding is not found as a host. A script file that changed is still HIGH, and one more piece of code in the page that builds an address from pieces or decodes one is HIGH too, with or without `--strict`.
- **Cookies and headers outside the list.** It watches CSP (header, Report-Only, `<meta>`) and `Strict-Transport-Security`, `Permissions-Policy`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` and the three `Cross-Origin-*` policies. Not cookies or other headers.
- **An account id under a name it does not know, when the page cannot be read twice.** Each page is read twice; a random-looking value that stays the same both times is treated as an id (so `?wid=` swapped for another value is HIGH) and one that differs is a session id. If the second read fails, that check is skipped for the run.
- **Service workers and what code does with a form.** A script that registers a service worker, or reads a card field and sends it with `fetch`, is seen only through the hosts it names and its bytes changing.
- **Your payment provider's own page or iframe.** It checks the pages you list, not pages on someone else's domain.

It is an alarm, not a lock. To stop a changed script from running, use [Subresource Integrity](https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity) on scripts that should never change, and a [Content Security Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP) that names the hosts your pages may send to.

**About PCI DSS.** Requirement 6.4.3 asks that every script on a payment page is authorized, has a written reason to be there, and is checked for integrity; 11.6.1 asks for a way to detect unauthorized changes to the security headers and script contents of payment pages *as the shopper's browser receives them*. scriptwatch gives you the list of scripts with a reason for each (`inventory`), and detects changes to scripts and the CSP in what a clean machine receives. It is not the shopper's browser, so it covers part of 11.6.1 at most. Using it does not by itself make anyone compliant; ask your assessor what counts.

**The machine that runs it.** A page can name any address. scriptwatch refuses private and local addresses (cloud metadata, localhost, your office network) and a redirect from https to http, unless you pass `--allow-private`. In browser mode the same check applies to every request Chrome makes, and popups are closed and `window.open` does nothing. The address is checked before each request, so a host that changes its DNS answer between the check and the request can still get through; run it somewhere with nothing private to reach if that matters to you.

## Commands

```
scriptwatch setup <url> [<url>...]  init, then write a GitHub workflow that checks every 6 hours
scriptwatch init <url> [<url>...]   record every script these pages load
scriptwatch check                   read the pages again and report what changed
scriptwatch accept                  record today's scripts as the new normal
scriptwatch show <url>              list a page's scripts without writing anything
scriptwatch note <prefix> <why>     write down why a script is there
scriptwatch inventory               every script with its reason, as a table

--lock <file>   --json   --user-agent <ua>   --webhook <url>   --force   --yes
--volatile <url prefix>   --allow-private   --browser   --strict
--allow-incomplete   --require-reasons   --state <file>   --remind-hours <n>
--compare-agents   --ignore-param <name>   --concurrency <n>   --no-default-volatile

scriptwatch csp [--report-uri <url>]   a Report-Only policy built from the lock file
scriptwatch reports serve [--port n]   receive the reports browsers send
scriptwatch reports check [--since 24h] [--min 2]   websites real browsers reached that the page never used
scriptwatch sri                        integrity attributes for versioned outside scripts
```

In Node (`npm install github:harvv-hq/scriptwatch`):

```js
const { snapshot, compare, exitCodeFor } = require('scriptwatch');
const lock = await snapshot(['https://shop.example.com/checkout']);
// later
const findings = compare(lock, await snapshot(Object.keys(lock.pages)));
```

## Questions

**How do I know if my checkout has a Magecart skimmer?** Compare what your payment pages load today with what they loaded when you knew they were clean. A skimmer has to add code and send the card somewhere, so it shows up as a new or changed script, or a script that names a new website. Run `scriptwatch init` on a known-good day, then `scriptwatch check` on a schedule.

**Is this enough for PCI DSS 11.6.1?** Not by itself. 11.6.1 asks you to detect unauthorized changes to the scripts and security headers of payment pages as the shopper's browser receives them, at least once every seven days (or as often as your risk analysis sets). scriptwatch covers scripts and security headers from a clean machine, and `reports` hears from real shoppers' browsers through CSP reports for what a policy covers. Your assessor decides what counts.

**How is this different from Subresource Integrity (SRI) and Content Security Policy (CSP)?** SRI and CSP block: SRI refuses a script whose bytes changed, CSP refuses hosts you did not list. scriptwatch tells you: it covers the scripts SRI cannot pin (tag managers and vendor widgets that change on purpose) and catches a CSP that was loosened. Use all three.

**Does it add a script to my checkout?** No. It reads your pages from outside, like a visitor. The paid monitors that watch the shopper's browser mostly work by adding their own tag, which then needs its own 6.4.3 authorization; scriptwatch adds nothing.

**Does it work on Shopify?** It works on any page a browser can open, including a Shopify store's home, product and cart pages (see the benchmark above). Shopify's own checkout runs on Shopify's servers and limits which scripts can run there, so watch the pages you control.

**Why not watch my own site from my browser?** Your browser's extensions add scripts too. In our sample, 12 of 27 newly seen script websites appeared on a single page load. A check from a clean machine does not see those, so its alarms are about your site.

## What sees the shopper's browser

CSP reports tell you when a browser reached a website your policy does not allow. They do not tell you what a script did on the page, or catch a skimmer that sends to a website the policy allows. That needs something in the shopper's browser.

[Harvv](https://harvv.com/magecart?utm_source=github&utm_medium=scriptwatch&utm_campaign=readme_browser) is one of those: its pixel lists the script websites each page loads in real shoppers' browsers and tells the store owner when a new one starts loading, beside the behaviour data it is for. Run scriptwatch either way; it costs nothing and needs nothing on the page. [Free site audit](https://harvv.com/audit?utm_source=github&utm_medium=scriptwatch&utm_campaign=readme_audit).

## Tests

```bash
npm test   # 143 tests: a local shop that gets a skimmer added in over 50 ways, every fix the three outside reviews asked for, and what the public-store benchmark found
           # (the browser-mode tests run when Puppeteer is installed)
```

CI runs them on Node 20, 22 and 24, and the browser tests in Chrome, on every push.

## Who built it

[Harvv](https://harvv.com/?utm_source=github&utm_medium=scriptwatch&utm_campaign=readme_about) runs a script on its customers' checkout pages, which makes it the kind of trusted tag skimmers ride in on. We check every 15 minutes that the script we serve is byte for byte the one we built. scriptwatch is that check, made general so you can point it at every script on your own pages.

scriptwatch is the free, open part: no account, and nothing is sent to us.

Found a way past it? See [SECURITY.md](SECURITY.md).

## License

MIT.
