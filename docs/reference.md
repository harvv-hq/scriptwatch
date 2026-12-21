# scriptwatch: reference

What it compares, the benchmark, and every command. The basic setup is in the [README](../README.md).

## What changes on its own, and what is still an alarm

Real stores change all day: request ids, session ids and CSRF tokens inside the page's code, bot protection rebuilt per visitor, Google's tag several times a day. scriptwatch tells these apart from code a skimmer adds:

- **Generated values are not code.** Code is compared with its tokens (16 or more letters mixed with digits, hex ids of 6 or more, UUIDs) and numbers taken out. Words stay, so a selector moved from the newsletter field to the card field is still a change, and every website named in the raw text is still checked.
- **Rebuilt per visitor.** When a lock is written, each file is downloaded twice; one that differs at once is marked, and a later change to it is a note.
- **Vendor loaders that rebuild themselves** (Google tag and Tag Manager, Meta's pixel and config, Bing, TikTok): a change to their ids and settings is a note. With `--strict` (what `setup` uses), a change to their code that uses words the code never used before (a new function, a field name, a new call) is HIGH (`vendor_script_code_changed`): a tag manager is how most skimmers reach a checkout, so new code is checked whoever ships it. Google rebuilding a container renames its short keys and keeps its words, so that stays a note. Without `--strict` it is a note. `--no-default-volatile` makes them ordinary scripts.
- **Bot protection served from the store's own address** (Kasada's `/<uuid>/<uuid>/p.js`, Akamai Bot Manager's random path) and **files rebuilt on every download**: their code cannot be compared, so a change is a note and only new websites and decoding are watched in them. Every run lists how many such files there are, and `scriptwatch status` names them.
- **Files served in more than one version** (CDN edges, A/B builds): a changed file is downloaded twice more. Without `--strict`, a copy that matches the lock makes it a note. With `--strict` it stays HIGH and says the old version was also served, because a file that carries new code on some downloads only is what a careful skimmer looks like.
- **Long strings in strict mode.** In a script file checked with `--strict`, a string over 40 characters is compared as code, so a payload swapped into one is a change. One generated token (letters and digits, no spaces) is still a value: it can only run if the file decodes it, and a file that starts decoding is HIGH. Page data written into the page (a Next.js payload) is still compared as data.
- **A vendor's phone build** (Google Pay ships one): a note, unless the phone's copy names a new website. The store's own code served differently to phones stays HIGH.
- **Scripts a page adds while it runs, in browser mode**: `init` and `accept` load the page in Chrome twice, so a script rebuilt per visitor and an ad network's rotating sync hosts are learned.
- **Code injected into some responses only** (an APM agent such as New Relic) and **headers sent on some responses only** (Shopify's Report-Only policy): each page is read three times, and everything seen counts as normal.
- **Cache-busters in a path** (`/v1797790871326/`) are not part of a script's name.

Any of these that starts naming a website the page never used is still CRITICAL. Two hosts are one website when the [Public Suffix List](https://publicsuffix.org/) says so (the list browsers use), so `fonts.gstatic.com` beside `www.gstatic.com` is not new, while `skimmer.square.site` beside `shop.square.site`, or a new `*.myshopify.com`, `*.github.io` or `*.notion.site`, is.

## How well a run watched

What a run found and how well it watched are reported apart. Under the findings, and in every webhook alert, one line says how many pages and scripts were read, under which rules, and how many files can only be watched for new websites. With `--json` it is the `health` object: `complete`, `pages`, `scripts`, `not_read`, `rules`, `browser`, `phone_compared`, `new_websites_only`, `checked_at`, and `incomplete_since` (the first run in a row that could not read everything, kept in the alert history). A run with no findings and `complete: false` is not a clean run.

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

**Every day since 2026-12-21**, GitHub checks 27 public stores ([bench/stores.txt](../bench/stores.txt): Shopify, Salesforce Commerce Cloud, Next.js, WooCommerce, WordPress, Magento, BigCommerce and custom builds), 9 of them in Chrome too, against the day before, with the strictest setting. The results, written by the run itself: **[BENCHMARK.md](https://github.com/harvv-hq/scriptwatch/blob/bench-data/BENCHMARK.md)** (7 and 30 days: share of quiet days, alerts per store per day, CRITICAL count, false alarms among the alerts a person has labelled, median and p95 check time, and how often Chrome could load the page from GitHub's machines). Every lock file and day is on the [bench-data branch](https://github.com/harvv-hq/scriptwatch/tree/bench-data). The first full week ends on 2026-12-28.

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

## Commands

```
scriptwatch setup <url> [<url>...]  record, then write the GitHub workflow (prints the optional next steps)
scriptwatch init <url> [<url>...]   record every script these pages load
scriptwatch check                   read the pages again and report what changed
scriptwatch accept --reason <why>   record today's scripts as the new normal, with why
scriptwatch show <url>              list a page's scripts without writing anything
scriptwatch status [--json]         what is watched, the last change record and what is open, from the files only
scriptwatch doctor [--json]         can this setup work: Node, the lock, Chrome, the first page, alert history
                                    (--offline skips the page; it never posts to a webhook)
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
--ignore-param <name>   --concurrency <n>   --no-default-volatile   --offline
--retention-days <n>   --rotate-mb <n>   --max-mb <n>   --secret <s>   --since <hours>   --min <n>
```

## What it runs on

| | Tested on every change |
|---|---|
| Node.js | 20, 22 and 24 on Ubuntu (`npm test`); the Chrome tests on Node 24 |
| Chrome (`--browser`) | the version pinned in [`browser/package-lock.json`](../browser/package-lock.json) through Puppeteer; another Chrome usually works, and `scriptwatch doctor` starts it once to check |
| GitHub Actions | `ubuntu-latest`; the Action installs its own pinned Chrome |
| Lock files | version 3 is read and written; version 2 (0.2.x) is read, and the next `accept` writes version 3 |

macOS and Windows are not tested in CI; the plain mode uses only Node.js, so it is expected to work there.

## Going back to an earlier version

Every release is a tag that cannot be moved, with the packed file and its build record attached.

- **GitHub Action:** in the workflow file, change the scriptwatch `uses:` line back to the tag (or commit SHA) you ran before, and commit. Nothing else changes.
- **npm or npx:** run the older release's file: `npx --yes https://github.com/harvv-hq/scriptwatch/releases/download/v<older>/scriptwatch-<older>.tgz check`, with `<older>` the version you want (the [releases page](https://github.com/harvv-hq/scriptwatch/releases) lists them).
- **The lock file** needs nothing: an older version reads a lock a newer one wrote, as long as both use lock version 3 (every 0.3 and 0.4 release). A field it does not know is kept and ignored. Run `accept` once after going back only if you want the lock to match what the older version records.
- **Alert history** (`*.state.json`) works with every version; an older one ignores `incomplete_since`.

Each release also carries a parts list in CycloneDX format (`scriptwatch-<version>.cdx.json`: the packages it installs and their versions), covered by the same build record: `gh attestation verify scriptwatch-0.4.5.cdx.json --repo harvv-hq/scriptwatch`.
